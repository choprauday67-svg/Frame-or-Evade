"""The fleet as a service for the demo dashboard: python -m simulator.service

Runs the honest fleet and lets the backend ask for catalogued scenarios. Listens on a
Docker network that only the backend shares, never on the host. No answer contains a
private key: certificates are renewed by CSR.
"""

import asyncio
import datetime as dt
import hashlib
import logging
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import uvicorn
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from simulator.core.catalog import build, message
from simulator.core.env import read_env
from simulator.core.identity import Identity, make_csr
from simulator.device import FleetDevice
from simulator.fleet import ROOT, Honest, device_ids, send, status

log = logging.getLogger("simulator")
PAUSE_SECONDS = 10  # keeps honest reports from queueing in front of a demo
KEPT_MESSAGES = 20
SETTLE_SECONDS = 1.5


class MessageRequest(BaseModel):
    scenario_id: str


class CertificateIn(BaseModel):
    certificate_pem: str


class Service:
    def __init__(self, devices: dict[str, FleetDevice], honest: Honest, seed: int):
        self.devices, self.honest = devices, honest
        # The same seed as the benchmark, so scenario IDs mean the same thing in both
        self.scenarios = {s.id: s for s in build(list(devices), seed)}
        self._prepared: dict[str, tuple[str, str, bytes]] = {}
        self._pending_keys: dict[str, ec.EllipticCurvePrivateKey] = {}

    def device(self, device_id: str) -> FleetDevice:
        if device_id not in self.devices:
            raise HTTPException(404, "no such device")
        return self.devices[device_id]

    def catalog(self) -> list[dict[str, Any]]:
        names = ("id", "profile", "scenario_class", "attacker_type", "forgery", "sender",
                 "subject", "report_type", "log_text")  # fmt: skip
        found = sorted(self.scenarios.values(), key=lambda s: s.id)
        return [{n: getattr(s, n) for n in names} for s in found]

    def csr(self, device_id: str) -> str:
        self.device(device_id)
        self.honest.pause(PAUSE_SECONDS)
        self._pending_keys[device_id], csr = make_csr(device_id)
        return csr

    def install(self, device_id: str, pem: str) -> None:
        device, key = self.device(device_id), self._pending_keys.pop(device_id, None)
        if key is None:
            raise HTTPException(409, "no certificate was requested")
        identity = Identity(device_id, key, pem)
        if identity.certificate.public_key() != key.public_key():
            raise HTTPException(422, "the certificate is for another key")
        identity.save(device.directory)
        # The open session stays up; the next reconnect uses the new certificate.
        device.identity = identity
        self.honest.renewal_asked(device_id)

    def restore(self, device_id: str) -> None:
        self.device(device_id).state = "active"
        self.honest.forget(device_id)

    def prepare(self, scenario_id: str) -> str:
        """Sign the message now and send it later, so its hash can be announced first."""
        scenario = self.scenarios.get(scenario_id)
        if scenario is None:
            raise HTTPException(404, "no such scenario")
        self.honest.pause(PAUSE_SECONDS)
        topic, raw, _ = message(scenario, {d: v.identity for d, v in self.devices.items()})
        digest = hashlib.sha256(raw).hexdigest()
        while len(self._prepared) >= KEPT_MESSAGES:
            self._prepared.pop(next(iter(self._prepared)))
        self._prepared[digest] = (scenario_id, topic, raw)
        return digest

    async def send(self, digest: str) -> None:
        if digest not in self._prepared:
            raise HTTPException(404, "no such message")
        scenario_id, topic, raw = self._prepared.pop(digest)
        scenario = self.scenarios[scenario_id]
        try:
            async with asyncio.timeout(10):
                if scenario.report_type == "peer_observation":
                    # The backend judges a peer report by the subject's own recent readings.
                    await send(self.devices, status(scenario.subject, renewal_due=False))
                    # Let it be decided first, or its time in the queue counts as our latency.
                    await asyncio.sleep(SETTLE_SECONDS)
                await self.devices[topic.split("/")[-2]].publish(topic, raw)
        except TimeoutError:
            raise HTTPException(503, "the device is not connected to the broker") from None
        log.info("sent %s", scenario_id)


def create_app(service: Service) -> FastAPI:
    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        tasks = [asyncio.create_task(d.run()) for d in service.devices.values()]
        tasks.append(asyncio.create_task(service.honest.run()))
        yield
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    app = FastAPI(title="Simulated fleet", lifespan=lifespan)

    @app.get("/devices")
    async def devices() -> list[dict[str, Any]]:
        return [
            {"id": d.id, "state": d.state, "connected": d.connected.is_set()}
            for d in service.devices.values()
        ]

    @app.get("/scenarios")
    async def scenarios() -> list[dict[str, Any]]:
        return service.catalog()

    @app.post("/devices/{device_id}/csr")
    async def csr(device_id: str) -> dict[str, str]:
        return {"csr": service.csr(device_id)}

    @app.post("/devices/{device_id}/certificate")
    async def certificate(device_id: str, body: CertificateIn) -> dict[str, bool]:
        service.install(device_id, body.certificate_pem)
        return {"installed": True}

    @app.post("/devices/{device_id}/restore")
    async def restore(device_id: str) -> dict[str, bool]:
        service.restore(device_id)
        return {"restored": True}

    @app.post("/messages")
    async def prepare(body: MessageRequest) -> dict[str, str]:
        return {"sha256": service.prepare(body.scenario_id)}

    @app.post("/messages/{digest}/send")
    async def send_message(digest: str) -> dict[str, bool]:
        await service.send(digest)
        return {"sent": True}

    return app


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    env = read_env(ROOT)
    keys = ROOT / env.get("SIM_KEY_DIR", "simulator/.keys")
    broker = (env.get("SIM_BROKER_HOST", "localhost"), 8883)
    ca_url = env.get("SIM_CA_URL", "https://localhost:9000")
    devices = {d: FleetDevice(keys / d, broker, ca_url) for d in device_ids()}
    honest = Honest(
        devices,
        float(env.get("SIM_FLEET_INTERVAL_SECONDS", "60")),
        dt.timedelta(hours=float(env.get("RENEW_WINDOW_HOURS", "8"))),
    )
    service = Service(devices, honest, int(env.get("EXPERIMENT_SEED", "42")))
    host = os.environ.get("SIM_SERVICE_HOST", "127.0.0.1")
    uvicorn.run(create_app(service), host=host, port=8100, log_level="warning")


if __name__ == "__main__":
    main()
