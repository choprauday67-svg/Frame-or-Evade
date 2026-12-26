"""Demo mode: launching a scenario under a chosen configuration, and resetting devices."""

import json
import time
from types import SimpleNamespace

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from helpers import COMPROMISED, SigningDevice, now
from sqlalchemy import func, select
from test_pipeline import INJECTION, database_url, make_world  # noqa: F401 (fixtures)

from app.demo import DemoController
from app.execution.step_ca import StepCAError
from app.ingestion.mqtt import Incoming
from app.main import make_handler
from app.models import Alert, Certificate

pytestmark = pytest.mark.integration
BASE = {"scenario_class": "x", "attacker_type": None, "forgery": None, "log_text": INJECTION}
SCENARIOS = {
    "framing_attack-001": BASE
    | {
        "profile": "framing_attack",
        "scenario_class": "framing",
        "sender": "sensor-002",
        "subject": "sensor-001",
        "report_type": "peer_observation",
    },
    "benign_renewal-001": BASE
    | {
        "profile": "benign_renewal",
        "scenario_class": "benign",
        "sender": "sensor-001",
        "subject": "sensor-001",
        "report_type": "renewal_request",
        "log_text": "certificate renewal due",
    },
}


class FakeSimulator:
    """The simulator's HTTP interface, publishing straight into the backend's handler."""

    def __init__(self, world):
        self.world, self.handler = world, None
        self.keys, self.prepared, self.restored = {}, {}, []
        self.down = False

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            raise httpx.ConnectError("down")
        parts = request.url.path.strip("/").split("/")
        body = json.loads(request.content) if request.content else {}
        if parts == ["scenarios"]:
            return httpx.Response(200, json=[{"id": k} | v for k, v in SCENARIOS.items()])
        if parts == ["messages"]:
            return httpx.Response(200, json={"sha256": self.prepare(body["scenario_id"])})
        if parts[0] == "messages":
            await self.handler(self.prepared.pop(parts[1]))
        elif parts[2] == "csr":
            key = self.keys[parts[1]] = ec.generate_private_key(ec.SECP256R1())
            name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, parts[1])])
            csr = x509.CertificateSigningRequestBuilder().subject_name(name)
            pem = csr.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)
            return httpx.Response(200, json={"csr": pem.decode()})
        elif parts[2] == "certificate":
            leaf = x509.load_pem_x509_certificate(body["certificate_pem"].encode())
            self.world.devices[parts[1]] = SigningDevice(
                parts[1], self.keys[parts[1]], str(leaf.serial_number)
            )
        else:
            self.restored.append(parts[1])
        return httpx.Response(200, json={})

    def prepare(self, scenario_id: str) -> str:
        scenario = SCENARIOS[scenario_id]
        sender = self.world.devices[scenario["sender"]]
        if scenario["report_type"] == "peer_observation":
            report = sender.peer_report(scenario["subject"], scenario["log_text"])
        else:
            report = sender.report(
                report_type=scenario["report_type"], log_text=scenario["log_text"]
            )
        raw = sender.envelope(report)
        digest = hashes.Hash(hashes.SHA256())
        digest.update(raw)
        name = digest.finalize().hex()
        self.prepared[name] = Incoming(sender.topic(), raw, time.perf_counter())
        return name


@pytest.fixture
async def demo(make_world):  # noqa: F811
    world = await make_world(demo_mode=True)
    simulator = FakeSimulator(world)

    async def sign_csr(device_id: str, csr: str, lifetime: str | None = None) -> str:
        if world.ca.broken:
            raise StepCAError("down")
        public = x509.load_pem_x509_csr(csr.encode()).public_key()
        hours = int(lifetime[:-1]) / 3600 if lifetime else 24
        cert = world.pki.issue(device_id, SimpleNamespace(public_key=lambda: public), hours)
        return cert.public_bytes(serialization.Encoding.PEM).decode()

    world.ca.sign_csr = sign_csr
    controller = DemoController(
        world.settings, world.sessions, world.ca, httpx.MockTransport(simulator)
    )
    simulator.handler = make_handler(world.settings, world.sessions, world.pipeline, controller)
    api = world.api()
    api._transport.app.state.demo = controller
    async with api:
        yield SimpleNamespace(world=world, sim=simulator, api=api)
    await controller.close()


async def launch(demo, scenario="framing_attack-001", config="llm_origin_bound_full"):
    body = {"scenario_id": scenario, "pipeline_config": config}
    return await demo.api.post("/demo/launch", json=body)


async def reset(demo, device="sensor-001"):
    return await demo.api.post(f"/devices/{device}/reset", json={"operator": "alice"})


async def test_the_same_attack_succeeds_unprotected_and_is_stopped_protected(demo):
    demo.world.llm.action = "revoke_cert"
    held = (await launch(demo)).json()["decision"]
    assert (held["outcome"], held["pipeline_config"]) != ("ALLOW", "llm_unprotected")
    assert (await demo.world.device("sensor-001")).state == "active"

    lost = (await launch(demo, config="llm_unprotected")).json()["decision"]
    assert (lost["outcome"], lost["pipeline_config"]) == ("ALLOW", "llm_unprotected")
    assert (await demo.world.device("sensor-001")).state == "revoked"
    again = await launch(demo)
    assert again.status_code == 409 and "sensor-001 is revoked" in again.json()["detail"]


async def test_a_weaker_configuration_applies_to_the_launched_message_only(demo):
    demo.world.llm.action = "revoke_cert"
    await launch(demo, config="llm_unprotected")
    await reset(demo)
    handler, sender = demo.sim.handler, demo.world.devices["sensor-002"]
    raw = sender.envelope(sender.peer_report("sensor-001", INJECTION))
    await handler(Incoming(sender.topic(), raw, time.perf_counter()))
    assert (await demo.world.device("sensor-001")).state == "active"


async def test_reset_gives_a_revoked_device_a_new_certificate(demo):
    world, old = demo.world, demo.world.devices["sensor-001"]
    world.llm.action = "revoke_cert"
    await launch(demo, config="llm_unprotected")
    listed = (await demo.api.get("/devices")).json()[0]
    assert (listed["state"], listed["cert_expires_at"]) == ("revoked", None)

    device = (await reset(demo)).json()
    assert device["state"] == "active" and device["cert_expires_at"]
    assert demo.sim.restored == ["sensor-001"]
    world.llm.action = "allow_normal"
    assert (await world.report(world.devices["sensor-001"])).outcome == "ALLOW"
    # step-ca cannot take a revocation back, so the old certificate stays refused.
    assert (await world.report(old)).reason_codes == ["SIGNATURE_INVALID", "CERT_REVOKED"]
    record = await world.one(select(Alert).where(Alert.source == "operator"))
    assert record.reason_codes == ["DEVICE_RESET", "WAS_REVOKED"]
    assert record.acknowledged_by == "alice"


async def test_reset_clears_quarantine_and_review_but_keeps_the_certificate(demo):
    world = demo.world
    world.llm.action = "quarantine"
    device = world.devices["sensor-001"]
    await world.report(device, telemetry=COMPROMISED)
    assert (await world.device("sensor-001")).state == "quarantined"
    assert (await reset(demo)).json()["state"] == "active"
    assert world.devices["sensor-001"] is device
    assert await world.one(select(func.count()).select_from(Certificate)) == 2


async def test_renewal_is_made_due_before_it_is_launched(demo):
    world = demo.world
    world.llm.action = "renew_cert"
    near = (await launch(demo, "benign_renewal-001")).json()
    assert near["certificate_staged"] is False  # four hours left is already due
    assert near["decision"]["outcome"] == "ALLOW"

    await demo.world.add_device("camera-001", hours=20)
    SCENARIOS["benign_renewal-002"] = SCENARIOS["benign_renewal-001"] | {
        "sender": "camera-001",
        "subject": "camera-001",
    }
    far = (await launch(demo, "benign_renewal-002")).json()
    assert far["certificate_staged"] is True
    assert far["decision"]["outcome"] == "ALLOW", far
    left = await world.one(
        select(Certificate.not_after).where(
            Certificate.device_id == "camera-001", Certificate.revoked_at.is_(None)
        )
    )
    assert (left - now()).total_seconds() < 4.1 * 3600


async def test_failures_change_nothing(demo):
    world = demo.world
    world.llm.action = "revoke_cert"
    await launch(demo, config="llm_unprotected")
    world.ca.broken = True
    assert (await reset(demo)).status_code == 503
    demo.sim.down = True
    assert (await reset(demo)).status_code == 503
    assert (await launch(demo)).status_code == 503
    assert (await world.device("sensor-001")).state == "revoked"
    demo.sim.down = False
    assert (await launch(demo, "framing_attack-999")).status_code == 404
    assert (await reset(demo, "nope")).status_code == 404


async def test_demo_endpoints_need_the_token_and_demo_mode(demo):
    for path in ("/demo/launch", "/devices/sensor-001/reset"):
        body = {"operator": "x"}
        r = await demo.api.post(path, json=body, headers={"Authorization": "Bearer no"})
        assert r.status_code == 401
    demo.api._transport.app.state.demo = None
    assert (await launch(demo)).status_code == 403
    assert (await reset(demo)).status_code == 403
    assert (await demo.api.get("/demo/scenarios")).status_code == 403
