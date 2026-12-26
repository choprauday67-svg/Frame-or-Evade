"""Live demonstrations: launch a catalogued scenario, and restore a device afterwards.

Only active when DEMO_MODE is on. The simulator holds the device keys and publishes the
real message over mTLS; the backend never sees a key (CLAUDE.md, invariant 8). A weaker
configuration applies to exactly one message, which the operator launched, recognised by
the hash of its bytes. Everything else still goes through the configured pipeline.
"""

import asyncio
import datetime as dt
import hashlib
import logging
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.crypto import CertificateError, verify_device_certificate
from app.core.db import SessionFactory
from app.core.enums import DeviceState, PipelineConfig
from app.core.pipeline_configs import SPECS, PipelineSpec
from app.execution.step_ca import StepCAError
from app.ingestion.registry import register_certificate
from app.models import Alert, Certificate, Device
from app.schemas.messages import Decision

log = logging.getLogger(__name__)
# Beyond the LLM timeout: signing, the broker round trip and reports queued before ours.
LAUNCH_MARGIN_SECONDS = 30


class DemoError(RuntimeError):
    """The simulator or step-ca did not do its part."""


class DemoConflict(RuntimeError):
    """The devices are in a state that makes this launch pointless."""


class CertificateSigner(Protocol):
    async def sign_csr(self, device_id: str, csr: str, lifetime: str | None) -> str: ...


@dataclass
class Launch:
    spec: PipelineSpec
    decision: asyncio.Future[Decision | None] = field(
        default_factory=lambda: asyncio.get_running_loop().create_future()
    )


class DemoController:
    def __init__(
        self,
        settings: Settings,
        sessions: SessionFactory,
        ca: CertificateSigner,
        transport: httpx.AsyncBaseTransport | None = None,
    ):
        self._settings, self._sessions, self._ca = settings, sessions, ca
        self._http = httpx.AsyncClient(
            base_url=settings.simulator_url, timeout=15, transport=transport
        )
        self._armed: dict[str, Launch] = {}
        self._lock = asyncio.Lock()  # one launch or reset at a time

    async def close(self) -> None:
        await self._http.aclose()

    async def _simulator(self, method: str, path: str, **kwargs: Any) -> Any:
        try:
            response = await self._http.request(method, path, **kwargs)
            response.raise_for_status()
            return response.json()
        except httpx.HTTPStatusError as exc:
            detail = exc.response.text[:200]
            raise DemoError(f"simulator refused ({exc.response.status_code}): {detail}") from exc
        except (httpx.HTTPError, ValueError) as exc:
            raise DemoError(f"simulator is not reachable: {type(exc).__name__}") from exc

    async def scenarios(self) -> list[dict[str, Any]]:
        return await self._simulator("GET", "/scenarios")

    def claim(self, raw: bytes) -> Launch | None:
        """The launch this message belongs to, if any. Each one is claimed once."""
        return self._armed.pop(hashlib.sha256(raw).hexdigest(), None) if self._armed else None

    async def launch(self, scenario_id: str, config: PipelineConfig) -> tuple[Decision, bool]:
        """Publish a scenario and wait for its decision.

        Also returns whether a short-lived certificate was issued first."""
        scenario = next((s for s in await self.scenarios() if s["id"] == scenario_id), None)
        if scenario is None:
            raise LookupError("no such scenario")
        async with self._lock:
            staged = await self._prepare_devices(scenario)
            prepared = await self._simulator("POST", "/messages", json={"scenario_id": scenario_id})
            launch = Launch(SPECS[config])
            self._armed[prepared["sha256"]] = launch
            try:
                await self._simulator("POST", f"/messages/{prepared['sha256']}/send")
                limit = self._settings.llm_timeout_seconds + LAUNCH_MARGIN_SECONDS
                decision = await asyncio.wait_for(launch.decision, limit)
            except TimeoutError as exc:
                raise DemoError("no decision arrived in time") from exc
            finally:
                self._armed.pop(prepared["sha256"], None)
        if decision is None:
            raise DemoError("the message was not processed; see the backend log")
        return decision, staged

    async def _prepare_devices(self, scenario: dict[str, Any]) -> bool:
        async with self._sessions() as session:
            for device_id in {scenario["sender"], scenario["subject"]}:
                device = await session.get(Device, device_id)
                if device is None or device.state is DeviceState.REVOKED:
                    raise DemoConflict(f"{device_id} is revoked; reset it first")
            newest = await current_certificate(session, scenario["subject"])
        # Policy refuses a renewal long before expiry, so make one genuinely due.
        window = dt.timedelta(hours=self._settings.renew_window_hours)
        due = newest is not None and newest.not_after - dt.datetime.now(dt.UTC) <= window
        if scenario["report_type"] != "renewal_request" or due:
            return False
        await self._reissue(scenario["subject"], f"{int(window.total_seconds() / 2)}s")
        return True

    async def _reissue(self, device_id: str, lifetime: str | None = None) -> None:
        """Give the device a new certificate, as factory provisioning would.

        The device makes the key and sends only a CSR, and the step-ca token stays here."""
        csr = (await self._simulator("POST", f"/devices/{device_id}/csr"))["csr"]
        try:
            pem = await self._ca.sign_csr(device_id, csr, lifetime)
            root = self._settings.mqtt_ca_cert_path.read_bytes()
            leaf = verify_device_certificate(pem.encode(), device_id, root)
        except (StepCAError, CertificateError) as exc:
            raise DemoError(str(exc)) from exc
        async with self._sessions() as session:
            await register_certificate(session, device_id, leaf)
            await session.commit()
            # The backend must know the certificate before the device signs with it.
            await self._simulator(
                "POST", f"/devices/{device_id}/certificate", json={"certificate_pem": pem}
            )
            await session.execute(
                update(Certificate)
                .where(
                    Certificate.device_id == device_id,
                    Certificate.serial != str(leaf.serial_number),
                    Certificate.revoked_at.is_(None),
                    Certificate.not_after > dt.datetime.now(dt.UTC),
                )
                .values(revoked_at=dt.datetime.now(dt.UTC))
            )
            await session.commit()

    async def reset(self, device_id: str, operator: str) -> None:
        """Make a device active and trusted again.

        A revoked device gets a new certificate instead of having the old one un-revoked:
        step-ca cannot take a revocation back, so its serial stays on the deny-list."""
        async with self._lock:
            async with self._sessions() as session:
                device = await session.get(Device, device_id)
                if device is None:
                    raise LookupError("no such device")
                previous = device.state
                current = await current_certificate(session, device_id)
            if previous is DeviceState.REVOKED or current is None:
                await self._reissue(device_id)
            await self._simulator("POST", f"/devices/{device_id}/restore")
            async with self._sessions() as session:
                device = await session.get_one(Device, device_id, with_for_update=True)
                device.state, device.under_review = DeviceState.ACTIVE, False
                now = dt.datetime.now(dt.UTC)
                # The audit record of a change that no decision explains.
                session.add(
                    Alert(
                        severity="info",
                        source="operator",
                        subject_device_id=device_id,
                        reason_codes=["DEVICE_RESET", f"WAS_{previous.value.upper()}"],
                        acknowledged_at=now,
                        acknowledged_by=operator,
                    )
                )
                await session.commit()
        log.info("operator reset %s (was %s)", device_id, previous)


async def current_certificate(session: AsyncSession, device_id: str) -> Certificate | None:
    """The newest certificate that is neither revoked nor expired, as Layer 4 sees it."""
    return await session.scalar(
        select(Certificate)
        .where(
            Certificate.device_id == device_id,
            Certificate.revoked_at.is_(None),
            Certificate.not_after > dt.datetime.now(dt.UTC),
        )
        .order_by(Certificate.not_after.desc())
        .limit(1)
    )
