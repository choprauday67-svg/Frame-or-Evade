"""Layer 5: the command validation gateway. The only code that causes side effects."""

import datetime as dt
import logging
from dataclasses import dataclass
from typing import Any, Protocol
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.crypto import b64url_encode, key_id, load_private_key, sign
from app.core.db import SessionFactory
from app.core.enums import Action, ApprovalStatus, DeviceState, ExecutionStatus, Outcome
from app.models import Alert, Approval, Certificate, DecisionRow, Device, Execution
from app.schemas.messages import CommandEnvelope, DeviceCommand

log = logging.getLogger(__name__)


class NotExecutable(RuntimeError):
    """The decision may not be executed. Nothing was done."""


class CertificateAuthority(Protocol):
    async def mint_device_token(self, device_id: str) -> str: ...
    async def revoke(self, serial: str, reason: str) -> None: ...


class Publisher(Protocol):
    async def publish(self, topic: str, payload: bytes) -> None: ...


@dataclass(frozen=True)
class _Step:
    status: ExecutionStatus
    result: dict[str, Any]
    command: DeviceCommand | None = None


class ExecutionGateway:
    def __init__(
        self,
        settings: Settings,
        sessions: SessionFactory,
        ca: CertificateAuthority,
        publisher: Publisher,
    ):
        self._settings = settings
        self._sessions = sessions
        self._ca = ca
        self._publisher = publisher
        self._key = load_private_key(settings.command_signing_key_path.read_bytes())

    async def execute(self, decision_id: UUID) -> Execution:
        """Validate a stored decision and act on it, at most once."""
        async with self._sessions() as session:
            now = dt.datetime.now(dt.UTC)
            # The row lock makes concurrent calls for one decision run in turn.
            decision = await session.get(DecisionRow, decision_id, with_for_update=True)
            action, target = await self._validate(session, decision, now)

            command_id = uuid4()
            try:
                step = await self._act(session, decision_id, command_id, action, target, now)
            except Exception as exc:
                # The exception text may quote a request, so keep only its type here.
                log.exception("execution of decision %s failed", decision_id)
                step = _Step(ExecutionStatus.FAILED, {"error": type(exc).__name__})
            execution = Execution(
                decision_id=decision_id,
                command_id=command_id,
                action=action,
                target_device_id=target,
                status=step.status,
                result=step.result,
                executed_at=now,
            )
            session.add(execution)
            # Commit before sending: the device's ack must find this row, and a crash
            # in between must not let the decision run a second time.
            await session.commit()

            if step.command:
                sent = await self._send(step.command)
                execution.result = step.result | {"command_sent": sent}
                # Renewal is nothing but the command. The other actions already took
                # effect here, so an unreachable device cannot undo them.
                if not sent and action is Action.RENEW_CERT:
                    execution.status = ExecutionStatus.FAILED
            if execution.status is ExecutionStatus.FAILED:
                session.add(
                    Alert(
                        severity="high",
                        source="execution",
                        subject_device_id=target,
                        decision_id=decision_id,
                        reason_codes=["EXECUTION_FAILED"],
                    )
                )
            await session.commit()
            return execution

    async def _validate(
        self, session: AsyncSession, decision: DecisionRow | None, now: dt.datetime
    ) -> tuple[Action, str]:
        if decision is None:
            raise NotExecutable("no such decision")
        if decision.action is None or decision.target_device_id is None:
            raise NotExecutable("decision has no action")
        if await session.scalar(
            select(Execution.id).where(Execution.decision_id == decision.decision_id)
        ):
            raise NotExecutable("already executed")

        if decision.outcome is Outcome.ALLOW:
            max_age = dt.timedelta(seconds=self._settings.max_report_age_seconds)
            if now - decision.created_at > max_age:
                raise NotExecutable("decision is too old")
        elif decision.outcome is Outcome.HUMAN_APPROVAL:
            approval = await session.get(Approval, decision.decision_id)
            if approval is None or approval.status is not ApprovalStatus.APPROVED:
                raise NotExecutable("not approved by an operator")
            if approval.expires_at <= now:
                raise NotExecutable("approval has expired")
        else:
            raise NotExecutable("decision was blocked")
        return decision.action, decision.target_device_id

    async def _act(
        self,
        session: AsyncSession,
        decision_id: UUID,
        command_id: UUID,
        action: Action,
        target: str,
        now: dt.datetime,
    ) -> _Step:
        device = await session.get(Device, target, with_for_update=True)
        if device is None:
            return _Step(ExecutionStatus.FAILED, {"error": "UNKNOWN_DEVICE"})
        if action is Action.ALLOW_NORMAL:
            return _Step(ExecutionStatus.SUCCEEDED, {})
        if device.state is DeviceState.REVOKED:
            return _Step(ExecutionStatus.FAILED, {"error": "DEVICE_REVOKED"})

        params: dict[str, Any] = {}
        result: dict[str, Any] = {}
        status = ExecutionStatus.SUCCEEDED
        if action is Action.RENEW_CERT:
            # Never put the token in `result`: that is stored and served by the API.
            params["step_ca_token"] = await self._ca.mint_device_token(target)
        elif action is Action.QUARANTINE:
            device.state = DeviceState.QUARANTINED
        elif action is Action.REVOKE_CERT:
            result, status = await self._revoke(session, device, decision_id, now)

        command = DeviceCommand(
            command_id=command_id,
            decision_id=decision_id,
            action=action,
            target_device_id=target,
            issued_at=now,
            expires_at=now + dt.timedelta(seconds=self._settings.renew_token_ttl_seconds),
            params=params,
        )
        return _Step(status, result, command)

    async def _revoke(
        self, session: AsyncSession, device: Device, decision_id: UUID, now: dt.datetime
    ) -> tuple[dict[str, Any], ExecutionStatus]:
        """Deny in our own registry first, so a step-ca outage cannot keep a device trusted."""
        device.state = DeviceState.REVOKED
        certs = (
            await session.scalars(
                select(Certificate).where(
                    Certificate.device_id == device.id,
                    Certificate.revoked_at.is_(None),
                    Certificate.not_after > now,
                )
            )
        ).all()
        revoked, failed = [], []
        for cert in certs:
            cert.revoked_at = now
            try:
                await self._ca.revoke(cert.serial, f"decision {decision_id}")
                revoked.append(cert.serial)
            except Exception as exc:
                log.error("step-ca did not revoke %s: %s", cert.serial, exc)
                failed.append(cert.serial)
        status = ExecutionStatus.FAILED if failed else ExecutionStatus.SUCCEEDED
        return {"denied_locally": True, "ca_revoked": revoked, "ca_failed": failed}, status

    async def _send(self, command: DeviceCommand) -> bool:
        topic = f"{self._settings.mqtt_topic_prefix}/devices/{command.target_device_id}/commands"
        payload = b64url_encode(command.model_dump_json().encode())
        envelope = CommandEnvelope(
            key_id=key_id(self._key.public_key()),
            payload=payload,
            signature=sign(self._key, topic, payload),
        )
        try:
            await self._publisher.publish(topic, envelope.model_dump_json().encode())
        except Exception as exc:
            log.warning("command for %s not sent: %s", command.target_device_id, exc)
            return False
        return True
