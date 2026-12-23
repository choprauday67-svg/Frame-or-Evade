"""Handles device replies to commands, including registration of renewed certificates."""

import datetime as dt
import logging

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.crypto import CertificateError, b64url_decode, verify_device_certificate
from app.core.enums import Action
from app.ingestion.layer1 import check_envelope, topic_device_id
from app.ingestion.normalize import normalize_text
from app.ingestion.registry import register_certificate
from app.models import Alert, Execution
from app.schemas.messages import DeviceAck

log = logging.getLogger(__name__)


async def handle_ack(
    session: AsyncSession, settings: Settings, topic: str, raw: bytes, now: dt.datetime
) -> str | None:
    """Process one ack and commit. Returns the reason it was refused, or None."""
    problem = await _apply(session, settings, topic, raw, now)
    if problem:
        source = topic_device_id(topic)
        log.warning("ack from %s refused: %s", source, problem)
        session.add(Alert(severity="medium", source=source, reason_codes=[problem]))
    await session.commit()
    return problem


async def _apply(
    session: AsyncSession, settings: Settings, topic: str, raw: bytes, now: dt.datetime
) -> str | None:
    check = await check_envelope(session, settings, topic, raw, now)
    if not check.ok or check.envelope is None:
        return f"ACK_{check.detail}"
    origin = check.envelope.origin_device_id
    try:
        ack = DeviceAck.model_validate_json(b64url_decode(check.envelope.payload))
    except ValueError:
        return "ACK_MALFORMED"
    execution = await session.scalar(
        select(Execution)
        .where(Execution.command_id == ack.command_id, Execution.target_device_id == origin)
        .with_for_update()
    )
    if execution is None:
        return "ACK_UNKNOWN_COMMAND"
    if execution.device_ack is not None:
        return None  # QoS 1 redelivery or a repeat: the first answer stands

    recorded = {
        "status": ack.status,
        "detail": normalize_text(ack.detail, 500)[0],
        "received_at": now.isoformat(),
    }
    if execution.action is Action.RENEW_CERT and ack.status == "succeeded":
        try:
            leaf = verify_device_certificate(
                (ack.certificate_pem or "").encode(),
                origin,
                settings.mqtt_ca_cert_path.read_bytes(),
                now,
            )
        except CertificateError:
            return "ACK_BAD_CERTIFICATE"
        await register_certificate(session, origin, leaf)
        recorded["new_serial"] = str(leaf.serial_number)
    execution.device_ack = recorded
    return None
