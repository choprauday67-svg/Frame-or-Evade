"""Seeds the device registry from devices.txt and the public certificates."""

import json
import logging
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.crypto import CertificateError, verify_device_certificate
from app.models import Certificate, Device

log = logging.getLogger(__name__)
BASELINES = Path(__file__).with_name("baselines.json")


def read_device_ids(path: Path) -> list[str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return [s for line in lines if (s := line.strip()) and not s.startswith("#")]


def baseline_for(device_id: str) -> dict[str, Any]:
    data = json.loads(BASELINES.read_text(encoding="utf-8"))
    default, override = data["default"], data.get(device_id, {})
    return default | override | {"ranges": default["ranges"] | override.get("ranges", {})}


async def register_certificate(
    session: AsyncSession, device_id: str, leaf: x509.Certificate
) -> bool:
    """Record a verified certificate. Never touches an existing row, so it cannot un-revoke."""
    serial = str(leaf.serial_number)
    if await session.get(Certificate, serial):
        return False
    session.add(
        Certificate(
            serial=serial,
            device_id=device_id,
            certificate_pem=leaf.public_bytes(serialization.Encoding.PEM).decode("ascii"),
            not_before=leaf.not_valid_before_utc,
            not_after=leaf.not_valid_after_utc,
        )
    )
    return True


async def seed_registry(session: AsyncSession, settings: Settings) -> None:
    root_pem = settings.mqtt_ca_cert_path.read_bytes()
    cert_dir = settings.mqtt_client_cert_path.parent / "devices"
    for device_id in read_device_ids(settings.device_list_path):
        if not await session.get(Device, device_id):
            session.add(Device(id=device_id, baseline=baseline_for(device_id)))
            await session.flush()
        try:
            pem = (cert_dir / f"{device_id}.crt").read_bytes()
            leaf = verify_device_certificate(pem, device_id, root_pem)
        except (OSError, CertificateError) as exc:
            log.warning("no usable bootstrap certificate for %s: %s", device_id, exc)
            continue
        if await register_certificate(session, device_id, leaf):
            log.info("registered certificate for %s", device_id)
    await session.commit()
