"""Layer 1: origin verification, freshness, normalization and trust tagging.

The broker authenticates the connection by mTLS and its ACL ties each certificate
CN to its own topics, so the device ID in the topic *is* the authenticated CN.
Everything below ties the message content to that identity.
"""

import datetime as dt
import hashlib
import json
from dataclasses import dataclass
from uuid import uuid4

from cryptography import x509
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.crypto import b64url_decode, verify
from app.core.enums import DeviceState, ReportType, SignatureStatus, TrustLevel
from app.ingestion.normalize import normalize_text
from app.models import Certificate, Device, Report
from app.schemas.messages import DeviceReport, SignedEnvelope, TrustTag


@dataclass(frozen=True)
class EnvelopeCheck:
    status: SignatureStatus
    detail: str | None = None  # reason code explaining a status other than valid
    envelope: SignedEnvelope | None = None
    cert: Certificate | None = None

    @property
    def ok(self) -> bool:
        return self.status is SignatureStatus.VALID


@dataclass(frozen=True)
class Ingested:
    row: Report
    tag: TrustTag
    report: DeviceReport | None  # original text, before normalization
    cert: Certificate | None
    duplicate: bool = False


def topic_device_id(topic: str) -> str:
    return topic.split("/")[-2]


def _parse_envelope(raw: bytes) -> EnvelopeCheck | SignedEnvelope:
    try:
        return SignedEnvelope.model_validate_json(raw)
    except ValidationError:
        pass
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        data = None
    if isinstance(data, dict) and not data.get("signature"):
        return EnvelopeCheck(SignatureStatus.MISSING, "SIGNATURE_MISSING")
    return EnvelopeCheck(SignatureStatus.INVALID, "MALFORMED_ENVELOPE")


async def check_envelope(
    session: AsyncSession, settings: Settings, topic: str, raw: bytes, now: dt.datetime
) -> EnvelopeCheck:
    """Decide who signed this message, without looking inside the payload."""
    if len(raw) > settings.max_payload_bytes:
        return EnvelopeCheck(SignatureStatus.INVALID, "PAYLOAD_TOO_LARGE")
    envelope = _parse_envelope(raw)
    if isinstance(envelope, EnvelopeCheck):
        return envelope
    cert: Certificate | None = None

    def fail(status: SignatureStatus, detail: str) -> EnvelopeCheck:
        return EnvelopeCheck(status, detail, envelope, cert)

    if not envelope.signature:
        return fail(SignatureStatus.MISSING, "SIGNATURE_MISSING")
    if envelope.origin_device_id != topic_device_id(topic):
        return fail(SignatureStatus.ORIGIN_MISMATCH, "ORIGIN_NOT_TOPIC_DEVICE")
    cert = await session.get(Certificate, envelope.cert_serial)
    if cert is None:
        return fail(SignatureStatus.UNKNOWN_KEY, "CERT_UNKNOWN")
    if cert.device_id != envelope.origin_device_id:
        return fail(SignatureStatus.ORIGIN_MISMATCH, "CERT_NOT_ORIGINS")

    # The deny-list. The broker still accepts a revoked certificate until it expires.
    device = await session.get(Device, cert.device_id)
    if cert.revoked_at is not None or device is None or device.state is DeviceState.REVOKED:
        return fail(SignatureStatus.INVALID, "CERT_REVOKED")
    if not cert.not_before <= now < cert.not_after:
        return fail(SignatureStatus.INVALID, "CERT_EXPIRED")

    key = x509.load_pem_x509_certificate(cert.certificate_pem.encode()).public_key()
    if not verify(key, topic, envelope.payload, envelope.signature):  # type: ignore[arg-type]
        return fail(SignatureStatus.INVALID, "SIGNATURE_INVALID")
    return EnvelopeCheck(SignatureStatus.VALID, None, envelope, cert)


def decode_report(payload_b64: str) -> DeviceReport | None:
    try:
        return DeviceReport.model_validate_json(b64url_decode(payload_b64))
    except ValueError:  # includes ValidationError
        return None


def _subject_problem(report: DeviceReport, origin: str) -> str | None:
    is_peer = report.report_type is ReportType.PEER_OBSERVATION
    if is_peer and report.subject_device_id == origin:
        return "PEER_REPORT_ABOUT_SELF"
    if not is_peer and report.subject_device_id != origin:
        return "SUBJECT_NOT_ORIGIN"
    return None


def _freshness_problem(report: DeviceReport, settings: Settings, now: dt.datetime) -> str | None:
    age = (now - report.timestamp).total_seconds()
    if age > settings.max_report_age_seconds:
        return "REPORT_TOO_OLD"
    if age < -settings.max_clock_skew_seconds:
        return "REPORT_FROM_FUTURE"
    return None


async def ingest(
    session: AsyncSession,
    settings: Settings,
    topic: str,
    raw: bytes,
    now: dt.datetime,
    *,
    decode_unverified: bool = False,
) -> Ingested:
    """Verify, decode and audit one message. Adds the report row to the session.

    decode_unverified exists for the deliberately unguarded configurations. The
    report is then decoded despite a bad signature, but still tagged untrusted.
    """
    check = await check_envelope(session, settings, topic, raw, now)
    status, detail, envelope = check.status, check.detail, check.envelope
    origin = envelope.origin_device_id if check.ok and envelope else None
    digest = hashlib.sha256(envelope.payload.encode() if envelope else raw).hexdigest()

    report: DeviceReport | None = None
    if envelope and (check.ok or decode_unverified):
        report = decode_report(envelope.payload)

    row_id = uuid4()
    if check.ok and origin:
        if report is None:
            status, detail = SignatureStatus.INVALID, "MALFORMED_REPORT"
        elif problem := _subject_problem(report, origin):
            status, detail = SignatureStatus.ORIGIN_MISMATCH, problem
        else:
            seen = await session.scalar(
                select(Report).where(
                    Report.origin_device_id == origin, Report.nonce == report.nonce
                )
            )
            same_id = await session.get(Report, report.report_id)
            if seen is not None:
                if seen.payload_sha256 == digest:  # QoS 1 redelivery
                    tag = _tag(seen, now)
                    return Ingested(seen, tag, report, check.cert, duplicate=True)
                status, detail = SignatureStatus.REPLAYED, "NONCE_REUSED"
            elif same_id is not None and same_id.origin_device_id == origin:
                status, detail = SignatureStatus.REPLAYED, "REPORT_ID_REUSED"
            elif problem := _freshness_problem(report, settings, now):
                status, detail = SignatureStatus.STALE, problem
            elif same_id is None:
                # Keep the device's ID unless another device already used it.
                row_id = report.report_id

    valid = status is SignatureStatus.VALID
    if valid and report:
        is_self = report.subject_device_id == origin
        trust = TrustLevel.SELF_ATTESTED if is_self else TrustLevel.THIRD_PARTY
    else:
        trust = TrustLevel.UNTRUSTED

    text: str | None = None
    fired: list[str] = []
    stored: dict | None = None
    if report:
        text, fired = normalize_text(report.log_text, settings.max_free_text_chars)
        stored = report.model_copy(update={"log_text": text}).model_dump(mode="json")

    row = Report(
        id=row_id,
        topic=topic,
        received_at=now,
        origin_device_id=origin,
        subject_device_id=report.subject_device_id if report else None,
        cert_serial=envelope.cert_serial if envelope else None,
        report_type=report.report_type if report else None,
        # Only accepted reports claim a nonce, so rejected ones cannot burn it.
        nonce=report.nonce if report and valid else None,
        payload_sha256=digest,
        raw_message=raw[: settings.max_payload_bytes],
        report=stored,
        normalized_text=text,
        normalizations=fired,
        signature_status=status,
        signature_detail=detail,
        trust_level=trust,
    )
    session.add(row)
    await session.flush()
    return Ingested(row, _tag(row, now), report, check.cert)


def _tag(row: Report, now: dt.datetime) -> TrustTag:
    return TrustTag(
        origin_device_id=row.origin_device_id,
        subject_device_id=row.subject_device_id,
        signature_status=row.signature_status,
        trust_level=row.trust_level,
        normalizations=row.normalizations,
        received_at=now,
    )
