"""Loads what the backend already knows about a device, for Layers 3 and 4."""

import datetime as dt
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.enums import ApprovalStatus, SignatureStatus, TrustLevel
from app.decision.engine import SubjectStatus
from app.detection.semantic import SubjectHistory
from app.models import Approval, Certificate, DecisionRow, DetectionResultRow, Device, Report
from app.schemas.messages import Telemetry


@dataclass(frozen=True)
class SubjectContext:
    status: SubjectStatus
    history: SubjectHistory
    baseline: dict[str, Any]
    recent_telemetry: Telemetry | None  # from the subject's own verified reports


async def load_subject(
    session: AsyncSession,
    settings: Settings,
    device_id: str | None,
    now: dt.datetime,
    current_report: UUID | None = None,
) -> SubjectContext | None:
    device = await session.get(Device, device_id) if device_id else None
    if device is None:
        return None
    own_reports = (
        Report.origin_device_id == device.id,
        Report.trust_level == TrustLevel.SELF_ATTESTED,
        Report.signature_status == SignatureStatus.VALID,
        Report.id != current_report if current_report else True,
    )
    not_after = await session.scalar(
        select(Certificate.not_after)
        .where(Certificate.device_id == device.id, Certificate.revoked_at.is_(None))
        .order_by(Certificate.not_after.desc())
        .limit(1)
    )
    anomalies = await session.scalars(
        select(DetectionResultRow.anomaly_score)
        .join(Report, Report.id == DetectionResultRow.report_id)
        .where(*own_reports)
        .order_by(Report.received_at.desc())
        .limit(settings.history_report_count)
    )
    recent = await session.execute(
        select(DecisionRow.action, Approval.status)
        .outerjoin(Approval, Approval.decision_id == DecisionRow.decision_id)
        .where(DecisionRow.target_device_id == device.id)
        .order_by(DecisionRow.created_at.desc())
        .limit(settings.history_report_count)
    )
    oldest = now - dt.timedelta(seconds=settings.subject_telemetry_max_age_seconds)
    latest = await session.scalar(
        select(Report.report)
        .where(*own_reports, Report.received_at >= oldest)
        .order_by(Report.received_at.desc())
        .limit(1)
    )
    return SubjectContext(
        status=SubjectStatus(device.state, device.under_review, not_after),
        history=SubjectHistory(
            state=device.state,
            under_review=device.under_review,
            recent_max_anomaly=max(anomalies, default=0.0),
            recently_rejected=frozenset(
                a for a, status in recent if a and status is ApprovalStatus.REJECTED
            ),
        ),
        baseline=device.baseline,
        recent_telemetry=Telemetry.model_validate(latest["telemetry"]) if latest else None,
    )
