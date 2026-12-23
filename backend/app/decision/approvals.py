"""The operator side of Layer 4: resolving queued decisions."""

import datetime as dt
from uuid import UUID

from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from app.context import load_subject
from app.core.config import Settings
from app.core.enums import ApprovalStatus
from app.decision.engine import Policy, policy_violations
from app.models import Approval, Certificate, DecisionRow, Report


class ApprovalNotFound(LookupError):
    pass


class ApprovalConflict(RuntimeError):
    pass


async def expire_old(session: AsyncSession, now: dt.datetime) -> None:
    await session.execute(
        update(Approval)
        .where(Approval.status == ApprovalStatus.PENDING, Approval.expires_at <= now)
        .values(status=ApprovalStatus.EXPIRED, resolved_at=now)
    )


async def resolve(
    session: AsyncSession,
    settings: Settings,
    policy: Policy,
    decision_id: UUID,
    *,
    approve: bool,
    operator: str,
    note: str,
) -> Approval:
    """Record the operator's verdict and commit. Execution is a separate step."""
    now = dt.datetime.now(dt.UTC)
    await expire_old(session, now)
    approval = await session.get(Approval, decision_id, with_for_update=True)
    if approval is None:
        await session.commit()
        raise ApprovalNotFound("no such approval")
    if approval.status is not ApprovalStatus.PENDING:
        await session.commit()
        raise ApprovalConflict(f"already {approval.status}")
    if approve:
        problems = await _still_allowed(session, settings, policy, decision_id, now)
        if problems:
            await session.rollback()
            raise ApprovalConflict(", ".join(problems))
    approval.status = ApprovalStatus.APPROVED if approve else ApprovalStatus.REJECTED
    approval.operator, approval.note, approval.resolved_at = operator, note, now
    await session.commit()
    return approval


async def _still_allowed(
    session: AsyncSession,
    settings: Settings,
    policy: Policy,
    decision_id: UUID,
    now: dt.datetime,
) -> list[str]:
    """Repeat decision rows 1-3: the world may have changed while this was queued."""
    decision = await session.get_one(DecisionRow, decision_id)
    if decision.action is None or decision.target_device_id is None:
        return ["NO_ACTION_TO_APPROVE"]
    report = await session.get_one(Report, decision.report_id)
    if decision.target_device_id != report.subject_device_id:
        return ["TARGET_MISMATCH"]
    signer = await session.get(Certificate, report.cert_serial)
    if signer is None or signer.revoked_at is not None:
        return ["SIGNING_CERT_REVOKED"]
    subject = await load_subject(session, settings, decision.target_device_id, now)
    if subject is None:
        return ["UNKNOWN_SUBJECT"]
    return policy_violations(
        decision.action,
        is_self_report=report.origin_device_id == report.subject_device_id,
        subject=subject.status,
        policy=policy,
        now=now,
        # Holding this very report may have set the flag, and the person approving
        # it is the reviewer. It still blocks every later renewal until cleared.
        ignore_review=True,
    )
