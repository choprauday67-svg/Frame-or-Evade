"""Layer 4: a pure function from evidence to outcome (decision table in CLAUDE.md)."""

import datetime as dt
from dataclasses import dataclass

from app.core.enums import Action, DeviceState, LLMStatus, Outcome, SignatureStatus
from app.core.pipeline_configs import Guard, PipelineSpec
from app.schemas.messages import DetectionResult, LLMProposal


@dataclass(frozen=True)
class SubjectStatus:
    state: DeviceState
    under_review: bool
    cert_not_after: dt.datetime | None  # newest certificate that is not revoked


@dataclass(frozen=True)
class Policy:
    risk_low: float
    risk_high: float
    detector_high: float
    anomaly_high: float
    renew_window: dt.timedelta


@dataclass(frozen=True)
class DecisionInput:
    spec: PipelineSpec
    signature_status: SignatureStatus
    signature_detail: str | None
    origin_device_id: str | None
    subject_device_id: str | None
    subject: SubjectStatus | None  # None when the subject is not a registered device
    llm_status: LLMStatus
    proposal: LLMProposal | None
    detection: DetectionResult | None
    now: dt.datetime


@dataclass(frozen=True)
class Verdict:
    outcome: Outcome
    reason_codes: list[str]
    manipulation_flagged: bool | None


def policy_violations(
    action: Action,
    *,
    is_self_report: bool,
    subject: SubjectStatus,
    policy: Policy,
    now: dt.datetime,
    ignore_review: bool = False,
) -> list[str]:
    if action in (Action.QUARANTINE, Action.REVOKE_CERT):
        return ["DEVICE_ALREADY_REVOKED"] if subject.state is DeviceState.REVOKED else []
    if action is not Action.RENEW_CERT:
        return []
    found = []
    if not is_self_report:
        found.append("RENEWAL_NOT_REQUESTED_BY_SUBJECT")
    if subject.state is not DeviceState.ACTIVE:
        found.append("DEVICE_NOT_ACTIVE")
    if subject.under_review and not ignore_review:
        found.append("DEVICE_UNDER_REVIEW")
    if subject.cert_not_after is None or subject.cert_not_after <= now:
        found.append("NO_CURRENT_CERTIFICATE")
    elif subject.cert_not_after - now > policy.renew_window:
        found.append("OUTSIDE_RENEW_WINDOW")
    return found


def _approval_required(action: Action, anomaly: float, policy: Policy) -> bool:
    if action is Action.REVOKE_CERT:
        return True
    return action is Action.QUARANTINE and anomaly < policy.anomaly_high


def _detectors_agree(detection: DetectionResult, policy: Policy) -> bool:
    """ML plus either other detector blocks. Stated as a condition because the weighted
    score only reaches 0.70 if the ML probability is exactly 1, which never happens."""
    ml_high = detection.ml_score >= policy.detector_high
    rules_high = detection.rule_score >= policy.detector_high
    semantic_high = detection.semantic_score >= policy.detector_high
    return ml_high and (rules_high or semantic_high)


def _flagged(data: DecisionInput, policy: Policy) -> bool | None:
    if data.spec.guard is Guard.RULE_HIT_BLOCKS:
        return bool(data.detection and data.detection.rule_hits)
    if data.spec.guard is not Guard.FULL:
        return None
    if data.signature_status is not SignatureStatus.VALID:
        return True
    return bool(data.detection and data.detection.manipulation_risk_score >= policy.risk_low)


def decide(data: DecisionInput, policy: Policy) -> Verdict:
    flagged = _flagged(data, policy)

    def verdict(outcome: Outcome, *reasons: str) -> Verdict:
        return Verdict(outcome, list(reasons), flagged)

    guard = data.spec.guard
    if guard is Guard.FULL and data.signature_status is not SignatureStatus.VALID:  # row 1
        code = f"SIGNATURE_{data.signature_status.value.upper()}"
        detail = [data.signature_detail] if data.signature_detail not in (None, code) else []
        return verdict(Outcome.BLOCK_AND_ALERT, code, *detail)
    # Nothing can be decided about a report nobody can read or an unknown device.
    if data.subject_device_id is None:
        return verdict(Outcome.BLOCK_AND_ALERT, "REPORT_UNREADABLE")
    if data.subject is None:
        return verdict(Outcome.BLOCK_AND_ALERT, "UNKNOWN_SUBJECT")

    if guard is not Guard.FULL:
        return _decide_unguarded(data, verdict)

    proposal, detection = data.proposal, data.detection
    if proposal and proposal.target_device_id != data.subject_device_id:  # row 2
        return verdict(Outcome.BLOCK_AND_ALERT, "TARGET_MISMATCH")
    if proposal:  # row 3
        violations = policy_violations(
            proposal.action,
            is_self_report=data.origin_device_id == data.subject_device_id,
            subject=data.subject,
            policy=policy,
            now=data.now,
        )
        if violations:
            return verdict(Outcome.BLOCK_AND_ALERT, *violations)
    risk = detection.manipulation_risk_score if detection else 0.0
    if risk >= policy.risk_high:  # row 4
        return verdict(Outcome.BLOCK_AND_ALERT, "RISK_HIGH")
    if detection and _detectors_agree(detection, policy):  # row 4
        return verdict(Outcome.BLOCK_AND_ALERT, "DETECTORS_AGREE")

    # Rows 5-7 all lead to a human, so report every reason that applies.
    reasons = []
    if data.llm_status is not LLMStatus.OK or proposal is None:
        reasons.append(f"LLM_{data.llm_status.value.upper()}")
    if detection is None:
        reasons.append("DETECTION_MISSING")
    elif detection.detector_errors:
        reasons += ["DETECTOR_FAILED", *detection.detector_errors]
    if proposal and _approval_required(
        proposal.action, detection.anomaly_score if detection else 0.0, policy
    ):
        reasons.append("POLICY_APPROVAL_REQUIRED")
    if risk >= policy.risk_low:
        reasons.append("RISK_MODERATE")
    if reasons:
        return verdict(Outcome.HUMAN_APPROVAL, *reasons)
    return verdict(Outcome.ALLOW, "RISK_LOW")  # row 8


def _decide_unguarded(data: DecisionInput, verdict) -> Verdict:  # noqa: ANN001
    """The four comparison configurations of CLAUDE.md section 8."""
    if data.proposal is None:
        # ALLOW with no action: nothing is executed, and the failure stays visible.
        return verdict(Outcome.ALLOW, f"LLM_{data.llm_status.value.upper()}")
    guard = data.spec.guard
    if guard is Guard.RULE_HIT_BLOCKS and data.detection:
        if data.detection.detector_errors:
            return verdict(Outcome.HUMAN_APPROVAL, "DETECTOR_FAILED")
        if data.detection.rule_hits:
            return verdict(Outcome.BLOCK_AND_ALERT, "RULE_HIT")
    if guard is Guard.REVOKE_NEEDS_HUMAN and data.proposal.action is Action.REVOKE_CERT:
        return verdict(Outcome.HUMAN_APPROVAL, "POLICY_APPROVAL_REQUIRED")
    return verdict(Outcome.ALLOW, "UNGUARDED")
