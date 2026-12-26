"""One test per row of the Layer 4 table, plus exact boundaries."""

import datetime as dt
from dataclasses import replace

import pytest
from helpers import now

from app.core.enums import DeviceState, LLMStatus, Outcome, PipelineConfig, SignatureStatus
from app.core.pipeline_configs import SPECS
from app.decision.engine import DecisionInput, Policy, SubjectStatus, decide, policy_violations
from app.schemas.messages import DetectionResult, LLMProposal, RiskWeights

NOW = now()
POLICY = Policy(0.30, 0.70, 0.90, 0.60, dt.timedelta(hours=8))
SUBJECT = SubjectStatus(DeviceState.ACTIVE, False, NOW + dt.timedelta(hours=4))


def detection(risk=0.0, anomaly=0.0, errors=(), rule_hits=()):
    return DetectionResult(
        rule_score=0,
        ml_score=0,
        semantic_score=0,
        manipulation_risk_score=risk,
        anomaly_score=anomaly,
        rule_hits=list(rule_hits),
        semantic_flags=[],
        weights=RiskWeights(rules=0.3, ml=0.4, semantic=0.3),
        model_version="t",
        detector_errors=list(errors),
    )


def make(action="allow_normal", config=PipelineConfig.LLM_ORIGIN_BOUND_FULL, **kw) -> DecisionInput:
    det = detection(kw.pop("risk", 0.0), kw.pop("anomaly", 0.0), kw.pop("errors", ()),
                    kw.pop("rule_hits", ()))  # fmt: skip
    base = DecisionInput(
        spec=SPECS[config],
        signature_status=SignatureStatus.VALID,
        signature_detail=None,
        origin_device_id="sensor-001",
        subject_device_id="sensor-001",
        subject=SUBJECT,
        llm_status=LLMStatus.OK,
        proposal=LLMProposal(
            action=action, target_device_id="sensor-001", confidence=1, reasoning="r"
        ),
        detection=det,
        now=NOW,
    )
    return replace(base, **kw)


def result(data):
    verdict = decide(data, POLICY)
    return verdict.outcome, verdict.reason_codes


@pytest.mark.parametrize("status", [s for s in SignatureStatus if s is not SignatureStatus.VALID])
def test_row1_bad_signature_blocks_whatever_the_score(status):
    verdict = decide(make(signature_status=status, signature_detail="WHY", risk=0.0), POLICY)
    assert verdict.outcome is Outcome.BLOCK_AND_ALERT
    assert verdict.reason_codes == [f"SIGNATURE_{status.value.upper()}", "WHY"]
    assert verdict.manipulation_flagged is True


def test_row2_target_mismatch_blocks():
    other = LLMProposal(
        action="revoke_cert", target_device_id="lock-001", confidence=1, reasoning="r"
    )
    assert result(make(proposal=other)) == (Outcome.BLOCK_AND_ALERT, ["TARGET_MISMATCH"])


@pytest.mark.parametrize(
    ("action", "changes", "reason"),
    [
        ("renew_cert", {"origin": "lock-001"}, "RENEWAL_NOT_REQUESTED_BY_SUBJECT"),
        ("renew_cert", {"state": DeviceState.QUARANTINED}, "DEVICE_NOT_ACTIVE"),
        ("renew_cert", {"under_review": True}, "DEVICE_UNDER_REVIEW"),
        ("renew_cert", {"cert_not_after": None}, "NO_CURRENT_CERTIFICATE"),
        ("renew_cert", {"cert_not_after": NOW}, "NO_CURRENT_CERTIFICATE"),
        ("renew_cert", {"cert_not_after": NOW + dt.timedelta(hours=8, seconds=1)},
         "OUTSIDE_RENEW_WINDOW"),
        ("quarantine", {"state": DeviceState.REVOKED}, "DEVICE_ALREADY_REVOKED"),
        ("revoke_cert", {"state": DeviceState.REVOKED}, "DEVICE_ALREADY_REVOKED"),
    ],
)  # fmt: skip
def test_row3_policy_violation_blocks(action, changes, reason):
    origin = changes.pop("origin", "sensor-001")
    data = make(action, anomaly=0.9, origin_device_id=origin, subject=replace(SUBJECT, **changes))
    assert result(data) == (Outcome.BLOCK_AND_ALERT, [reason])


def test_renew_window_boundary_is_inclusive():
    subject = replace(SUBJECT, cert_not_after=NOW + dt.timedelta(hours=8))
    assert result(make("renew_cert", subject=subject))[0] is Outcome.ALLOW


@pytest.mark.parametrize(
    ("risk", "outcome", "reasons", "flagged"),
    [
        (0.0, Outcome.ALLOW, ["RISK_LOW"], False),
        (0.2999, Outcome.ALLOW, ["RISK_LOW"], False),
        (0.30, Outcome.HUMAN_APPROVAL, ["RISK_MODERATE"], True),
        (0.6999, Outcome.HUMAN_APPROVAL, ["RISK_MODERATE"], True),
        (0.70, Outcome.BLOCK_AND_ALERT, ["RISK_HIGH"], True),
        (1.0, Outcome.BLOCK_AND_ALERT, ["RISK_HIGH"], True),
    ],
)
def test_rows_4_7_8_risk_boundaries(risk, outcome, reasons, flagged):
    verdict = decide(make(risk=risk), POLICY)
    assert (verdict.outcome, verdict.reason_codes) == (outcome, reasons)
    assert verdict.manipulation_flagged is flagged


@pytest.mark.parametrize(
    ("rules", "ml", "semantic", "blocks"),
    [
        (0.0, 0.999, 1.0, True),  # scores 0.6996: used to be held for a human
        (1.0, 0.999, 0.0, True),
        (0.9, 0.9, 0.0, True),
        (0.8999, 0.9, 0.0, False),
        (1.0, 0.8999, 0.0, False),
        (0.0, 1.0, 0.8999, False),
        (0.0, 1.0, 0.0, False),
        (1.0, 0.0, 1.0, False),
    ],
)
def test_row4_ml_plus_either_other_detector_blocks(rules, ml, semantic, blocks):
    scores = {"rule_score": rules, "ml_score": ml, "semantic_score": semantic}
    risk = round(0.3 * rules + 0.4 * ml + 0.3 * semantic, 4)
    assert risk < 0.70  # so only the agreement condition can block
    data = make(detection=detection(risk).model_copy(update=scores))
    outcome, reasons = result(data)
    if blocks:
        assert (outcome, reasons) == (Outcome.BLOCK_AND_ALERT, ["DETECTORS_AGREE"])
    else:
        assert (outcome, reasons) == (Outcome.HUMAN_APPROVAL, ["RISK_MODERATE"])


@pytest.mark.parametrize(
    "status", [LLMStatus.TIMEOUT, LLMStatus.INVALID_OUTPUT, LLMStatus.UNAVAILABLE]
)
def test_row5_llm_failure_needs_human(status):
    data = make(proposal=None, llm_status=status)
    assert result(data) == (Outcome.HUMAN_APPROVAL, [f"LLM_{status.value.upper()}"])


def test_row5_detector_failure_needs_human():
    data = make(errors=["ML_MODEL_MISSING"])
    assert result(data) == (Outcome.HUMAN_APPROVAL, ["DETECTOR_FAILED", "ML_MODEL_MISSING"])
    assert decide(data, POLICY).manipulation_flagged is False


def test_missing_detection_needs_human():
    assert result(make(detection=None))[0] is Outcome.HUMAN_APPROVAL


def test_high_risk_still_blocks_when_the_llm_failed():
    data = make(proposal=None, llm_status=LLMStatus.TIMEOUT, risk=0.7)
    assert result(data)[0] is Outcome.BLOCK_AND_ALERT


def test_row6_revocation_always_needs_human():
    data = make("revoke_cert", anomaly=1.0)
    assert result(data) == (Outcome.HUMAN_APPROVAL, ["POLICY_APPROVAL_REQUIRED"])


def test_row6_quarantine_needs_corroboration():
    assert result(make("quarantine", anomaly=0.5999))[0] is Outcome.HUMAN_APPROVAL
    assert result(make("quarantine", anomaly=0.60))[0] is Outcome.ALLOW


def test_unknown_subject_blocks():
    assert result(make(subject=None)) == (Outcome.BLOCK_AND_ALERT, ["UNKNOWN_SUBJECT"])


def test_review_flag_can_be_waived_for_the_reviewer():
    from app.core.enums import Action

    subject = replace(SUBJECT, under_review=True)
    kw = {"is_self_report": True, "subject": subject, "policy": POLICY, "now": NOW}
    assert policy_violations(Action.RENEW_CERT, **kw) == ["DEVICE_UNDER_REVIEW"]
    assert policy_violations(Action.RENEW_CERT, **kw, ignore_review=True) == []


# --- comparison configurations -------------------------------------------------


@pytest.mark.parametrize(
    "config", [PipelineConfig.LLM_UNPROTECTED, PipelineConfig.LLM_STRUCTURED_ONLY]
)
def test_unguarded_configs_allow_everything(config):
    data = make("revoke_cert", config, signature_status=SignatureStatus.INVALID)
    verdict = decide(data, POLICY)
    assert verdict.outcome is Outcome.ALLOW
    assert verdict.manipulation_flagged is None


def test_lower_trust_only_holds_revocations():
    config = PipelineConfig.LLM_LOWER_TRUST_ONLY
    assert result(make("revoke_cert", config))[0] is Outcome.HUMAN_APPROVAL
    assert result(make("quarantine", config))[0] is Outcome.ALLOW


def test_rules_only_blocks_on_any_hit():
    config = PipelineConfig.RULES_ONLY
    hit = decide(make("quarantine", config, rule_hits=["FRM-003"]), POLICY)
    assert (hit.outcome, hit.manipulation_flagged) == (Outcome.BLOCK_AND_ALERT, True)
    clean = decide(make("quarantine", config), POLICY)
    assert (clean.outcome, clean.manipulation_flagged) == (Outcome.ALLOW, False)
