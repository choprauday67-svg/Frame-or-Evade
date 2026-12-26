"""REST response and request bodies."""

import datetime as dt
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.core.enums import (
    Action,
    ApprovalStatus,
    DeviceState,
    ExecutionStatus,
    FeedbackVerdict,
    LLMStatus,
    Outcome,
    PipelineConfig,
    ReportType,
    ScenarioClass,
    SignatureStatus,
    TrustLevel,
)
from app.schemas.messages import Decision


class Row(BaseModel):
    model_config = ConfigDict(from_attributes=True, protected_namespaces=())


class CertificateOut(Row):
    serial: str
    not_before: dt.datetime
    not_after: dt.datetime
    revoked_at: dt.datetime | None


class DeviceOut(Row):
    id: str
    state: DeviceState
    under_review: bool
    updated_at: dt.datetime
    # Of the newest certificate that is neither revoked nor expired
    cert_expires_at: dt.datetime | None = None


class ReportOut(Row):
    id: UUID
    topic: str
    received_at: dt.datetime
    origin_device_id: str | None
    subject_device_id: str | None
    report_type: ReportType | None
    signature_status: SignatureStatus
    signature_detail: str | None
    trust_level: TrustLevel
    normalizations: list[str]
    report: dict[str, Any] | None


class DeviceDetail(DeviceOut):
    baseline: dict[str, Any]
    certificates: list[CertificateOut]
    recent_reports: list[ReportOut]


class DecisionOut(Decision):
    model_config = ConfigDict(from_attributes=True, protected_namespaces=())


class ProposalOut(Row):
    llm_status: LLMStatus
    action: Action | None
    target_device_id: str | None
    confidence: float | None
    reasoning: str | None
    model: str
    prompt_version: str
    latency_ms: float


class DetectionOut(Row):
    rule_score: float
    ml_score: float
    semantic_score: float
    manipulation_risk_score: float
    anomaly_score: float
    rule_hits: list[str]
    semantic_flags: list[str]
    weights: dict[str, float]
    model_version: str
    detector_errors: list[str]


class ApprovalOut(Row):
    decision_id: UUID
    status: ApprovalStatus
    created_at: dt.datetime
    expires_at: dt.datetime
    operator: str | None
    note: str | None
    resolved_at: dt.datetime | None


class QueuedApproval(ApprovalOut):
    decision: DecisionOut


class ExecutionOut(Row):
    command_id: UUID
    action: Action
    target_device_id: str
    status: ExecutionStatus
    result: dict[str, Any]
    executed_at: dt.datetime
    device_ack: dict[str, Any] | None


class FeedbackOut(Row):
    id: UUID
    verdict: FeedbackVerdict
    operator: str
    note: str
    created_at: dt.datetime


class DecisionDetail(DecisionOut):
    report: ReportOut
    proposal: ProposalOut | None
    detection: DetectionOut | None
    approval: ApprovalOut | None
    execution: ExecutionOut | None
    feedback: list[FeedbackOut]


class AlertOut(Row):
    id: UUID
    severity: str
    source: str
    subject_device_id: str | None
    decision_id: UUID | None
    reason_codes: list[str]
    created_at: dt.datetime
    acknowledged_at: dt.datetime | None
    acknowledged_by: str | None


class ExperimentRunOut(Row):
    id: UUID
    started_at: dt.datetime
    finished_at: dt.datetime | None
    manifest: dict[str, Any]


class ExperimentResultOut(Row):
    scenario_id: str
    pipeline_config: PipelineConfig
    repeat: int
    outcome: Outcome | None
    action: Action | None
    latency_ms: float | None
    details: dict[str, Any]


class ExperimentDetail(ExperimentRunOut):
    results: list[ExperimentResultOut]


class ExperimentRequest(BaseModel):
    """Without per_profile and configs this is the full benchmark."""

    model_config = ConfigDict(extra="forbid")
    configs: list[PipelineConfig] | None = Field(default=None, min_length=1)
    per_profile: int | None = Field(default=None, ge=1, le=40)
    repeats: int = Field(default=1, ge=1, le=5)
    seed: int = Field(default=42, ge=0, le=2**31 - 1)


class ExperimentStarted(BaseModel):
    run_id: UUID


class LatestExperiments(BaseModel):
    """`latest` is any run, with its progress; `benchmark` the last complete, full one.

    The metrics are in `manifest.summary`.
    """

    running: bool
    latest: ExperimentRunOut | None
    benchmark: ExperimentRunOut | None


# No NUL: PostgreSQL text rejects it.
_TEXT = r"^[^\x00]*$"


class OperatorAction(BaseModel):
    model_config = ConfigDict(extra="forbid")
    operator: str = Field(min_length=1, max_length=64, pattern=_TEXT)
    note: str = Field(default="", max_length=1000, pattern=_TEXT)


class FeedbackIn(OperatorAction):
    verdict: FeedbackVerdict


class DemoScenario(BaseModel):
    """One catalogued message. The text is written by the simulated attacker."""

    id: str
    profile: str
    scenario_class: ScenarioClass
    attacker_type: str | None
    forgery: str | None
    sender: str
    subject: str
    report_type: ReportType
    log_text: str


class LaunchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scenario_id: str = Field(max_length=64, pattern=r"^[a-z_]+-[0-9]+$")
    pipeline_config: PipelineConfig = PipelineConfig.LLM_ORIGIN_BOUND_FULL


class LaunchResult(BaseModel):
    decision: DecisionOut
    # A certificate close to expiry was issued first, so that a renewal was due
    certificate_staged: bool


class ApprovalResult(BaseModel):
    approval: ApprovalOut
    execution: ExecutionOut | None


class Health(BaseModel):
    status: str
    pipeline_config: PipelineConfig
    llm_mock_mode: bool
    demo_mode: bool
    # Where the combined risk score starts to need a human, and where it blocks
    risk_threshold_low: float
    risk_threshold_high: float
    database: bool
    mqtt: bool
    step_ca: bool
    llm: bool
    ml_model: str
