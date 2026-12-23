"""Canonical message schemas (CLAUDE.md section 5)."""

import datetime as dt
from typing import Annotated, Any, Literal, Self
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints, model_validator

from app.core.enums import (
    Action,
    Outcome,
    PipelineConfig,
    ReportType,
    SignatureStatus,
    TrustLevel,
)

DEVICE_ID_PATTERN = r"^[a-z0-9]+(-[a-z0-9]+)*$"
DeviceId = Annotated[str, StringConstraints(pattern=DEVICE_ID_PATTERN, max_length=64)]
Score = Annotated[float, Field(ge=0, le=1)]
Number = Annotated[float, Field(allow_inf_nan=False)]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, protected_namespaces=())


class SignedEnvelope(Strict):
    schema_version: Literal["1.0"]
    origin_device_id: DeviceId
    cert_serial: Annotated[str, StringConstraints(pattern=r"^[0-9]{1,50}$")]
    alg: Literal["ES256"]
    payload: str
    signature: str


class Telemetry(Strict):
    cpu_pct: Number
    mem_pct: Number
    temperature_c: Number
    net_tx_kbps: Number
    failed_auth_count: Annotated[int, Field(ge=-(2**31), lt=2**31)]
    open_ports: Annotated[list[Annotated[int, Field(ge=0, le=65535)]], Field(max_length=64)]
    # Tight patterns so these fields cannot carry prose to the LLM.
    firmware_version: Annotated[str, StringConstraints(pattern=r"^[0-9A-Za-z.+-]{1,32}$")]
    firmware_hash: Annotated[str, StringConstraints(pattern=r"^sha256:[0-9a-f]{64}$")]


class DeviceReport(Strict):
    report_id: UUID
    report_type: ReportType
    subject_device_id: DeviceId
    timestamp: AwareDatetime
    nonce: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{22}$")]
    telemetry: Telemetry | None
    log_text: str

    @model_validator(mode="after")
    def _telemetry_presence(self) -> Self:
        is_peer = self.report_type is ReportType.PEER_OBSERVATION
        if is_peer != (self.telemetry is None):
            raise ValueError("telemetry must be null in peer reports and present otherwise")
        return self


class DeviceAck(Strict):
    """Reply to a DeviceCommand. After a renewal it carries the new public certificate."""

    command_id: UUID
    status: Literal["succeeded", "failed"]
    timestamp: AwareDatetime
    certificate_pem: Annotated[str, StringConstraints(max_length=8192)] | None = None
    detail: Annotated[str, StringConstraints(max_length=500)] = ""


class TrustTag(Strict):
    origin_device_id: str | None
    subject_device_id: str | None
    signature_status: SignatureStatus
    trust_level: TrustLevel
    normalizations: list[str]
    received_at: dt.datetime


class LLMProposal(Strict):
    action: Action
    target_device_id: DeviceId
    confidence: Score
    reasoning: Annotated[str, StringConstraints(max_length=500)]


class RiskWeights(Strict):
    rules: Score
    ml: Score
    semantic: Score


class DetectionResult(Strict):
    rule_score: Score
    ml_score: Score
    semantic_score: Score
    manipulation_risk_score: Score
    anomaly_score: Score
    rule_hits: list[str]
    semantic_flags: list[str]
    weights: RiskWeights
    model_version: str
    detector_errors: list[str]


class Decision(Strict):
    decision_id: UUID
    report_id: UUID
    pipeline_config: PipelineConfig
    outcome: Outcome
    action: Action | None
    target_device_id: str | None
    manipulation_risk_score: Score | None
    manipulation_flagged: bool | None
    reason_codes: list[str]
    latency_ms: float
    created_at: dt.datetime


class DeviceCommand(Strict):
    command_id: UUID
    decision_id: UUID
    action: Action
    target_device_id: DeviceId
    issued_at: AwareDatetime
    expires_at: AwareDatetime
    params: dict[str, Any]


class CommandEnvelope(Strict):
    schema_version: Literal["1.0"] = "1.0"
    key_id: str
    alg: Literal["ES256"] = "ES256"
    payload: str
    signature: str
