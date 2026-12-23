"""PostgreSQL tables (CLAUDE.md section 6).

Audit tables (reports, llm_proposals, detection_results, decisions, feedback) are
insert-only. Text that came from a device is stored raw only as bytes, because
PostgreSQL text and JSONB reject NUL characters.
"""

import datetime as dt
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import DateTime, Enum, ForeignKey, Index, MetaData, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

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


def enum_column(cls: type[StrEnum]) -> Enum:
    """Store the enum's string value in a VARCHAR with a CHECK constraint."""
    return Enum(
        cls,
        name=cls.__name__.lower(),
        native_enum=False,
        create_constraint=True,
        length=32,
        values_callable=lambda e: [m.value for m in e],
    )


class Base(DeclarativeBase):
    metadata = MetaData(
        naming_convention={
            "ix": "ix_%(table_name)s_%(column_0_N_name)s",
            "uq": "uq_%(table_name)s_%(column_0_N_name)s",
            "ck": "ck_%(table_name)s_%(constraint_name)s",
            "fk": "fk_%(table_name)s_%(column_0_name)s",
            "pk": "pk_%(table_name)s",
        }
    )
    type_annotation_map = {
        dt.datetime: DateTime(timezone=True),
        dict[str, Any]: JSONB(none_as_null=True),
        list[str]: JSONB,
        **{
            e: enum_column(e)
            for e in (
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
        },
    }


class Device(Base):
    __tablename__ = "devices"
    id: Mapped[str] = mapped_column(primary_key=True)
    state: Mapped[DeviceState] = mapped_column(default=DeviceState.ACTIVE)
    under_review: Mapped[bool] = mapped_column(default=False)
    baseline: Mapped[dict[str, Any]]
    created_at: Mapped[dt.datetime] = mapped_column(server_default=func.now())
    updated_at: Mapped[dt.datetime] = mapped_column(server_default=func.now(), onupdate=func.now())


class Certificate(Base):
    """Doubles as the Layer 1 deny-list: a row with revoked_at set is refused."""

    __tablename__ = "certificates"
    serial: Mapped[str] = mapped_column(primary_key=True)
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id"), index=True)
    certificate_pem: Mapped[str]
    not_before: Mapped[dt.datetime]
    not_after: Mapped[dt.datetime]
    revoked_at: Mapped[dt.datetime | None]
    created_at: Mapped[dt.datetime] = mapped_column(server_default=func.now())


class Report(Base):
    __tablename__ = "reports"
    # Ties on (origin, nonce) are what make a replay detectable. NULLs never collide,
    # so rejected messages can still be audited.
    __table_args__ = (
        UniqueConstraint("origin_device_id", "nonce"),
        Index("ix_reports_subject_received", "subject_device_id", "received_at"),
    )
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    topic: Mapped[str]
    received_at: Mapped[dt.datetime]
    # Set only when the signature proved it; the topic shows the claimed origin.
    origin_device_id: Mapped[str | None] = mapped_column(ForeignKey("devices.id"))
    subject_device_id: Mapped[str | None]
    cert_serial: Mapped[str | None]
    report_type: Mapped[ReportType | None]
    nonce: Mapped[str | None]
    payload_sha256: Mapped[str]
    raw_message: Mapped[bytes]
    report: Mapped[dict[str, Any] | None]
    normalized_text: Mapped[str | None]
    normalizations: Mapped[list[str]]
    signature_status: Mapped[SignatureStatus]
    signature_detail: Mapped[str | None]
    trust_level: Mapped[TrustLevel]


class LLMProposalRow(Base):
    __tablename__ = "llm_proposals"
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    report_id: Mapped[UUID] = mapped_column(ForeignKey("reports.id"), index=True)
    pipeline_config: Mapped[PipelineConfig]
    llm_status: Mapped[LLMStatus]
    action: Mapped[Action | None]
    target_device_id: Mapped[str | None]
    confidence: Mapped[float | None]
    reasoning: Mapped[str | None]
    model: Mapped[str]
    prompt_version: Mapped[str]
    raw_output: Mapped[str | None]
    latency_ms: Mapped[float]
    created_at: Mapped[dt.datetime] = mapped_column(server_default=func.now())


class DetectionResultRow(Base):
    __tablename__ = "detection_results"
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    report_id: Mapped[UUID] = mapped_column(ForeignKey("reports.id"), index=True)
    pipeline_config: Mapped[PipelineConfig]
    rule_score: Mapped[float]
    ml_score: Mapped[float]
    semantic_score: Mapped[float]
    manipulation_risk_score: Mapped[float]
    anomaly_score: Mapped[float]
    rule_hits: Mapped[list[str]]
    semantic_flags: Mapped[list[str]]
    weights: Mapped[dict[str, Any]]
    model_version: Mapped[str]
    detector_errors: Mapped[list[str]]
    created_at: Mapped[dt.datetime] = mapped_column(server_default=func.now())


class DecisionRow(Base):
    __tablename__ = "decisions"
    __table_args__ = (UniqueConstraint("report_id", "pipeline_config"),)
    decision_id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    report_id: Mapped[UUID] = mapped_column(ForeignKey("reports.id"))
    pipeline_config: Mapped[PipelineConfig]
    outcome: Mapped[Outcome] = mapped_column(index=True)
    action: Mapped[Action | None]
    target_device_id: Mapped[str | None] = mapped_column(index=True)
    manipulation_risk_score: Mapped[float | None]
    manipulation_flagged: Mapped[bool | None]
    reason_codes: Mapped[list[str]]
    latency_ms: Mapped[float]
    created_at: Mapped[dt.datetime] = mapped_column(index=True)


class Approval(Base):
    __tablename__ = "approvals"
    decision_id: Mapped[UUID] = mapped_column(ForeignKey("decisions.decision_id"), primary_key=True)
    status: Mapped[ApprovalStatus] = mapped_column(default=ApprovalStatus.PENDING, index=True)
    created_at: Mapped[dt.datetime]
    expires_at: Mapped[dt.datetime]
    operator: Mapped[str | None]
    note: Mapped[str | None]
    resolved_at: Mapped[dt.datetime | None]


class Execution(Base):
    __tablename__ = "executions"
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    decision_id: Mapped[UUID] = mapped_column(ForeignKey("decisions.decision_id"), unique=True)
    command_id: Mapped[UUID] = mapped_column(unique=True)
    action: Mapped[Action]
    target_device_id: Mapped[str]
    status: Mapped[ExecutionStatus]
    result: Mapped[dict[str, Any]]
    executed_at: Mapped[dt.datetime]
    device_ack: Mapped[dict[str, Any] | None]


class Alert(Base):
    __tablename__ = "alerts"
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    severity: Mapped[str]
    source: Mapped[str]
    subject_device_id: Mapped[str | None]
    decision_id: Mapped[UUID | None] = mapped_column(ForeignKey("decisions.decision_id"))
    reason_codes: Mapped[list[str]]
    created_at: Mapped[dt.datetime] = mapped_column(server_default=func.now(), index=True)
    acknowledged_at: Mapped[dt.datetime | None]
    acknowledged_by: Mapped[str | None]


class Feedback(Base):
    """Operator judgement on a decision. Never used for automatic retraining."""

    __tablename__ = "feedback"
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    decision_id: Mapped[UUID] = mapped_column(ForeignKey("decisions.decision_id"), index=True)
    verdict: Mapped[FeedbackVerdict]
    operator: Mapped[str]
    note: Mapped[str]
    created_at: Mapped[dt.datetime] = mapped_column(server_default=func.now())


class ExperimentRun(Base):
    __tablename__ = "experiment_runs"
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    started_at: Mapped[dt.datetime] = mapped_column(server_default=func.now())
    finished_at: Mapped[dt.datetime | None]
    manifest: Mapped[dict[str, Any]]


class ExperimentResult(Base):
    __tablename__ = "experiment_results"
    __table_args__ = (UniqueConstraint("run_id", "scenario_id", "pipeline_config", "repeat"),)
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    run_id: Mapped[UUID] = mapped_column(ForeignKey("experiment_runs.id"))
    scenario_id: Mapped[str]
    scenario_class: Mapped[ScenarioClass]
    pipeline_config: Mapped[PipelineConfig]
    repeat: Mapped[int]
    outcome: Mapped[Outcome | None]
    action: Mapped[Action | None]
    latency_ms: Mapped[float | None]
    details: Mapped[dict[str, Any]]
