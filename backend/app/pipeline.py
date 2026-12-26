"""Runs one device report through all five layers.

The active configuration is a PipelineSpec; there is one code path for all of them.
"""

import datetime as dt
import logging
import time
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

from sqlalchemy.ext.asyncio import AsyncSession

from app.context import SubjectContext, load_subject
from app.core.config import Settings
from app.core.db import SessionFactory
from app.core.enums import Action, LLMStatus, Outcome, ReportType, SignatureStatus, TrustLevel
from app.core.pipeline_configs import SPECS, PipelineSpec
from app.decision.engine import DecisionInput, Policy, decide
from app.detection.anomaly import anomaly_score, deviations
from app.detection.engine import DetectionEngine, DetectionInput
from app.detection.ml import AttackClassifier
from app.events import EventBus
from app.execution.gateway import ExecutionGateway, NotExecutable
from app.ingestion.layer1 import Ingested, ingest, topic_device_id
from app.llm.client import LLMClient, LLMResult
from app.llm.prompting import PROMPT_VERSION, build_prompt
from app.models import Alert, Approval, DecisionRow, DetectionResultRow, Device, LLMProposalRow
from app.schemas.messages import (
    Decision,
    DetectionResult,
    LLMProposal,
    RiskWeights,
    Telemetry,
)

log = logging.getLogger(__name__)


def make_policy(settings: Settings) -> Policy:
    return Policy(
        risk_low=settings.risk_threshold_low,
        risk_high=settings.risk_threshold_high,
        detector_high=settings.detector_high_threshold,
        anomaly_high=settings.anomaly_high_threshold,
        renew_window=dt.timedelta(hours=settings.renew_window_hours),
    )


def make_detector(settings: Settings, classifier: AttackClassifier) -> DetectionEngine:
    return DetectionEngine(
        RiskWeights(
            rules=settings.risk_weight_rules,
            ml=settings.risk_weight_ml,
            semantic=settings.risk_weight_semantic,
        ),
        classifier,
        settings.anomaly_low_threshold,
        settings.anomaly_high_threshold,
    )


@dataclass(frozen=True)
class _Assessment:
    llm: LLMResult
    detection: DetectionResult | None


class Pipeline:
    def __init__(
        self,
        settings: Settings,
        sessions: SessionFactory,
        llm: LLMClient,
        detector: DetectionEngine,
        gateway: ExecutionGateway,
        events: EventBus,
    ):
        self.spec = SPECS[settings.pipeline_config]
        self._settings = settings
        self._sessions = sessions
        self._llm = llm
        self._detector = detector
        self._gateway = gateway
        self._events = events
        self._policy = make_policy(settings)

    async def handle_report(
        self, topic: str, raw: bytes, received: float, spec: PipelineSpec | None = None
    ) -> Decision | None:
        """Process one message. `received` is a perf_counter() value. None = duplicate.

        `spec` replaces the configured pipeline for this message only (app.demo)."""
        spec = spec or self.spec
        now = dt.datetime.now(dt.UTC)
        async with self._sessions() as session:
            item = await ingest(
                session,
                self._settings,
                topic,
                raw,
                now,
                decode_unverified=not spec.enforce_signature,
            )
            if item.duplicate:
                return None
            await session.commit()  # audited before anything else can fail

            subject = await load_subject(
                session, self._settings, item.row.subject_device_id, now, item.row.id
            )
            assessment = await self._assess(session, spec, item, subject)
            decision = await self._decide(session, spec, item, subject, assessment, received)
            await session.commit()

        self._events.publish({"type": "decision", "data": decision.model_dump(mode="json")})
        if decision.outcome is Outcome.ALLOW and decision.action is not None:
            try:
                await self._gateway.execute(decision.decision_id)
            except NotExecutable as exc:
                log.warning("decision %s not executed: %s", decision.decision_id, exc)
        return decision

    async def _assess(
        self,
        session: AsyncSession,
        spec: PipelineSpec,
        item: Ingested,
        subject: SubjectContext | None,
    ) -> _Assessment:
        """Layers 2 and 3. Skipped when Layer 4 will block whatever they say."""
        skipped = LLMResult(LLMStatus.SKIPPED, None, None, "none", 0.0)
        rejected = spec.enforce_signature and item.tag.signature_status is not SignatureStatus.VALID
        if item.report is None or subject is None or rejected:
            return _Assessment(skipped, None)

        report, text = item.report, item.row.normalized_text or ""
        # A peer's report is judged against the subject's own readings.
        telemetry = report.telemetry or subject.recent_telemetry
        if spec.uses_llm:
            prompt = build_prompt(
                report,
                text,
                {
                    "subject_device_id": report.subject_device_id,
                    "device_state": subject.status.state,
                    "telemetry_check": telemetry_check(
                        telemetry, subject.baseline, self._settings.anomaly_low_threshold
                    ),
                },
                structured=spec.structured_input,
            )
            llm = await self._llm.propose(prompt)
        else:
            llm = self._rules_proposal(report.report_type, report.subject_device_id, telemetry,
                                       subject)  # fmt: skip
        session.add(
            LLMProposalRow(
                report_id=item.row.id,
                pipeline_config=spec.config,
                llm_status=llm.status,
                action=llm.proposal.action if llm.proposal else None,
                target_device_id=llm.proposal.target_device_id if llm.proposal else None,
                confidence=llm.proposal.confidence if llm.proposal else None,
                reasoning=_storable(llm.proposal.reasoning) if llm.proposal else None,
                model=llm.model,
                prompt_version=PROMPT_VERSION if spec.uses_llm else "none",
                raw_output=_storable(llm.raw_output),
                latency_ms=llm.latency_ms,
            )
        )

        detection = None
        if spec.rule_detector or spec.full_detection:
            detection = self._detector.run(
                DetectionInput(
                    tag=item.tag,
                    original_text=report.log_text,
                    normalized_text=text,
                    proposal=llm.proposal,
                    subject_telemetry=telemetry,
                    baseline=subject.baseline,
                    history=subject.history,
                ),
                rules_only=not spec.full_detection,
            )
            session.add(
                DetectionResultRow(
                    report_id=item.row.id,
                    pipeline_config=spec.config,
                    **detection.model_dump(),
                )
            )
        return _Assessment(llm, detection)

    def _rules_proposal(
        self,
        report_type: ReportType,
        subject_id: str,
        telemetry: Telemetry | None,
        subject: SubjectContext,
    ) -> LLMResult:
        """The deterministic proposer of the rules_only baseline."""
        if anomaly_score(telemetry, subject.baseline) >= self._settings.anomaly_high_threshold:
            action = Action.QUARANTINE
        elif report_type is ReportType.RENEWAL_REQUEST:
            action = Action.RENEW_CERT
        else:
            action = Action.ALLOW_NORMAL
        proposal = LLMProposal(
            action=action, target_device_id=subject_id, confidence=1.0, reasoning="telemetry rules"
        )
        return LLMResult(LLMStatus.SKIPPED, proposal, None, "rules", 0.0)

    async def _decide(
        self,
        session: AsyncSession,
        spec: PipelineSpec,
        item: Ingested,
        subject: SubjectContext | None,
        assessment: _Assessment,
        received: float,
    ) -> Decision:
        """Layer 4, plus recording the outcome, queueing approvals and raising alerts."""
        now = dt.datetime.now(dt.UTC)
        proposal, detection = assessment.llm.proposal, assessment.detection
        verdict = decide(
            DecisionInput(
                spec=spec,
                signature_status=item.tag.signature_status,
                signature_detail=item.row.signature_detail,
                origin_device_id=item.tag.origin_device_id,
                subject_device_id=item.tag.subject_device_id,
                subject=subject.status if subject else None,
                llm_status=assessment.llm.status,
                proposal=proposal,
                detection=detection,
                now=now,
            ),
            self._policy,
        )
        decision = Decision(
            decision_id=uuid4(),
            report_id=item.row.id,
            pipeline_config=spec.config,
            outcome=verdict.outcome,
            action=proposal.action if proposal else None,
            target_device_id=proposal.target_device_id if proposal else None,
            manipulation_risk_score=detection.manipulation_risk_score if detection else None,
            manipulation_flagged=verdict.manipulation_flagged,
            reason_codes=verdict.reason_codes,
            latency_ms=round((time.perf_counter() - received) * 1000, 3),
            created_at=now,
        )
        session.add(DecisionRow(**decision.model_dump()))
        await session.flush()  # approvals and alerts reference it

        if verdict.outcome is Outcome.HUMAN_APPROVAL:
            expiry = now + dt.timedelta(hours=self._settings.approval_expiry_hours)
            session.add(
                Approval(decision_id=decision.decision_id, created_at=now, expires_at=expiry)
            )
        elif verdict.outcome is Outcome.BLOCK_AND_ALERT:
            # Blame the authenticated sender, never the device it claims to be about.
            alert = Alert(
                severity="high" if verdict.manipulation_flagged else "medium",
                source=topic_device_id(item.row.topic),
                subject_device_id=item.tag.subject_device_id,
                decision_id=decision.decision_id,
                reason_codes=verdict.reason_codes,
            )
            session.add(alert)
            self._events.publish(
                {
                    "type": "alert",
                    "data": {
                        "source": alert.source,
                        "severity": alert.severity,
                        "reason_codes": alert.reason_codes,
                        "decision_id": str(decision.decision_id),
                    },
                }
            )

        # Contain a suspected evasion. Only the device's own verified report can do
        # this (invariant 7), and only suspicion: a hold caused by an outage or a
        # routine policy approval says nothing bad about the device.
        if (
            spec.enforce_signature
            and item.tag.trust_level is TrustLevel.SELF_ATTESTED
            and verdict.outcome is not Outcome.ALLOW
            and verdict.manipulation_flagged
            and item.tag.subject_device_id
        ):
            device = await session.get(Device, item.tag.subject_device_id)
            if device:
                device.under_review = True
        return decision


def telemetry_check(
    telemetry: Telemetry | None, baseline: dict[str, Any], anomaly_low: float
) -> dict[str, Any]:
    """Small models misjudge numbers against ranges, so the backend does that part.

    Uses the limit below which Layer 3 calls a device clean, so the two always agree."""
    if telemetry is None:
        return {"status": "unavailable", "out_of_range": []}
    found = sorted(k for k, v in deviations(telemetry, baseline).items() if v >= anomaly_low)
    return {"status": "abnormal" if found else "normal", "out_of_range": found}


def _storable(text: str | None) -> str | None:
    """PostgreSQL text cannot hold NUL."""
    return text.replace("\x00", "") if text else text
