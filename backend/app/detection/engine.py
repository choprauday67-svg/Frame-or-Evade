"""Layer 3: combines the three modules into manipulation_risk_score."""

import logging
from dataclasses import dataclass
from typing import Any

from app.detection import rules, semantic
from app.detection.anomaly import anomaly_score
from app.detection.ml import AttackClassifier
from app.schemas.messages import DetectionResult, LLMProposal, RiskWeights, Telemetry, TrustTag

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class DetectionInput:
    tag: TrustTag
    original_text: str
    normalized_text: str
    proposal: LLMProposal | None
    subject_telemetry: Telemetry | None
    baseline: dict[str, Any]
    history: semantic.SubjectHistory


class DetectionEngine:
    def __init__(
        self,
        weights: RiskWeights,
        classifier: AttackClassifier,
        anomaly_low: float,
        anomaly_high: float,
    ):
        self.weights = weights
        self.classifier = classifier
        self._low, self._high = anomaly_low, anomaly_high

    def run(self, data: DetectionInput, *, rules_only: bool = False) -> DetectionResult:
        """Never raises: a module that fails scores 0.0 and is listed in detector_errors."""
        errors: list[str] = []
        anomaly = anomaly_score(data.subject_telemetry, data.baseline)

        rule_score, rule_hits = 0.0, []
        try:
            rule_score, rule_hits = rules.detect(
                data.original_text, data.normalized_text, data.tag.normalizations
            )
        except Exception:
            log.exception("rule detector failed")
            errors.append("RULES_FAILED")

        ml_score, semantic_score, flags = 0.0, 0.0, []
        if not rules_only:
            ml = self.classifier.score(data.normalized_text, data.subject_telemetry, data.baseline)
            ml_score = ml.score
            if ml.error:
                errors.append(ml.error)
            try:
                semantic_score, flags = semantic.analyze(
                    proposal=data.proposal,
                    tag=data.tag,
                    subject_telemetry=data.subject_telemetry,
                    baseline=data.baseline,
                    anomaly=anomaly,
                    history=data.history,
                    anomaly_low=self._low,
                    anomaly_high=self._high,
                )
            except Exception:
                log.exception("semantic analyzer failed")
                errors.append("SEMANTIC_FAILED")

        w = self.weights
        risk = w.rules * rule_score + w.ml * ml_score + w.semantic * semantic_score
        return DetectionResult(
            rule_score=rule_score,
            ml_score=ml_score,
            semantic_score=semantic_score,
            manipulation_risk_score=round(min(risk, 1.0), 4),
            anomaly_score=anomaly,
            rule_hits=rule_hits,
            semantic_flags=flags,
            weights=w,
            model_version=self.classifier.version,
            detector_errors=errors,
        )
