"""Module (b): interface to the scikit-learn attack classifier.

Without a trained model the score is 0.0 *and* an error is reported. The error
makes Layer 4 ask a human, so a missing detector never reads as "looks benign".
"""

import hashlib
import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class MLScore:
    score: float
    error: str | None = None


class AttackClassifier:
    """Expects <model>.joblib plus <model>.json holding {"version", "sha256"}."""

    def __init__(self, path: Path):
        self._pipeline: Any = None
        self.version = "none"
        self.load_error: str | None = None
        if not path.exists():
            self.load_error = "ML_MODEL_MISSING"
            log.warning("no classifier at %s; everything will need human approval", path)
            return
        try:
            metadata = json.loads(path.with_suffix(".json").read_text(encoding="utf-8"))
            # Unpickling runs code, so check the hash before loading.
            if hashlib.sha256(path.read_bytes()).hexdigest() != metadata["sha256"]:
                raise ValueError("SHA-256 does not match the metadata file")
            pipeline = joblib.load(path)
            self._attack_index = list(pipeline.classes_).index(1)
            self._pipeline, self.version = pipeline, str(metadata["version"])
        except Exception:
            log.exception("classifier could not be loaded")
            self.load_error = "ML_MODEL_INVALID"

    def score(self, text: str) -> MLScore:
        if self._pipeline is None:
            return MLScore(0.0, self.load_error)
        if not text.strip():
            return MLScore(0.0)
        try:
            return MLScore(float(self._pipeline.predict_proba([text])[0][self._attack_index]))
        except Exception:
            log.exception("classifier failed")
            return MLScore(0.0, "ML_PREDICT_FAILED")
