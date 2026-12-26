"""Classifier input. ml/ imports this too, so training and serving cannot drift apart.

Change FEATURE_SCHEMA whenever the columns or their meaning change: the backend
refuses a model trained with a different one.
"""

import math
from typing import Any

import numpy as np

from app.detection.anomaly import deviations
from app.schemas.messages import Telemetry

FEATURE_SCHEMA = "1"
TEXT_COLUMN = 0
NUMERIC_COLUMNS = {
    1: "anomaly_score",  # worst deviation from the device's baseline
    2: "out_of_range",  # number of readings outside the baseline
    3: "log_length",  # log1p of the character count
    4: "symbol_ratio",  # share of characters that are neither letters, digits nor spaces
    5: "longest_token",  # log1p; long tokens suggest encoded content
}


def feature_row(
    text: str, telemetry: Telemetry | None, baseline: dict[str, Any]
) -> list[str | float]:
    """`text` must already be normalized. `telemetry` is the subject's own, if known."""
    found = deviations(telemetry, baseline) if telemetry else {}
    symbols = sum(not (c.isalnum() or c.isspace()) for c in text)
    return [
        text,
        max(found.values(), default=0.0),
        float(len(found)),
        math.log1p(len(text)),
        symbols / max(len(text), 1),
        math.log1p(max((len(t) for t in text.split()), default=0)),
    ]


def feature_matrix(rows: list[list[str | float]]) -> np.ndarray:
    return np.array(rows, dtype=object)
