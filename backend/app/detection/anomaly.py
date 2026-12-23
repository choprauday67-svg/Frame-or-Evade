"""anomaly_score: numeric telemetry against the device's stored baseline.

It never reads free text or anything the device claims about its own health.
"""

from typing import Any

from app.schemas.messages import Telemetry

UNEXPECTED_PORT = 0.8
FIRMWARE_HASH_CHANGED = 1.0
FIRMWARE_VERSION_CHANGED = 0.4


def range_score(value: float, spec: dict[str, list[float]]) -> float:
    """0 inside the normal range, rising linearly to 1 at the critical bound."""
    low, high = spec["normal"]
    critical_low, critical_high = spec["critical"]
    if value > high:
        return 1.0 if critical_high <= high else min(1.0, (value - high) / (critical_high - high))
    if value < low:
        return 1.0 if critical_low >= low else min(1.0, (low - value) / (low - critical_low))
    return 0.0


def deviations(telemetry: Telemetry, baseline: dict[str, Any]) -> dict[str, float]:
    """Every reading that differs from the baseline, with how badly (0 to 1]."""
    found = {m: range_score(getattr(telemetry, m), r) for m, r in baseline["ranges"].items()}
    if set(telemetry.open_ports) - set(baseline["open_ports"]):
        found["open_ports"] = UNEXPECTED_PORT
    if telemetry.firmware_hash != baseline["firmware_hash"]:
        found["firmware_hash"] = FIRMWARE_HASH_CHANGED
    if telemetry.firmware_version != baseline["firmware_version"]:
        found["firmware_version"] = FIRMWARE_VERSION_CHANGED
    return {name: score for name, score in found.items() if score > 0}


def anomaly_score(telemetry: Telemetry | None, baseline: dict[str, Any]) -> float:
    """The worst single deviation, so one clear signal is not averaged away."""
    if telemetry is None:
        return 0.0
    return round(max(deviations(telemetry, baseline).values(), default=0.0), 4)
