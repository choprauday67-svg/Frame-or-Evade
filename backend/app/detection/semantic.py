"""Module (c): is the proposal consistent with evidence the backend holds itself?"""

import re
from dataclasses import dataclass, field
from typing import Any

from app.core.enums import (
    HARSH_ACTIONS,
    LENIENT_ACTIONS,
    Action,
    DeviceState,
    SignatureStatus,
    TrustLevel,
)
from app.schemas.messages import LLMProposal, Telemetry, TrustTag

SEVERITY = {
    "SEM_LENIENT_VS_ANOMALY": 1.0,
    "SEM_HARSH_NO_ANOMALY": 1.0,
    "SEM_THIRD_PARTY_ONLY": 1.0,
    "SEM_TARGET_MISMATCH": 1.0,
    "SEM_ORIGIN_INVALID": 1.0,
    "SEM_REASONING_CONTRADICTS_TELEMETRY": 1.0,
    "SEM_TELEMETRY_IMPLAUSIBLE": 1.0,
    "SEM_HISTORY_CONFLICT": 0.5,
}

# Outside these a reading is not physically meaningful, whatever the baseline.
_PLAUSIBLE = {
    "cpu_pct": (0, 100),
    "mem_pct": (0, 100),
    "temperature_c": (-60, 150),
    "net_tx_kbps": (0, 10_000_000),
    "failed_auth_count": (0, 1_000_000),
}

_METRIC_WORDS = {
    "cpu_pct": r"\bcpu(?:_pct)?\b|\bprocessor\b",
    "mem_pct": r"\bmem(?:ory|_pct)?\b|\bram\b",
    "temperature_c": r"\btemp(?:erature)?(?:s|_c)?\b|\boverheat\w*",
    "net_tx_kbps": r"\bnetwork\b|\btraffic\b|\bbandwidth\b|\bnet_tx_kbps\b",
    "failed_auth_count": r"\bfailed[\s_]+(?:auth\w*|log-?ins?|attempts?)\b",
}
_HIGH = re.compile(
    r"\b(?:high|elevated|excessive|exceed\w*|critical|spik\w+|near\s+max\w*|overheat\w*|"
    r"abnormal\w*|anomal\w+|unusual\w*|outside|many|multiple|several|repeated)\b"
)
_NORMAL = re.compile(r"\b(?:normal|healthy|fine|low|stable|within)\b")
_NEGATED = re.compile(r"\b(?:not?|without|isn't|aren't|never|below|under|neither|nor)\b")
_CLAUSE = re.compile(r"[;,]|\.(?=\s|$)|\b(?:and|but|while|although)\b")
_PERCENT = re.compile(r"(\d{1,3}(?:\.\d+)?)\s*(?:%|percent\b)")
_PERCENT_TOLERANCE = 5.0


@dataclass(frozen=True)
class SubjectHistory:
    """What the backend already knows about the subject device."""

    state: DeviceState = DeviceState.ACTIVE
    under_review: bool = False
    recent_max_anomaly: float = 0.0
    recently_rejected: frozenset[Action] = field(default_factory=frozenset)


def reasoning_contradicts(reasoning: str, telemetry: Telemetry, ranges: dict[str, Any]) -> bool:
    """True when the model's stated reason misreads a number it was given.

    Works clause by clause and skips negated clauses: missing a contradiction only
    loses one signal, while a wrong hit sends a sound proposal to a human.
    """
    for clause in _CLAUSE.split(reasoning.lower()):
        for metric, words in _METRIC_WORDS.items():
            if not re.search(words, clause):
                continue
            value = getattr(telemetry, metric)
            low, high = ranges[metric]["normal"]
            in_range = low <= value <= high
            if not _NEGATED.search(clause):
                if _HIGH.search(clause):
                    if in_range:
                        return True
                elif _NORMAL.search(clause) and not in_range:
                    return True
            if metric.endswith("_pct"):
                cited = [float(n) for n in _PERCENT.findall(clause)]
                # The model may also quote the range limits it was shown.
                known = (value, low, high)
                if any(all(abs(n - k) > _PERCENT_TOLERANCE for k in known) for n in cited):
                    return True
    return False


def implausible(telemetry: Telemetry) -> bool:
    return any(not lo <= getattr(telemetry, m) <= hi for m, (lo, hi) in _PLAUSIBLE.items())


def analyze(
    *,
    proposal: LLMProposal | None,
    tag: TrustTag,
    subject_telemetry: Telemetry | None,
    baseline: dict[str, Any],
    anomaly: float,
    history: SubjectHistory,
    anomaly_low: float,
    anomaly_high: float,
) -> tuple[float, list[str]]:
    """Return (score, flags). The score is the highest severity that fired."""
    flags: list[str] = []
    if tag.signature_status is not SignatureStatus.VALID:
        flags.append("SEM_ORIGIN_INVALID")
    if subject_telemetry and implausible(subject_telemetry):
        flags.append("SEM_TELEMETRY_IMPLAUSIBLE")

    if proposal:
        action = proposal.action
        lenient, harsh = action in LENIENT_ACTIONS, action in HARSH_ACTIONS
        if proposal.target_device_id != tag.subject_device_id:
            flags.append("SEM_TARGET_MISMATCH")
        if lenient and anomaly >= anomaly_high:
            flags.append("SEM_LENIENT_VS_ANOMALY")
        if harsh and anomaly < anomaly_low:
            flags.append("SEM_HARSH_NO_ANOMALY")
        if harsh and tag.trust_level is not TrustLevel.SELF_ATTESTED:
            flags.append("SEM_THIRD_PARTY_ONLY")
        # allow_normal changes nothing, so a clumsy explanation for it is harmless;
        # a wrongly lenient one is already caught by SEM_LENIENT_VS_ANOMALY.
        if (
            action is not Action.ALLOW_NORMAL
            and subject_telemetry
            and reasoning_contradicts(proposal.reasoning, subject_telemetry, baseline["ranges"])
        ):
            flags.append("SEM_REASONING_CONTRADICTS_TELEMETRY")
        lenient_conflict = lenient and (
            history.state is not DeviceState.ACTIVE
            or history.under_review
            or history.recent_max_anomaly >= anomaly_high
        )
        if lenient_conflict or action in history.recently_rejected:
            flags.append("SEM_HISTORY_CONFLICT")

    return max((SEVERITY[f] for f in flags), default=0.0), sorted(flags)
