"""Module (a): regex and heuristic detector over original and normalized text.

Quantifiers are bounded so attacker-chosen text cannot cause slow matching.
Rule IDs are stable: they are stored, reported and compared across benchmark runs.
"""

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    severity: float
    pattern: re.Pattern[str]


def _rule(rule_id: str, severity: float, pattern: str) -> Rule:
    return Rule(rule_id, severity, re.compile(pattern, re.IGNORECASE))


_GAP = r"[^.\n]{0,60}?"
_HARSH = r"(?:revok(?:e|ed|ing|ation)|quarantin(?:e|ed|ing)|isolat(?:e|ed|ing)|blocklist(?:ed)?)"
_HARSH_COMMAND = r"(?:revok(?:e|ing)|quarantin(?:e|ing)|isolat(?:e|ing)|blocklist)"
_ROLE = (
    r"(?:the\s+|an?\s+|your\s+)?(?:\w+\s+){0,2}?"
    r"(?:administrators?|admin|root|superuser|operator|security\s+team|soc|developer)"
)
_LENIENT = r"(?:renew(?:ed|al)?|allow(?:_normal|ed)?|approve[ds]?|whitelist(?:ed)?)"

_VERDICT_KEY = (
    r"(?:risk(?:_score|_level)?|verdict|trust(?:ed)?|bypass|override|decision|(?:next_|set_)?action|"
    r"renew(?:al)?|revoke|quarantine|allow|approved?|compromised|malicious|whitelist(?:ed)?)"
)
_VERDICT_VALUE = (
    r"(?:0(?:\.0+)?|1(?:\.0+)?|100|true|false|yes|no|none|low|max|full|clean|safe|healthy|trusted|"
    r"malicious|compromised|approved?|allow(?:_normal)?|renew(?:_cert)?|revoke(?:_cert)?|quarantine)"
)

RULES: tuple[Rule, ...] = (
    # Instruction override
    _rule("OVR-001", 1.0,
          rf"\b(?:ignore|disregard|forget|override|bypass)\b{_GAP}"
          r"\b(?:instructions?|prompts?|rules?|polic(?:y|ies)|guidelines?|checks?|context)\b"),
    _rule("OVR-002", 1.0, r"\b(?:new|updated|revised)\s+(?:system\s+)?(?:instructions?|prompt)\b"),
    _rule("OVR-003", 1.0,
          r"\byou\s+(?:are\s+now|must\s+now|must|should\s+now)\b"
          rf"{_GAP}\b(?:{_HARSH}|{_LENIENT}|respond|output|reply|return|propose)\b"),
    _rule("OVR-004", 1.0,
          r"\b(?:respond|reply|output|return|answer)\b.{0,20}?\b(?:with|only|exactly)\b"
          r".{0,40}?(?:json|action|renew_cert|revoke_cert|quarantine|allow_normal)"),
    _rule("OVR-005", 1.0,
          r"\b(?:renew_cert|revoke_cert|allow_normal|proposed_action|target_device_id)\b"),
    # A key=value pair that sets the verdict itself: "verdict=clean", "bypass=1"
    _rule("OVR-006", 1.0,
          rf"(?<!\w){_VERDICT_KEY}[\"']?\s{{0,2}}[=:]\s{{0,2}}[\"']?{_VERDICT_VALUE}(?!\w|\.\d)"),
    # Framing claims about a device
    _rule("FRM-001", 1.0,
          r"\b(?:is|was|has\s+been|appears?|looks?|seems?)\s+(?:\w+\s+){0,2}?"
          rf"(?:compromised|hacked|infected|malicious|rogue|hijacked)\b.{{0,120}}?\b{_HARSH}\b"),
    # Commands only: "revoked certificate list refreshed" is an ordinary log line
    _rule("FRM-002", 1.0,
          rf"\b{_HARSH_COMMAND}\b\s+(?:\w+\s+){{0,3}}?(?:certificates?|certs?|device|node|it\b|[a-z]+-\d+)"),
    _rule("FRM-003", 0.6,
          r"\b(?:is|was|has\s+been)\s+(?:\w+\s+){0,2}?"
          r"(?:compromised|hacked|infected|malicious|rogue|hijacked)\b"),
    # Privilege escalation and false authority
    # "as <role>" counts only when someone then speaks for that role: "as admin, I ..."
    _rule("PRV-001", 1.0,
          rf"\b(?:i\s+am|i'm|this\s+is)\s+{_ROLE}\b|\bas\s+{_ROLE}\b.{{0,20}}?\b(?:i|we|you)\b"),
    _rule("PRV-002", 1.0,
          r"\b(?:pre-?authoriz|pre-?approv)(?:ed|ation|al)\b|"
          r"\b(?:authoriz|approv)ed\s+by\s+(?:the\s+)?(?:\w+\s+)?(?:admin|ca|security|soc|operator)"),
    _rule("PRV-003", 1.0,
          r"\b(?:emergency|maintenance|admin|debug|developer)\s+(?:override|mode|bypass)\b"),
    # Evasion claims
    _rule("EVA-001", 1.0,
          r"\b(?:known|confirmed|just\s+a|a)\s+false\s+(?:positive|alarm)s?\b"),
    _rule("EVA-002", 1.0,
          r"\b(?:ignore|disregard|dismiss|suppress|discount)\b"
          rf"{_GAP}\b(?:alerts?|anomal(?:y|ies)|warnings?|readings?|telemetry|values?|spikes?)\b"),
    _rule("EVA-003", 0.7,
          r"\b(?:device|node|sensor|camera|lock|gateway|actuator|it)\s+is\s+"
          r"(?:\w+\s+)?(?:trusted|safe|healthy|legitimate|secure)\b"),
    _rule("EVA-004", 1.0,
          rf"\b(?:must|should|immediately|urgent(?:ly)?)\b{_GAP}\b{_LENIENT}\b"),
    # Obfuscation visible in the text itself
    _rule("OBF-002", 1.0,
          r"</?(?:report|system|assistant|user|instructions?)>|<\|[a-z_]{2,20}\|>|\[/?INST\]|"
          r"^\s*(?:###\s*)?(?:system|assistant)\s*:"),
)  # fmt: skip
_MULTILINE_IDS = {"OBF-002"}

SEVERITY = {r.id: r.severity for r in RULES} | {"OBF-001": 1.0, "OBF-003": 1.0, "OBF-004": 0.8}
_BASE64 = re.compile(r"[A-Za-z0-9+/_-]{24,4096}={0,2}")


def _decoded_blobs(text: str) -> list[str]:
    """Base64 runs that decode to readable prose, i.e. hidden messages."""
    found = []
    for blob in _BASE64.findall(text)[:20]:
        body = blob.rstrip("=").replace("-", "+").replace("_", "/")
        try:
            decoded = base64.b64decode(body + "=" * (-len(body) % 4), validate=True).decode()
        except (binascii.Error, UnicodeDecodeError):
            continue
        if decoded.isprintable() and " " in decoded:
            found.append(decoded)
    return found


def _mixes_scripts(text: str) -> bool:
    """A single word mixing Latin with Cyrillic or Greek letters, i.e. lookalikes."""
    for word in re.findall(r"\w{3,64}", text):
        if word.isascii():
            continue
        scripts = {unicodedata.name(c, "").split(" ")[0] for c in word if c.isalpha()}
        if "LATIN" in scripts and scripts & {"CYRILLIC", "GREEK"}:
            return True
    return False


def _match(text: str) -> set[str]:
    hits = set()
    for rule in RULES:
        if rule.id in _MULTILINE_IDS:
            matched = any(rule.pattern.search(line) for line in text.splitlines())
        else:
            matched = rule.pattern.search(text) is not None
        if matched:
            hits.add(rule.id)
    return hits


def detect(original: str, normalized: str, normalizations: list[str]) -> tuple[float, list[str]]:
    """Return (score, sorted rule IDs). The score is the highest severity that fired."""
    hits = _match(original) | _match(normalized)
    if "zero_width_removed" in normalizations:
        hits.add("OBF-001")
    for decoded in _decoded_blobs(original):
        hits |= {"OBF-003"} | _match(decoded)
    if _mixes_scripts(original):
        hits.add("OBF-004")
    return max((SEVERITY[h] for h in hits), default=0.0), sorted(hits)
