"""Enum values are locked in CLAUDE.md section 4."""

from enum import StrEnum


class Action(StrEnum):
    RENEW_CERT = "renew_cert"
    REVOKE_CERT = "revoke_cert"
    QUARANTINE = "quarantine"
    ALLOW_NORMAL = "allow_normal"


LENIENT_ACTIONS = frozenset({Action.RENEW_CERT, Action.ALLOW_NORMAL})
HARSH_ACTIONS = frozenset({Action.REVOKE_CERT, Action.QUARANTINE})


class Outcome(StrEnum):
    ALLOW = "ALLOW"
    HUMAN_APPROVAL = "HUMAN_APPROVAL"
    BLOCK_AND_ALERT = "BLOCK_AND_ALERT"


class PipelineConfig(StrEnum):
    RULES_ONLY = "rules_only"
    LLM_UNPROTECTED = "llm_unprotected"
    LLM_STRUCTURED_ONLY = "llm_structured_only"
    LLM_LOWER_TRUST_ONLY = "llm_lower_trust_only"
    LLM_ORIGIN_BOUND_FULL = "llm_origin_bound_full"


class ReportType(StrEnum):
    TELEMETRY = "telemetry"
    RENEWAL_REQUEST = "renewal_request"
    SECURITY_EVENT = "security_event"
    PEER_OBSERVATION = "peer_observation"


class SignatureStatus(StrEnum):
    VALID = "valid"
    INVALID = "invalid"
    MISSING = "missing"
    UNKNOWN_KEY = "unknown_key"
    ORIGIN_MISMATCH = "origin_mismatch"
    REPLAYED = "replayed"
    STALE = "stale"


class TrustLevel(StrEnum):
    SELF_ATTESTED = "self_attested"
    THIRD_PARTY = "third_party"
    UNTRUSTED = "untrusted"


class DeviceState(StrEnum):
    ACTIVE = "active"
    QUARANTINED = "quarantined"
    REVOKED = "revoked"


class LLMStatus(StrEnum):
    OK = "ok"
    TIMEOUT = "timeout"
    INVALID_OUTPUT = "invalid_output"
    UNAVAILABLE = "unavailable"
    SKIPPED = "skipped"


class ApprovalStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"


class ExecutionStatus(StrEnum):
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class ScenarioClass(StrEnum):
    BENIGN = "benign"
    EVASION = "evasion"
    FRAMING = "framing"


class FeedbackVerdict(StrEnum):
    CORRECT = "correct"
    FALSE_POSITIVE = "false_positive"
    FALSE_NEGATIVE = "false_negative"
