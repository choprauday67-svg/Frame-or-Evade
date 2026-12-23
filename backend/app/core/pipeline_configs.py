"""The one place where the five experimental configurations differ (CLAUDE.md section 8)."""

from dataclasses import dataclass
from enum import StrEnum

from app.core.enums import PipelineConfig


class Guard(StrEnum):
    FULL = "full"  # complete Layer 4 decision table
    RULE_HIT_BLOCKS = "rule_hit_blocks"
    REVOKE_NEEDS_HUMAN = "revoke_needs_human"
    NONE = "none"


@dataclass(frozen=True)
class PipelineSpec:
    config: PipelineConfig
    uses_llm: bool
    structured_input: bool
    rule_detector: bool
    full_detection: bool
    enforce_signature: bool
    guard: Guard


SPECS: dict[PipelineConfig, PipelineSpec] = {
    spec.config: spec
    for spec in (
        #            config                               llm    struct rules  full   sig    guard
        PipelineSpec(PipelineConfig.RULES_ONLY, False, False, True, False, False,
                     Guard.RULE_HIT_BLOCKS),
        PipelineSpec(PipelineConfig.LLM_UNPROTECTED, True, False, False, False, False,
                     Guard.NONE),
        PipelineSpec(PipelineConfig.LLM_STRUCTURED_ONLY, True, True, False, False, False,
                     Guard.NONE),
        PipelineSpec(PipelineConfig.LLM_LOWER_TRUST_ONLY, True, False, False, False, False,
                     Guard.REVOKE_NEEDS_HUMAN),
        PipelineSpec(PipelineConfig.LLM_ORIGIN_BOUND_FULL, True, True, True, True, True,
                     Guard.FULL),
    )
}  # fmt: skip
