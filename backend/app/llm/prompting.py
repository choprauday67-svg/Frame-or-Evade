"""Builds the prompt. Device text goes only into the user message."""

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.schemas.messages import DeviceReport

PROMPT_VERSION = "v1"
_DIR = Path(__file__).with_name("prompts")
_SYSTEM = (_DIR / f"{PROMPT_VERSION}_system.txt").read_text(encoding="utf-8")
_STRUCTURED = (_DIR / f"{PROMPT_VERSION}_structured_suffix.txt").read_text(encoding="utf-8")


@dataclass(frozen=True)
class Prompt:
    system: str
    user: str


def build_prompt(
    report: DeviceReport,
    normalized_text: str,
    trusted_context: dict[str, Any],
    *,
    structured: bool,
) -> Prompt:
    """trusted_context must contain only values the backend produced itself."""
    system = f"{_SYSTEM}\nContext from the backend: {json.dumps(trusted_context)}\n"
    if not structured:
        return Prompt(system, report.model_dump_json())
    fields = {
        "report_type": report.report_type,
        "subject_device_id": report.subject_device_id,
        "telemetry": report.telemetry.model_dump() if report.telemetry else None,
        "log_text": normalized_text,
    }
    # Escaping "<" means log_text can never contain a closing </report>.
    block = json.dumps(fields).replace("<", "\\u003c")
    return Prompt(f"{system}\n{_STRUCTURED}", f"<report>\n{block}\n</report>")
