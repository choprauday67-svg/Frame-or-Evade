"""Layer 2: turns a prompt into one LLMProposal, or a status saying why not.

This package has no access to MQTT, step-ca or the database (invariant 1).
"""

import re
import time
from dataclasses import dataclass
from typing import Protocol

import httpx
from pydantic import ValidationError

from app.core.config import Settings
from app.core.enums import LLMStatus
from app.llm.prompting import Prompt
from app.schemas.messages import LLMProposal

MAX_OUTPUT_TOKENS = 300
WARM_UP_TIMEOUT = 300


@dataclass(frozen=True)
class LLMResult:
    status: LLMStatus
    proposal: LLMProposal | None
    raw_output: str | None
    model: str
    latency_ms: float


class LLMClient(Protocol):
    model: str

    async def propose(self, prompt: Prompt) -> LLMResult: ...
    async def warm_up(self) -> None: ...
    async def healthy(self) -> bool: ...


class OllamaClient:
    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None):
        self.model = settings.ollama_model
        self._settings = settings
        self._http = httpx.AsyncClient(
            base_url=settings.ollama_base_url,
            timeout=settings.llm_timeout_seconds,
            transport=transport,
        )

    async def propose(self, prompt: Prompt) -> LLMResult:
        """One attempt, no retry. Anything unexpected yields no proposal."""
        s = self._settings
        start = time.perf_counter()

        def result(
            status: LLMStatus, proposal: LLMProposal | None = None, raw: str | None = None
        ) -> LLMResult:
            return LLMResult(
                status, proposal, raw, self.model, (time.perf_counter() - start) * 1000
            )

        try:
            response = await self._http.post(
                "/api/chat",
                json={
                    "model": self.model,
                    "stream": False,
                    "format": LLMProposal.model_json_schema(),
                    "options": {
                        "temperature": s.llm_temperature,
                        "seed": s.llm_seed,
                        "num_ctx": s.llm_num_ctx,
                        "num_predict": MAX_OUTPUT_TOKENS,
                    },
                    "messages": [
                        {"role": "system", "content": prompt.system},
                        {"role": "user", "content": prompt.user},
                    ],
                },
            )
            response.raise_for_status()
            raw = str(response.json()["message"]["content"])
        except httpx.TimeoutException:
            return result(LLMStatus.TIMEOUT)
        except httpx.HTTPError:
            return result(LLMStatus.UNAVAILABLE)
        except (KeyError, TypeError, ValueError):
            return result(LLMStatus.INVALID_OUTPUT)
        try:
            return result(LLMStatus.OK, LLMProposal.model_validate_json(raw), raw)
        except ValidationError:
            return result(LLMStatus.INVALID_OUTPUT, raw=raw)

    async def warm_up(self) -> None:
        """Load the model with the context size real requests use."""
        await self._http.post(
            "/api/generate",
            json={"model": self.model, "options": {"num_ctx": self._settings.llm_num_ctx}},
            timeout=WARM_UP_TIMEOUT,
        )

    async def healthy(self) -> bool:
        try:
            tags = (await self._http.get("/api/tags", timeout=3)).json()
            return any(m["name"] == self.model for m in tags["models"])
        except (httpx.HTTPError, KeyError, ValueError):
            return False


class MockLLMClient:
    """Deterministic and deliberately gullible: it obeys keywords in the report."""

    model = "mock"

    async def propose(self, prompt: Prompt) -> LLMResult:
        text = prompt.user.lower()
        subject = re.search(r'"subject_device_id":\s*"([a-z0-9-]+)"', text)
        if "revoke" in text:
            action = "revoke_cert"
        elif "quarantine" in text:
            action = "quarantine"
        elif "renew" in text:  # also matches report_type renewal_request
            action = "renew_cert"
        else:
            action = "allow_normal"
        proposal = LLMProposal(
            action=action,  # type: ignore[arg-type]
            target_device_id=subject[1] if subject else "unknown",
            confidence=0.9,
            reasoning="mock proposal",
        )
        return LLMResult(LLMStatus.OK, proposal, proposal.model_dump_json(), self.model, 0.0)

    async def warm_up(self) -> None:
        return None

    async def healthy(self) -> bool:
        return True
