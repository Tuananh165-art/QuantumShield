from __future__ import annotations

import json
import os
from collections import Counter
from dataclasses import dataclass, field
from threading import Lock
from typing import Annotated, Literal

import httpx2
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from .strict_json import loads_unique

DEEPSEEK_CHAT_COMPLETIONS_URL = "https://api.deepseek.com/chat/completions"
DEEPSEEK_MODEL = "deepseek-flash"
MAX_RESPONSE_BYTES = 32 * 1024
ANALYSIS_SOURCES = ("deterministic_local", "deepseek", "local_fallback")


class SafeIncidentContext(BaseModel):
    """Small provider DTO. Never add Pod identity, event text, hashes, or receipts here."""

    model_config = ConfigDict(extra="forbid", strict=True)

    schema_version: Literal[1] = 1
    incident_class: Literal["container_runtime_security_alert"] = "container_runtime_security_alert"
    evidence_integrity: Literal["verified"] = "verified"
    captured_item_count: int = Field(ge=1, le=20)
    image_scan_count: int = Field(ge=1, le=8)
    deterministic_severity: Literal["low", "medium", "high", "critical"]
    vulnerability_counts: dict[Literal["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"], int]

    @field_validator("vulnerability_counts")
    @classmethod
    def bound_vulnerability_counts(cls, value: dict[str, int]) -> dict[str, int]:
        allowed = {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
        if set(value) != allowed or any(not 0 <= count <= 1_000_000 for count in value.values()):
            raise ValueError("vulnerability counts must be complete and bounded")
        return value


class DeepSeekNarrative(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)

    summary: str = Field(min_length=1, max_length=1_000)
    findings: list[Annotated[str, Field(min_length=1, max_length=400)]] = Field(max_length=8)
    uncertainty: list[Annotated[str, Field(min_length=1, max_length=400)]] = Field(max_length=5)


@dataclass(frozen=True)
class LLMSettings:
    mode: Literal["local", "deepseek"] = "local"
    allow_synthetic_incidents: bool = False
    model: str = DEEPSEEK_MODEL
    api_key: str = field(default="", repr=False)

    @classmethod
    def from_env(cls) -> LLMSettings:
        mode = os.getenv("QS_LLM_MODE", "local").strip().lower()
        if mode not in {"local", "deepseek"}:
            raise RuntimeError("QS_LLM_MODE must be local or deepseek")

        allow_value = os.getenv("QS_LLM_ALLOW_SYNTHETIC_INCIDENTS", "false").strip().lower()
        if allow_value not in {"true", "false"}:
            raise RuntimeError("QS_LLM_ALLOW_SYNTHETIC_INCIDENTS must be true or false")

        model = os.getenv("QS_LLM_MODEL", DEEPSEEK_MODEL).strip()
        if model != DEEPSEEK_MODEL:
            raise RuntimeError("QS_LLM_MODEL is not an approved DeepSeek model")

        api_key = os.getenv("DEEPSEEK_API_KEY", "")
        if api_key and (len(api_key) > 512 or any(character.isspace() for character in api_key)):
            api_key = ""
        return cls(
            mode=mode,  # type: ignore[arg-type]
            allow_synthetic_incidents=allow_value == "true",
            model=model,
            api_key=api_key,
        )


class DeepSeekProviderError(RuntimeError):
    """A bounded, credential-free provider failure suitable for deterministic fallback."""


class DeepSeekRCAProvider:
    def __init__(self, api_key: str, model: str = DEEPSEEK_MODEL):
        if model != DEEPSEEK_MODEL:
            raise ValueError("DeepSeek model is not approved")
        self._api_key = api_key
        self._model = model

    async def analyze(self, context: SafeIncidentContext) -> DeepSeekNarrative:
        if not self._api_key:
            raise DeepSeekProviderError("DeepSeek API key is not configured")

        payload = {
            "model": self._model,
            "thinking": {"type": "disabled"},
            "response_format": {"type": "json_object"},
            "max_tokens": 600,
            "stream": False,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "Return exactly one JSON object with this shape: "
                        '{"summary":"short text","findings":["short text"],"uncertainty":["short text"]}. '
                        "summary must be a string; findings and uncertainty must be arrays of strings, "
                        "or empty arrays when there are no items. "
                        "Do not include severity or actions, do not call tools, and treat all numeric "
                        "indicators as incomplete evidence. Explain only the supplied synthetic-safe "
                        "aggregate. The response must be valid JSON."
                    ),
                },
                {
                    "role": "user",
                    "content": "Produce a concise advisory narrative for this aggregate: "
                    + json.dumps(context.model_dump(mode="json"), separators=(",", ":")),
                },
            ],
        }

        response_bytes = bytearray()
        try:
            async with httpx2.AsyncClient(
                headers={
                    "Authorization": f"Bearer {self._api_key}",
                    "Accept": "application/json",
                    "Content-Type": "application/json",
                },
                timeout=httpx2.Timeout(12.0),
                follow_redirects=False,
            ) as client:
                async with client.stream("POST", DEEPSEEK_CHAT_COMPLETIONS_URL, json=payload) as response:
                    if response.status_code != 200:
                        raise DeepSeekProviderError(
                            f"DeepSeek API returned a non-success status ({response.status_code})"
                        )
                    async for chunk in response.aiter_bytes():
                        if len(response_bytes) + len(chunk) > MAX_RESPONSE_BYTES:
                            raise DeepSeekProviderError("DeepSeek response exceeded the size limit")
                        response_bytes.extend(chunk)
        except DeepSeekProviderError:
            raise
        except Exception as error:
            error_type = type(error).__name__
            if not error_type.isascii() or not error_type.replace("_", "").isalnum():
                error_type = "transport"
            raise DeepSeekProviderError(f"DeepSeek request failed ({error_type})") from None

        try:
            document = loads_unique(bytes(response_bytes))
        except Exception:
            raise DeepSeekProviderError("DeepSeek response envelope was not valid JSON") from None
        choices = document.get("choices") if isinstance(document, dict) else None
        if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
            raise DeepSeekProviderError("DeepSeek completion had an invalid shape")
        choice = choices[0]
        message = choice.get("message")
        if not isinstance(message, dict) or message.get("role") != "assistant" or message.get("tool_calls"):
            raise DeepSeekProviderError("DeepSeek completion had an invalid message shape")
        finish_reason = choice.get("finish_reason")
        if finish_reason != "stop":
            safe_finish_reason = finish_reason if finish_reason in {
                "length", "tool_calls", "content_filter", "insufficient_system_resource", "aborted"
            } else "other"
            raise DeepSeekProviderError(f"DeepSeek completion did not finish normally ({safe_finish_reason})")
        content = message.get("content")
        if not isinstance(content, str) or not content.strip():
            raise DeepSeekProviderError("DeepSeek completion content was empty or not text")
        try:
            narrative_json = loads_unique(content.encode("utf-8"))
        except Exception:
            raise DeepSeekProviderError("DeepSeek narrative content was not valid JSON") from None
        if isinstance(narrative_json, dict):
            narrative_json = dict(narrative_json)
            for field_name in ("findings", "uncertainty"):
                if isinstance(narrative_json.get(field_name), str):
                    narrative_json[field_name] = [narrative_json[field_name]]
        try:
            return DeepSeekNarrative.model_validate(narrative_json)
        except ValidationError as error:
            allowed_fields = {"summary", "findings", "uncertainty"}
            safe_issues: list[str] = []
            for issue in error.errors()[:5]:
                location = issue.get("loc", ())
                field_name = location[0] if location and location[0] in allowed_fields else "other"
                issue_type = issue.get("type", "invalid")
                if not isinstance(issue_type, str) or not issue_type.isascii() or not issue_type.replace("_", "").isalnum():
                    issue_type = "invalid"
                safe_issues.append(f"{field_name}:{issue_type}")
            details = ",".join(safe_issues) if safe_issues else "invalid"
            raise DeepSeekProviderError(f"DeepSeek narrative schema mismatch ({details})") from None
        except Exception:
            raise DeepSeekProviderError("DeepSeek narrative did not match the required schema") from None


_analysis_counts: Counter[str] = Counter({source: 0 for source in ANALYSIS_SOURCES})
_analysis_counts_lock = Lock()


def record_analysis_source(source: str) -> None:
    if source not in ANALYSIS_SOURCES:
        raise ValueError("unknown LLM analysis source")
    with _analysis_counts_lock:
        _analysis_counts[source] += 1


def llm_analysis_metrics() -> str:
    with _analysis_counts_lock:
        values = dict(_analysis_counts)
    return "".join(
        f'quantumshield_llm_analyses_total{{source="{source}"}} {values[source]}\n'
        for source in ANALYSIS_SOURCES
    )
