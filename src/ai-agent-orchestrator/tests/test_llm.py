import json

import pytest

from qshield import llm


def _context() -> llm.SafeIncidentContext:
    return llm.SafeIncidentContext(
        captured_item_count=2,
        image_scan_count=1,
        deterministic_severity="high",
        vulnerability_counts={"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 0},
    )


def _completion(content: str) -> bytes:
    return json.dumps({
        "choices": [{
            "finish_reason": "stop",
            "message": {"role": "assistant", "content": content},
        }],
    }).encode()


class _AsyncStream:
    def __init__(self, body: bytes, status_code: int = 200):
        self.body = body
        self.status_code = status_code

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return None

    async def aiter_bytes(self):
        yield self.body


class _AsyncClient:
    def __init__(self, response: _AsyncStream, **kwargs):
        self.response = response
        self.kwargs = kwargs
        self.request = None

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return None

    def stream(self, method: str, url: str, **kwargs):
        self.request = (method, url, kwargs)
        return self.response


def test_llm_settings_are_local_by_default_and_never_repr_the_key(monkeypatch):
    for name in ("QS_LLM_MODE", "QS_LLM_ALLOW_SYNTHETIC_INCIDENTS", "QS_LLM_MODEL", "DEEPSEEK_API_KEY"):
        monkeypatch.delenv(name, raising=False)

    settings = llm.LLMSettings.from_env()

    assert settings.mode == "local"
    assert settings.allow_synthetic_incidents is False
    assert settings.api_key == ""
    assert "DEEPSEEK_API_KEY" not in repr(settings)


@pytest.mark.parametrize("counts", [
    {"LOW": 1},
    {"UNKNOWN": 0, "LOW": 1, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 10**7},
    {"UNKNOWN": 0, "LOW": True, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0},
])
def test_safe_context_rejects_incomplete_or_out_of_range_counts(counts):
    with pytest.raises(ValueError):
        llm.SafeIncidentContext(
            captured_item_count=1,
            image_scan_count=1,
            deterministic_severity="low",
            vulnerability_counts=counts,
        )


@pytest.mark.asyncio
async def test_deepseek_provider_uses_fixed_https_json_only_contract(monkeypatch):
    response_content = json.dumps({
        "summary": "Aggregated scan shows elevated risk.",
        "findings": ["Three high findings were counted."],
        "uncertainty": ["The aggregate does not identify affected packages."],
    })
    fake_client = _AsyncClient(_AsyncStream(_completion(response_content)))
    def make_client(**kwargs):
        fake_client.kwargs = kwargs
        return fake_client

    monkeypatch.setattr(llm.httpx2, "AsyncClient", make_client)
    context = _context()
    secret = "test-secret-never-echo"

    narrative = await llm.DeepSeekRCAProvider(secret).analyze(context)

    assert narrative.summary == "Aggregated scan shows elevated risk."
    method, url, request = fake_client.request
    assert method == "POST"
    assert url == "https://api.deepseek.com/chat/completions"
    assert fake_client.kwargs["headers"]["Authorization"] == f"Bearer {secret}"
    assert fake_client.kwargs["follow_redirects"] is False
    assert request["json"]["model"] == "deepseek-flash"
    assert request["json"]["thinking"] == {"type": "disabled"}
    assert request["json"]["response_format"] == {"type": "json_object"}
    assert "tools" not in request["json"]
    assert set(json.loads(request["json"]["messages"][1]["content"].split(": ", 1)[1])) == {
        "schema_version", "incident_class", "evidence_integrity", "captured_item_count",
        "image_scan_count", "deterministic_severity", "vulnerability_counts",
    }
    assert secret not in request["json"]["messages"][1]["content"]


@pytest.mark.asyncio
@pytest.mark.parametrize("response", [
    _completion('{"summary":"valid","findings":[],"uncertainty":[],"extra":"no"}'),
    _completion('{"summary":"valid","summary":"duplicate","findings":[],"uncertainty":[]}'),
    json.dumps({"choices": [{"finish_reason": "tool_calls", "message": {
        "role": "assistant", "content": "{}", "tool_calls": [{"id": "1"}],
    }}]}).encode(),
])
async def test_deepseek_provider_rejects_invalid_or_tool_call_completion(monkeypatch, response):
    fake_client = _AsyncClient(_AsyncStream(response))
    monkeypatch.setattr(llm.httpx2, "AsyncClient", lambda **kwargs: fake_client)

    with pytest.raises(llm.DeepSeekProviderError) as error:
        await llm.DeepSeekRCAProvider("private-key-marker").analyze(_context())

    assert "private-key-marker" not in str(error.value)


@pytest.mark.asyncio
async def test_deepseek_schema_diagnostic_only_reports_safe_field_and_error_type(monkeypatch):
    content = json.dumps({
        "summary": "valid",
        "findings": [],
        "uncertainty": [],
        "private-provider-value": "do not echo",
    })
    fake_client = _AsyncClient(_AsyncStream(_completion(content)))
    monkeypatch.setattr(llm.httpx2, "AsyncClient", lambda **kwargs: fake_client)

    with pytest.raises(llm.DeepSeekProviderError) as error:
        await llm.DeepSeekRCAProvider("private-key-marker").analyze(_context())

    assert "other:extra_forbidden" in str(error.value)
    assert "private-provider-value" not in str(error.value)
    assert "do not echo" not in str(error.value)
    assert "private-key-marker" not in str(error.value)


@pytest.mark.asyncio
async def test_deepseek_provider_normalizes_single_sentence_advisory_fields(monkeypatch):
    content = json.dumps({
        "summary": "The aggregate indicates elevated risk.",
        "findings": "Three high findings were counted.",
        "uncertainty": "The aggregate does not identify affected packages.",
    })
    fake_client = _AsyncClient(_AsyncStream(_completion(content)))
    monkeypatch.setattr(llm.httpx2, "AsyncClient", lambda **kwargs: fake_client)

    narrative = await llm.DeepSeekRCAProvider("private-key-marker").analyze(_context())

    assert narrative.findings == ["Three high findings were counted."]
    assert narrative.uncertainty == ["The aggregate does not identify affected packages."]


@pytest.mark.asyncio
async def test_deepseek_provider_rejects_http_error_and_response_over_limit(monkeypatch):
    http_error = _AsyncClient(_AsyncStream(b"private provider detail", status_code=429))
    monkeypatch.setattr(llm.httpx2, "AsyncClient", lambda **kwargs: http_error)
    with pytest.raises(llm.DeepSeekProviderError, match=r"non-success status \(429\)"):
        await llm.DeepSeekRCAProvider("private-key-marker").analyze(_context())

    oversized = _AsyncClient(_AsyncStream(b"x" * (llm.MAX_RESPONSE_BYTES + 1)))
    monkeypatch.setattr(llm.httpx2, "AsyncClient", lambda **kwargs: oversized)
    with pytest.raises(llm.DeepSeekProviderError, match="size limit"):
        await llm.DeepSeekRCAProvider("private-key-marker").analyze(_context())
