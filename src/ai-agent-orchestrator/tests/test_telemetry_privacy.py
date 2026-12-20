from contextlib import asynccontextmanager
from types import SimpleNamespace

from fastapi import FastAPI
from fastapi.testclient import TestClient
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
import pytest

from qshield import telemetry
from qshield import runtime


class RecordingSpan:
    def __init__(self, name):
        self.name = name
        self.attributes = {}

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def set_attribute(self, key, value):
        self.attributes[key] = value

    def set_status(self, *_):
        pass


class RecordingTracer:
    def __init__(self):
        self.spans = []

    def start_as_current_span(self, name, **_):
        span = RecordingSpan(name)
        self.spans.append(span)
        return span


def test_http_telemetry_records_route_metadata_without_request_secrets(monkeypatch):
    tracer = RecordingTracer()
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:4317")
    monkeypatch.setattr(telemetry, "_provider", object())
    monkeypatch.setattr(telemetry.trace, "get_tracer", lambda _: tracer)
    app = FastAPI()

    @app.post("/incidents/{incident_id}")
    async def incident():
        return {"ok": True}

    @app.get("/healthz")
    async def health():
        return {"status": "ok"}

    @app.get("/readyz")
    async def readiness():
        return {"status": "ready"}

    @app.get("/metrics")
    async def metrics():
        return "qshield_test_metric 1\n"

    telemetry.configure_fastapi(app)
    with TestClient(app) as client:
        response = client.post(
            "/incidents/incident-123?api_key=query-secret",
            headers={"Authorization": "Bearer header-secret"},
            json={"email": "person@example.test", "token": "body-secret"},
        )
        assert response.status_code == 200
        assert client.get("/healthz").status_code == 200
        assert client.get("/readyz").status_code == 200
        assert client.get("/metrics").status_code == 200

    assert len(tracer.spans) == 1
    span = tracer.spans[0]
    assert span.name == "http.server"
    assert span.attributes == {
        "http.request.method": "POST",
        "http.route": "/incidents/{incident_id}",
        "http.response.status_code": 200,
    }
    assert not any(
        secret in repr(span.attributes)
        for secret in ("query-secret", "header-secret", "person@example.test", "body-secret")
    )


def test_http_telemetry_does_not_export_exception_message_or_stack(monkeypatch):
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:4317")
    monkeypatch.setattr(telemetry, "_provider", object())
    monkeypatch.setattr(telemetry.trace, "get_tracer", provider.get_tracer)
    app = FastAPI()

    @app.post("/incidents/{incident_id}")
    async def fail_request():
        raise RuntimeError("Bearer header-secret exposed person@example.test")

    telemetry.configure_fastapi(app)
    try:
        with TestClient(app, raise_server_exceptions=False) as client:
            response = client.post(
                "/incidents/incident-123?api_key=query-secret",
                headers={"Authorization": "Bearer header-secret"},
                json={"email": "person@example.test"},
            )
        assert response.status_code == 500
        spans = exporter.get_finished_spans()
        assert len(spans) == 1
        span = spans[0]
        assert span.status.description == "HTTP request failed"
        exported = repr((span.attributes, span.events, span.status))
        assert not any(
            secret in exported
            for secret in ("header-secret", "query-secret", "person@example.test", "Bearer ")
        )
        assert not span.events
    finally:
        provider.shutdown()


@pytest.mark.asyncio
async def test_mcp_telemetry_records_tool_identity_without_arguments_or_result(monkeypatch):
    tracer = RecordingTracer()
    monkeypatch.setattr(runtime, "tool_tracer", lambda: tracer)

    class HttpClient:
        def __init__(self, **_):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return False

    class Session:
        def __init__(self, *_):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return False

        async def initialize(self):
            return None

        async def call_tool(self, _name, arguments):
            assert arguments == {"token": "argument-secret"}
            return SimpleNamespace(is_error=False, structured_content={"token": "result-secret"})

    @asynccontextmanager
    async def fake_streamable_http_client(*_, **__):
        yield object(), object()

    monkeypatch.setattr(runtime.httpx2, "AsyncClient", HttpClient)
    monkeypatch.setattr(runtime, "streamable_http_client", fake_streamable_http_client)
    monkeypatch.setattr(runtime, "ClientSession", Session)

    workflow = runtime.IncidentWorkflow(repository=object())
    workflow._mcp_tokens = {"k8s-mcp": "a" * 64}
    result = await workflow._tool(
        "k8s-mcp", 8000, "inspect_pod", {"token": "argument-secret"}
    )

    assert result == {"token": "result-secret"}
    assert len(tracer.spans) == 1
    span = tracer.spans[0]
    assert span.name == "mcp.tool"
    assert span.attributes == {"mcp.server": "k8s-mcp", "mcp.tool": "inspect_pod"}
    assert "argument-secret" not in repr(span.attributes)
    assert "result-secret" not in repr(span.attributes)


@pytest.mark.asyncio
async def test_mcp_telemetry_does_not_export_exception_message_or_stack(monkeypatch):
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    monkeypatch.setattr(runtime, "tool_tracer", lambda: provider.get_tracer("qshield.mcp"))

    class HttpClient:
        def __init__(self, **_):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return False

    class Session:
        def __init__(self, *_):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return False

        async def initialize(self):
            return None

        async def call_tool(self, *_):
            raise RuntimeError("Bearer header-secret exposed person@example.test")

    @asynccontextmanager
    async def fake_streamable_http_client(*_, **__):
        yield object(), object()

    monkeypatch.setattr(runtime.httpx2, "AsyncClient", HttpClient)
    monkeypatch.setattr(runtime, "streamable_http_client", fake_streamable_http_client)
    monkeypatch.setattr(runtime, "ClientSession", Session)

    workflow = runtime.IncidentWorkflow(repository=object())
    workflow._mcp_tokens = {"k8s-mcp": "a" * 64}
    try:
        with pytest.raises(RuntimeError):
            await workflow._tool("k8s-mcp", 8000, "inspect_pod", {"pod_uid": "uid-secret"})
        spans = exporter.get_finished_spans()
        assert len(spans) == 1
        span = spans[0]
        assert span.status.description == "MCP tool call failed"
        exported = repr((span.attributes, span.events, span.status))
        assert not any(
            secret in exported
            for secret in ("header-secret", "person@example.test", "uid-secret", "Bearer ")
        )
        assert not span.events
    finally:
        provider.shutdown()
