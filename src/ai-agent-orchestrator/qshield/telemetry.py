from __future__ import annotations

import os
from threading import Lock

from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.trace import Status, StatusCode

_provider: TracerProvider | None = None
_provider_lock = Lock()


def configure_fastapi(app) -> TracerProvider | None:
    endpoint = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()
    if not endpoint:
        return None

    global _provider
    with _provider_lock:
        if _provider is None:
            _provider = TracerProvider(resource=Resource.create({
                "service.name": os.getenv("OTEL_SERVICE_NAME", "quantumshield-ai-agent-orchestrator"),
            }))
            _provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=endpoint)))
            trace.set_tracer_provider(_provider)

    tracer = trace.get_tracer("qshield.http")

    @app.middleware("http")
    async def trace_request(request, call_next):
        if request.scope.get("path") in {"/healthz", "/readyz", "/metrics"}:
            return await call_next(request)

        with tracer.start_as_current_span(
            "http.server", record_exception=False, set_status_on_exception=False,
        ) as span:
            span.set_attribute("http.request.method", request.method)
            try:
                response = await call_next(request)
            except Exception:
                span.set_status(Status(StatusCode.ERROR, "HTTP request failed"))
                raise
            route = request.scope.get("route")
            if route is not None:
                span.set_attribute("http.route", route.path)
            span.set_attribute("http.response.status_code", response.status_code)
            if response.status_code >= 500:
                span.set_status(Status(StatusCode.ERROR, "HTTP server error"))
            return response
    return _provider


def tool_tracer():
    return trace.get_tracer("qshield.mcp")


def mark_tool_error(span) -> None:
    span.set_status(Status(StatusCode.ERROR, "MCP tool call failed"))
