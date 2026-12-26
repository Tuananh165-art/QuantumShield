from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import math
import os
import re
import tempfile
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from threading import Lock
from typing import Any
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import ValidationError

from .contracts import ApprovalDecision, FalcoAlert, IsolationProbeReport
from .devsecops_dashboard import DEVSECOPS_DASHBOARD_HTML
from .graph import _retryable_transport_error
from .llm import llm_analysis_metrics
from .notifications import send_approval_notification
from .readiness import READINESS_METRIC_SLOTS, SYSTEM_CBOM_PROFILE, readiness_snapshot
from .repository import IncidentRepository
from .telemetry import configure_fastapi

MAX_BODY_BYTES = 1_048_576
_LOGGER = logging.getLogger(__name__)


def _reject_json_constant(_: str) -> None:
    raise ValueError("non-standard JSON constant")


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _parse_finite_json_float(value: str) -> float:
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ValueError("JSON number is outside the finite range")
    return parsed


def create_app(
    *,
    repository: IncidentRepository | None = None,
    webhook_secret: str | None = None,
    falco_forwarder_token: str | None = None,
    operator_token: str | None = None,
    cluster_id: str | None = None,
    allow_synthetic_replay: bool | None = None,
    max_body_bytes: int = MAX_BODY_BYTES,
    webhook_rate_limit: int = 120,
    workflow: Any = None,
    cbom_path: str | None = None,
    readiness_report_path: str | None = None,
    readiness_trust_path: str | None = None,
) -> FastAPI:
    if not 1 <= max_body_bytes <= MAX_BODY_BYTES or not 1 <= webhook_rate_limit <= 10_000:
        raise ValueError("webhook limits are outside the allowed range")
    signing_secret = webhook_secret if webhook_secret is not None else os.getenv("QS_FALCO_WEBHOOK_SECRET", "")
    if signing_secret and (
        len(signing_secret) < 64
        or len(signing_secret) % 2
        or any(character not in "0123456789abcdefABCDEF" for character in signing_secret)
    ):
        raise ValueError("Falco HMAC secret must be 64 or more hexadecimal characters")
    forwarder_token = (
        falco_forwarder_token
        if falco_forwarder_token is not None
        else os.getenv("QS_FALCO_FORWARDER_TOKEN", "")
    )
    if forwarder_token and (
        len(forwarder_token) < 64
        or len(forwarder_token) % 2
        or any(character not in "0123456789abcdefABCDEF" for character in forwarder_token)
    ):
        raise ValueError("Falcosidekick token must be 64 or more hexadecimal characters")
    if signing_secret and forwarder_token and hmac.compare_digest(
        signing_secret.encode("utf-8"), forwarder_token.encode("ascii")
    ):
        raise ValueError("Falcosidekick token must differ from the Falco HMAC secret")
    ops_token = operator_token if operator_token is not None else os.getenv("QS_OPERATOR_TOKEN", "")
    if ops_token and (
        len(ops_token) < 64
        or len(ops_token) % 2
        or any(character not in "0123456789abcdefABCDEF" for character in ops_token)
    ):
        raise ValueError("operator token must be 64 or more hexadecimal characters")
    if ops_token and signing_secret and hmac.compare_digest(ops_token.encode("ascii"), signing_secret.encode("utf-8")):
        raise ValueError("operator token must differ from the Falco HMAC secret")
    if ops_token and forwarder_token and hmac.compare_digest(ops_token.encode("ascii"), forwarder_token.encode("ascii")):
        raise ValueError("operator token must differ from the Falcosidekick token")
    database_path = os.getenv("QS_DATABASE_PATH")
    if database_path is None:
        database_path = os.path.join(tempfile.gettempdir(), "qshield", "incidents.sqlite")
    repo = repository or IncidentRepository(database_path)

    processing_lock = asyncio.Lock()
    processing_incidents: set[str] = set()

    async def process_pending(worker, incident_id: str) -> dict[str, Any] | None:
        async with processing_lock:
            incident = repo.get(incident_id)
            if not incident or incident["status"] != "NEW" or incident_id in processing_incidents:
                return incident
            processing_incidents.add(incident_id)
        try:
            try:
                await worker.process(incident)
            except Exception as exc:
                if not _retryable_transport_error(exc):
                    repo.set_workflow_failure(incident_id, "WORKFLOW_FAILED")
            current = repo.get(incident_id) or incident
            if approval_webhook_url and current.get("status") == "NEEDS_APPROVAL":
                try:
                    await send_approval_notification(approval_webhook_url, current)
                except Exception:
                    _LOGGER.warning("approval notification delivery failed")
            return current
        finally:
            async with processing_lock:
                processing_incidents.discard(incident_id)

    async def recover_pending(worker) -> None:
        after = None
        while pending := repo.pending_new(after=after):
            for incident in pending:
                await process_pending(worker, incident["id"])
            after = (pending[-1]["created_at"], pending[-1]["id"])

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        try:
            if workflow is False:
                app.state.workflow = None
                yield
                return
            if workflow is not None and workflow is not True:
                app.state.workflow = workflow
                await recover_pending(workflow)
                yield
                return
            from .runtime import IncidentWorkflow

            async with IncidentWorkflow(repo) as worker:
                app.state.workflow = worker
                await recover_pending(worker)
                yield
        finally:
            provider = getattr(app.state, "telemetry_provider", None)
            if provider is not None:
                provider.force_flush(timeout_millis=2_000)

    app = FastAPI(title="QuantumShield Security Orchestrator", docs_url=None, redoc_url=None, lifespan=lifespan)
    app.state.telemetry_provider = configure_fastapi(app)
    replay_enabled = allow_synthetic_replay
    if replay_enabled is None:
        replay_enabled = os.getenv("QS_ALLOW_SYNTHETIC_REPLAY", "").lower() == "true"
    target_cluster = cluster_id if cluster_id is not None else os.getenv("QS_CLUSTER_ID", "local")
    readiness_path = cbom_path if cbom_path is not None else os.getenv("QS_CBOM_PATH")
    readiness_report = (
        readiness_report_path if readiness_report_path is not None
        else os.getenv("QS_READINESS_REPORT_PATH")
    )
    readiness_trust = (
        readiness_trust_path if readiness_trust_path is not None
        else os.getenv("QS_READINESS_TRUST_PATH")
    )
    approval_webhook_url = os.getenv("QS_ALERT_WEBHOOK_URL", "")
    counters = {"accepted": 0, "rejected": 0, "isolated": 0}
    request_times = {"webhook": deque(), "operator": deque()}
    rate_lock = Lock()

    def rate_limited(bucket: str) -> bool:
        now = time.monotonic()
        with rate_lock:
            times = request_times[bucket]
            while times and times[0] <= now - 60:
                times.popleft()
            if len(times) >= webhook_rate_limit:
                return True
            times.append(now)
            return False

    def authorize_operator(request: Request) -> str:
        if not ops_token:
            raise HTTPException(status_code=503, detail="operator authentication is not configured")
        supplied = request.headers.get("authorization", "")
        expected = f"Bearer {ops_token}"
        if not hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8")):
            raise HTTPException(status_code=401, detail="operator authentication required")
        return "configured-operator"

    async def read_body(request: Request) -> bytes:
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > max_body_bytes:
                raise HTTPException(status_code=413, detail="request body exceeds limit")
            body.extend(chunk)
        return bytes(body)

    def parse_request_json(body: bytes) -> Any:
        return json.loads(
            body.decode("utf-8"),
            object_pairs_hook=_unique_json_object,
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_json_float,
        )

    async def ingest(
        request: Request, *, provenance: str, falcosidekick: bool = False
    ) -> dict[str, Any]:
        if provenance == "falco":
            if falcosidekick:
                if not forwarder_token:
                    raise HTTPException(
                        status_code=503,
                        detail="Falcosidekick authentication is not configured",
                    )
                supplied = request.headers.get("x-quantumshield-falco-token", "")
                if not hmac.compare_digest(supplied.encode("utf-8"), forwarder_token.encode("utf-8")):
                    counters["rejected"] += 1
                    raise HTTPException(status_code=401, detail="invalid Falcosidekick token")
                body = await read_body(request)
            else:
                if not signing_secret:
                    raise HTTPException(status_code=503, detail="Falco webhook authentication is not configured")
                body = await read_body(request)
                supplied = request.headers.get("x-quantumshield-signature", "")
                expected = "sha256=" + hmac.new(
                    signing_secret.encode("utf-8"), body, hashlib.sha256
                ).hexdigest()
                if not hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8")):
                    counters["rejected"] += 1
                    raise HTTPException(status_code=401, detail="invalid webhook signature")
            if rate_limited("webhook"):
                raise HTTPException(status_code=429, detail="webhook rate limit exceeded", headers={"Retry-After": "60"})
        else:
            authorize_operator(request)
            body = await read_body(request)
            if rate_limited("operator"):
                raise HTTPException(status_code=429, detail="operator request rate limit exceeded", headers={"Retry-After": "60"})

        try:
            payload = parse_request_json(body)
            if not isinstance(payload, dict):
                raise ValueError("webhook must be a JSON object")
            alert = FalcoAlert.from_falco_payload(payload, provenance=provenance)  # type: ignore[arg-type]
        except (json.JSONDecodeError, ValidationError, ValueError) as exc:
            counters["rejected"] += 1
            raise HTTPException(status_code=400, detail="invalid Falco event") from exc

        if not alert.actionable:
            counters["accepted"] += 1
            return {"status": "IGNORED_LOW_PRIORITY", "source": alert.provenance}
        try:
            target = alert.pod_target(cluster=target_cluster)
        except (ValueError, ValidationError) as exc:
            counters["rejected"] += 1
            raise HTTPException(status_code=422, detail="event target is not an allowed Boutique Pod") from exc

        incident, created = repo.accept(alert, target)
        worker = getattr(app.state, "workflow", None)
        if worker and incident["status"] == "NEW":
            incident = await process_pending(worker, incident["id"]) or incident
        counters["accepted"] += 1
        return {
            "status": incident["status"],
            "incident_id": incident["id"],
            "source": incident["source"],
            "created": created,
            "occurrence_count": incident["occurrence_count"],
        }

    @app.post("/webhook/falco", status_code=202)
    async def falco_webhook(request: Request):
        return await ingest(request, provenance="falco")

    @app.post("/webhook/falcosidekick", status_code=202)
    async def falcosidekick_webhook(request: Request):
        return await ingest(request, provenance="falco", falcosidekick=True)

    @app.post("/webhook/replay", status_code=202)
    async def replay_webhook(request: Request):
        if not replay_enabled:
            raise HTTPException(status_code=404, detail="replay endpoint is disabled")
        return await ingest(request, provenance="synthetic_replay")

    @app.get("/healthz")
    async def healthz():
        return {"status": "ok"}

    @app.get("/readyz")
    async def readyz():
        try:
            repo.list(limit=1)
        except Exception as exc:
            raise HTTPException(status_code=503, detail="incident store unavailable") from exc
        if not ops_token:
            raise HTTPException(status_code=503, detail="operator authentication is not configured")
        if not signing_secret or not forwarder_token:
            raise HTTPException(status_code=503, detail="Falco webhook authentication is not configured")
        return {"status": "ready"}

    @app.get("/metrics", response_class=PlainTextResponse)
    async def metrics():
        (cbom_available, score, coverage, runtime_coverage), slot_status = readiness_snapshot(
            readiness_path, readiness_report, readiness_trust,
        )
        slot_lines = "".join(
            f'quantumshield_readiness_slot_verified{{category="{READINESS_METRIC_SLOTS[slot][1]}",'
            f'slot="{slot}",weight="{SYSTEM_CBOM_PROFILE[READINESS_METRIC_SLOTS[slot][0]][2]:.3f}"}} {verified}\n'
            for slot, verified in slot_status.items()
        )
        return (
            "# HELP quantumshield_cbom_available Whether a schema-valid fixed-profile CBOM is loaded; provenance is not verified.\n"
            "# TYPE quantumshield_cbom_available gauge\n"
            f"quantumshield_cbom_available {cbom_available}\n"
            "# HELP quantumshield_readiness_score Weighted score from the fixed CBOM profile and separately trusted runtime proofs.\n"
            "# TYPE quantumshield_readiness_score gauge\n"
            f"quantumshield_readiness_score {score}\n"
            "# HELP quantumshield_readiness_coverage Weighted inventory coverage from 0 to 100.\n"
            "# TYPE quantumshield_readiness_coverage gauge\n"
            f"quantumshield_readiness_coverage {coverage}\n"
            "# HELP quantumshield_readiness_runtime_coverage Weighted coverage from unexpired signature-verified proofs for the owner-pinned deployment.\n"
            "# TYPE quantumshield_readiness_runtime_coverage gauge\n"
            f"quantumshield_readiness_runtime_coverage {runtime_coverage}\n"
            "# HELP quantumshield_readiness_slot_verified Whether a fixed profile slot has a currently trusted signed runtime proof.\n"
            "# TYPE quantumshield_readiness_slot_verified gauge\n"
            f"{slot_lines}"
            "# HELP quantumshield_forensics_signed_total Incidents with persisted, verified ML-DSA forensic evidence.\n"
            "# TYPE quantumshield_forensics_signed_total counter\n"
            f"quantumshield_forensics_signed_total {repo.count_verified_evidence()}\n"
            "# HELP quantumshield_incidents_total Ingested incident webhook events.\n"
            "# TYPE quantumshield_incidents_total counter\n"
            f'quantumshield_incidents_total{{result="accepted"}} {counters["accepted"]}\n'
            f'quantumshield_incidents_total{{result="rejected"}} {counters["rejected"]}\n'
            "# HELP quantumshield_pods_isolated_total Pods with verified local isolation.\n"
            "# TYPE quantumshield_pods_isolated_total counter\n"
            f"quantumshield_pods_isolated_total {counters['isolated']}\n"
            "# HELP quantumshield_llm_analyses_total Completed incident narratives by bounded analysis source.\n"
            "# TYPE quantumshield_llm_analyses_total counter\n"
            f"{llm_analysis_metrics()}"
        )

    @app.get("/api/ci/{commit_sha}")
    async def commit_ci_runs(commit_sha: str, request: Request):
        authorize_operator(request)
        if not re.fullmatch(r"[0-9a-fA-F]{40}", commit_sha):
            raise HTTPException(status_code=400, detail="full 40-character commit SHA required")
        if rate_limited("operator"):
            raise HTTPException(status_code=429, detail="CI lookup rate limit exceeded", headers={"Retry-After": "60"})
        worker = getattr(app.state, "workflow", None)
        lookup = getattr(worker, "read_commit_ci", None)
        if lookup is None:
            raise HTTPException(status_code=503, detail="read-only GitHub CI lookup is unavailable")
        try:
            return await lookup(commit_sha)
        except Exception as exc:
            if _retryable_transport_error(exc):
                raise HTTPException(status_code=503, detail="GitHub CI lookup is temporarily unavailable") from exc
            raise HTTPException(status_code=502, detail="GitHub CI lookup failed validation or request") from exc

    @app.get("/api/incidents")
    async def incidents(request: Request, limit: int = 100):
        authorize_operator(request)
        try:
            return repo.list(limit)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.get("/api/incidents/{incident_id}")
    async def incident_detail(incident_id: str, request: Request):
        authorize_operator(request)
        incident = repo.get(incident_id)
        if incident is None:
            raise HTTPException(status_code=404, detail="incident not found")
        return incident

    @app.post("/api/incidents/{incident_id}/release")
    async def release_incident(incident_id: str, request: Request):
        actor = authorize_operator(request)
        if rate_limited("operator"):
            raise HTTPException(status_code=429, detail="release rate limit exceeded", headers={"Retry-After": "60"})
        worker = getattr(app.state, "workflow", None)
        release = getattr(worker, "release", None)
        if release is None:
            raise HTTPException(status_code=503, detail="live Kubernetes release is unavailable")
        try:
            status = await release(incident_id, actor)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="incident not found") from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail="release rejected by incident state or binding") from exc
        except Exception as exc:
            if _retryable_transport_error(exc):
                raise HTTPException(status_code=503, detail="release workflow is temporarily unavailable") from exc
            raise HTTPException(status_code=502, detail="release workflow failed") from exc
        if status != "RELEASED_UNVERIFIED":
            raise HTTPException(status_code=502, detail="release workflow returned an unexpected status")
        return {"incident_id": incident_id, "action": "release_pod_isolation", "status": status}

    @app.post("/api/incidents/{incident_id}/decision")
    async def incident_decision(incident_id: str, request: Request):
        actor = authorize_operator(request)
        if rate_limited("operator"):
            raise HTTPException(status_code=429, detail="decision rate limit exceeded", headers={"Retry-After": "60"})
        execution_status = "RECORDED"
        try:
            payload = parse_request_json(await read_body(request))
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail="invalid decision JSON") from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="decision body must be a JSON object")
        try:
            payload["actor"] = actor
            incident = repo.get(incident_id)
            if incident and incident["status"] == "NEEDS_APPROVAL":
                payload["expires_at"] = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
            elif incident and isinstance(incident.get("approval"), dict):
                saved_approval = incident["approval"]
                try:
                    replay = ApprovalDecision.model_validate({
                        **payload, "expires_at": saved_approval["expires_at"],
                    }).model_dump(mode="json")
                except (KeyError, ValidationError):
                    pass
                else:
                    if replay == saved_approval:
                        payload = replay
            decision = ApprovalDecision.model_validate(payload)
            if decision.incident_id != incident_id:
                raise ValueError("path incident id does not match approval")
            values = decision.model_dump(mode="json")
            repo.set_decision(incident_id, values)
            execution_status = "APPROVED" if decision.decision == "approve" else "REJECTED"
            worker = getattr(app.state, "workflow", None)
            if worker:
                try:
                    status = await worker.decide(incident_id, values)
                except Exception as exc:
                    repo.set_workflow_failure(incident_id, "WORKFLOW_FAILED")
                    if _retryable_transport_error(exc):
                        raise HTTPException(
                            status_code=503,
                            detail="workflow temporarily unavailable after recording the decision",
                        ) from exc
                    raise HTTPException(status_code=502, detail="workflow failed after recording the decision") from exc
                if (decision.decision == "reject" and status != "REJECTED") or (
                    decision.decision == "approve"
                    and status not in {"APPLIED_UNVERIFIED", "FAILED", "ISOLATED_VERIFIED"}
                ):
                    repo.set_workflow_failure(incident_id, "WORKFLOW_FAILED")
                    raise HTTPException(status_code=502, detail="workflow did not accept the recorded decision")
                if status in {"APPLIED_UNVERIFIED", "FAILED"}:
                    repo.set_containment(incident_id, status)
                    execution_status = status
                elif status == "ISOLATED_VERIFIED":
                    current = repo.get(incident_id)
                    if not current or current["status"] != "ISOLATED_VERIFIED" or not current["verification"]:
                        raise ValueError("isolation verification evidence is missing")
                    execution_status = status
        except (ValidationError, ValueError, KeyError) as exc:
            if isinstance(exc, KeyError):
                raise HTTPException(status_code=404, detail="incident not found") from exc
            raise HTTPException(status_code=409, detail="decision rejected by incident state or binding") from exc
        return {"incident_id": incident_id, "decision": decision.decision, "status": execution_status}

    @app.post("/api/incidents/{incident_id}/isolation-verification")
    async def isolation_verification(incident_id: str, request: Request):
        actor = authorize_operator(request)
        if rate_limited("operator"):
            raise HTTPException(status_code=429, detail="verification rate limit exceeded", headers={"Retry-After": "60"})
        try:
            payload = parse_request_json(await read_body(request))
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail="invalid probe report JSON") from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="probe report must be a JSON object")
        try:
            report = IsolationProbeReport.model_validate(payload)
            if str(report.incident_id) != incident_id:
                raise ValueError("path incident id does not match probe report")
            now = datetime.now(timezone.utc)
            if (report.observed_at.tzinfo is None
                    or report.observed_at < now - timedelta(minutes=10)
                    or report.observed_at > now + timedelta(seconds=30)):
                raise ValueError("probe report is stale or from the future")
            incident = repo.get(incident_id)
            if incident is None:
                raise KeyError("incident not found")
            attestation = {"actor": actor, "report": report.model_dump(mode="json")}
            already_recorded = (
                incident["status"] == "ISOLATED_VERIFIED"
                and incident["verification"] == attestation
            )
            if not already_recorded:
                target = incident["target"]
                approval = incident["approval"] or {}
                evidence = incident["evidence"] or {}
                if (incident["status"] != "APPLIED_UNVERIFIED"
                        or incident["containment_status"] != "APPLIED_UNVERIFIED"
                        or report.cluster != target["cluster"]
                        or report.namespace != target["namespace"]
                        or report.pod_name != target["name"]
                        or str(report.pod_uid) != str(target["uid"])
                        or report.source_pod_uid in {report.pod_uid, report.sibling_pod_uid}
                        or report.sibling_pod_uid == report.pod_uid
                        or approval.get("decision") != "approve"
                        or approval.get("action") != "isolate_pod_network"
                        or str(approval.get("pod_uid")) != str(report.pod_uid)
                        or approval.get("evidence_sha256") != evidence.get("archive_sha256")):
                    raise ValueError("probe report does not match the approved incident target")
                worker = getattr(app.state, "workflow", None)
                verify_isolation_report = getattr(worker, "verify_isolation_report", None)
                if verify_isolation_report is None:
                    raise HTTPException(status_code=503, detail="live Kubernetes verification is unavailable")
                await verify_isolation_report(report, incident["target"])
            recorded = repo.record_probe_verification(incident_id, report, actor=actor)
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail="invalid isolation probe report") from exc
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="incident not found") from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail="live Kubernetes verification failed") from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail="probe report does not match current incident state") from exc
        except Exception as exc:
            if _retryable_transport_error(exc):
                raise HTTPException(
                    status_code=503,
                    detail="live Kubernetes verification is temporarily unavailable",
                ) from exc
            raise
        if recorded:
            counters["isolated"] += 1
        return {"incident_id": incident_id, "probe_id": str(report.probe_id),
                "status": "ISOLATED_VERIFIED", "recorded": recorded}

    @app.get("/ui", response_class=HTMLResponse)
    async def dashboard():
        return _DASHBOARD_HTML

    @app.get("/devsecops", response_class=HTMLResponse)
    async def devsecops_dashboard():
        return DEVSECOPS_DASHBOARD_HTML

    app.state.incident_repository = repo
    if workflow is not None and workflow is not True and workflow is not False:
        app.state.workflow = workflow
    return app



_DASHBOARD_HTML = """<!doctype html>
<html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>QuantumShield - Điều tra sự cố</title>
<style>body{font:16px system-ui;max-width:900px;margin:2rem auto;padding:0 1rem;color:#172033}button,input{font:inherit;padding:.55rem;margin:.25rem}article,section{border:1px solid #bbc4d4;border-radius:8px;padding:1rem;margin:1rem 0}.agent-flow{background:#f3f7fc}.analysis{background:#f7fafc;border-left:4px solid #3169a8;padding:.75rem;margin:.75rem 0}.analysis h3{margin:.1rem 0 .5rem}.analysis ul{margin:.25rem 0 .75rem}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f3f5f8;padding:.75rem}</style></head>
<body><nav><a href="/ui">AI Incident &amp; HITL</a> · <a href="/devsecops">DevSecOps pipeline</a></nav><h1>QuantumShield - Điều tra sự cố</h1><label>Mã xác thực operator <input id="token" type="password" autocomplete="off" aria-label="Mã xác thực operator"></label>
<button id="load">Tải sự cố</button><p id="message" role="status"></p>
<section class="agent-flow" aria-labelledby="agent-flow-heading"><h2 id="agent-flow-heading">QuantumShield Agent hoạt động như thế nào?</h2>
<p><strong>Nói ngắn gọn:</strong> đây là agent tự chạy checklist khi có cảnh báo, không phải chatbot mà operator phải nhập câu hỏi để bắt đầu.</p>
<p>Ví dụ: Falco báo một tiến trình đáng ngờ trong Pod thanh toán. QuantumShield mở incident, kiểm tra target và evidence, rồi dừng để operator xem kết quả. Agent không tự cô lập Pod.</p>
<ol><li><strong>Sự kiện khởi động:</strong> Falco gửi cảnh báo đã xác thực. Replay tổng hợp chỉ dùng trong môi trường được bật rõ ràng.</li>
<li><strong>LangGraph điều phối:</strong> giống runbook có trạng thái; nó lần lượt chạy triage, điều tra, lưu checkpoint và tạm dừng ở cổng duyệt.</li>
<li><strong>MCP kết nối công cụ:</strong> giống các đầu nối có hợp đồng giới hạn. Forensics MCP lấy/xác minh evidence; Kubernetes MCP kiểm tra đúng Pod; Trivy MCP đọc scan image; containment MCP chỉ nhận lệnh sau khi được duyệt.</li>
<li><strong>Logic local đánh giá:</strong> code của QuantumShield tính severity và hành động đề xuất từ dữ liệu đã kiểm tra.</li>
<li><strong>DeepSeek giải thích tùy chọn:</strong> chỉ viết phần tóm tắt tham khảo từ aggregate của synthetic replay; không chọn công cụ, không thay severity và không quyết định cô lập.</li>
<li><strong>Operator sử dụng dashboard:</strong> nhập mã operator, bấm “Tải sự cố”, xem evidence/RCA và chọn “Duyệt cô lập” hoặc “Từ chối”. Chỉ nhánh được duyệt mới gọi containment MCP; trạng thái còn cần bước xác minh.</li></ol>
<p><strong>Ai làm gì?</strong> LangGraph điều phối quy trình; MCP gọi capability đã giới hạn; logic local giữ quyết định kỹ thuật; DeepSeek chỉ hỗ trợ diễn giải; operator duyệt hành động.</p>
<p>Muốn xem walkthrough an toàn trước khi dùng dashboard, chạy <code>scripts/demo-qshield-agent-local.ps1 -Decision Reject</code>. Bản này dùng MCP fixture trong bộ nhớ và không gọi AWS/Kubernetes. Xem hướng dẫn đầy đủ tại <code>docs/guides/10-ai-agent-deepseek-and-github-ci.md</code>.</p></section>
<main id="incidents"></main>
<script>
const token=document.querySelector('#token'), root=document.querySelector('#incidents'), message=document.querySelector('#message');
const ciSection=document.createElement('section'),ciHeading=document.createElement('h2'),ciLabel=document.createElement('label'),ciCommit=document.createElement('input'),ciButton=document.createElement('button'),ciMessage=document.createElement('p'),ciRuns=document.createElement('ul');
ciSection.setAttribute('aria-label','GitHub Actions read-only lookup');ciHeading.textContent='Xem CI theo commit SHA';ciLabel.textContent='Full commit SHA ';ciCommit.type='text';ciCommit.minLength=40;ciCommit.maxLength=40;ciCommit.autocomplete='off';ciLabel.append(ciCommit);ciButton.type='button';ciButton.textContent='Đọc trạng thái GitHub Actions';ciMessage.setAttribute('role','status');ciSection.append(ciHeading,ciLabel,ciButton,ciMessage,ciRuns);root.before(ciSection);
async function readCommitCi(){ciRuns.replaceChildren();const sha=ciCommit.value.trim();if(!/^[0-9a-f]{40}$/i.test(sha)){ciMessage.textContent='Nhập full commit SHA gồm 40 ký tự hex.';return}const r=await fetch('/api/ci/'+encodeURIComponent(sha),{headers:{Authorization:'Bearer '+token.value}});if(!r.ok){ciMessage.textContent='Không đọc được CI ('+r.status+').';return}const data=await r.json();ciMessage.textContent='Repo cố định: '+data.repository+' · '+data.total_count+' workflow run(s)';for(const run of data.runs){const li=document.createElement('li');li.textContent=run.name+' #'+run.run_number+' · '+run.status+' · '+(run.conclusion||'chưa có kết luận')+' · '+run.event;ciRuns.append(li)}}
async function decide(x,decision){const retry=x.status==='WORKFLOW_FAILED'&&x.approval;const payload=retry?x.approval:{decision,incident_id:x.id,pod_uid:x.target.uid,resource_version:x.target.resource_version,evidence_sha256:x.evidence.archive_sha256,action:'isolate_pod_network'};const r=await fetch('/api/incidents/'+encodeURIComponent(x.id)+'/decision',{method:'POST',headers:{Authorization:'Bearer '+token.value,'Content-Type':'application/json'},body:JSON.stringify(payload)});if(!r.ok){message.textContent='Workflow lỗi; quyết định vẫn được lưu ('+r.status+').';await load(false);return}message.textContent='Đã ghi nhận quyết định: '+(await r.json()).status;await load(false)}
async function release(x){if(!window.confirm('Gỡ cách ly Pod này? Trạng thái chỉ được ghi RELEASED_UNVERIFIED sau khi Kubernetes API phản hồi.'))return;const r=await fetch('/api/incidents/'+encodeURIComponent(x.id)+'/release',{method:'POST',headers:{Authorization:'Bearer '+token.value}});if(!r.ok){message.textContent='Không thể gỡ cách ly ('+r.status+').';await load(false);return}message.textContent='Đã gửi yêu cầu gỡ cách ly: RELEASED_UNVERIFIED.';await load(false)}
async function load(clear=true){root.replaceChildren();if(clear)message.textContent='';const r=await fetch('/api/incidents',{headers:{Authorization:'Bearer '+token.value}});if(!r.ok){message.textContent='Không tải được sự cố ('+r.status+').';return}for(const x of await r.json()){const a=document.createElement('article'),h=document.createElement('h2'),p=document.createElement('p'),pre=document.createElement('pre');h.textContent=x.event.rule+' - '+x.status;p.textContent=x.source+' | '+x.target.namespace+'/'+x.target.name+' | UID '+x.target.uid+' | số lần '+x.occurrence_count;pre.textContent=JSON.stringify({event:x.event,evidence:x.evidence,rca:x.rca,approval:x.approval,containment:x.containment_status,verification:x.verification,release_approval:x.release_approval,release_status:x.release_status,remediation:x.remediation},null,2);a.append(h,p);if(x.rca&&typeof x.rca==='object')a.append(renderAnalysis(x.rca));a.append(pre);if(x.status==='NEEDS_APPROVAL'&&x.evidence){for(const [label,decision] of [['Duyệt cô lập','approve'],['Từ chối','reject']]){const b=document.createElement('button');b.textContent=label;b.addEventListener('click',()=>decide(x,decision));a.append(b)}}else if(x.status==='WORKFLOW_FAILED'&&x.approval){const b=document.createElement('button');b.textContent='Thử lại đúng quyết định đã lưu';b.addEventListener('click',()=>decide(x,x.approval.decision));a.append(b)}else if(x.status==='ISOLATED_VERIFIED'){const b=document.createElement('button');b.textContent='Gỡ cách ly';b.addEventListener('click',()=>release(x));a.append(b)}root.append(a)}}
function textList(title,values){if(!Array.isArray(values)||values.length===0)return null;const group=document.createElement('div'),heading=document.createElement('strong'),list=document.createElement('ul');heading.textContent=title;for(const value of values){if(typeof value!=='string')continue;const item=document.createElement('li');item.textContent=value;list.append(item)}if(!list.childElementCount)return null;group.append(heading,list);return group}
function renderAnalysis(rca){const panel=document.createElement('section');panel.className='analysis';panel.setAttribute('aria-label','Kết quả phân tích sự cố');const heading=document.createElement('h3'),source=document.createElement('p'),local=document.createElement('p');heading.textContent='Kết quả điều tra: AI hỗ trợ, con người quyết định';const labels={deterministic_local:'Phân tích local; không gọi LLM',deepseek:'DeepSeek đã tạo lời giải thích advisory',local_fallback:'DeepSeek không khả dụng; giữ kết quả local'};source.textContent='Nguồn: '+(labels[rca.analysis_source]||'không xác định')+(rca.analysis_model?' · model '+rca.analysis_model:'');local.textContent='Đánh giá do logic local quyết định: mức độ '+(rca.severity||'chưa rõ')+'; hành động đề xuất '+(rca.recommended_action||'chưa rõ')+'; độ tin cậy '+(typeof rca.confidence==='number'?Math.round(rca.confidence*100)+'%':'chưa rõ')+'.';panel.append(heading,source,local);if(rca.summary){const summary=document.createElement('p');summary.textContent='Nhận định local: '+rca.summary;panel.append(summary)}if(rca.ai_summary){const ai=document.createElement('p');ai.textContent='Lời giải thích từ DeepSeek (chỉ tham khảo): '+rca.ai_summary;panel.append(ai)}else{const ai=document.createElement('p');ai.textContent='Incident này không có lời giải thích từ LLM.';panel.append(ai)}for(const group of [textList('Phát hiện local',rca.findings),textList('Phát hiện AI advisory',rca.ai_findings),textList('Điểm chưa chắc chắn',rca.ai_uncertainty&&rca.ai_uncertainty.length?rca.ai_uncertainty:rca.uncertainty)])if(group)panel.append(group);return panel}
document.querySelector('#load').addEventListener('click',()=>load());
ciButton.addEventListener('click',()=>readCommitCi());
</script></body></html>"""

app = create_app(workflow=True)
