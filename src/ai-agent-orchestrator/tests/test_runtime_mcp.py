import asyncio
from contextlib import asynccontextmanager
from types import SimpleNamespace

import pytest


@pytest.mark.asyncio
async def test_concurrent_approval_retries_resume_langgraph_once():
    from qshield.runtime import IncidentWorkflow

    class Repository:
        def get(self, _incident_id):
            return {"status": "APPROVED"}

    class Graph:
        def __init__(self):
            self.resume_started = asyncio.Event()
            self.release_resume = asyncio.Event()
            self.resume_calls = 0

        async def aget_state(self, _config):
            if self.resume_calls:
                return SimpleNamespace(next=(), values={"containment_status": "APPLIED_UNVERIFIED"})
            return SimpleNamespace(next=("approval",), values={}, tasks=[SimpleNamespace(interrupts=("pending",))])

        async def ainvoke(self, _command, _config):
            self.resume_calls += 1
            self.resume_started.set()
            await self.release_resume.wait()
            return {"containment_status": "APPLIED_UNVERIFIED"}

    workflow = IncidentWorkflow(repository=Repository())
    graph = Graph()
    workflow.graph = graph
    decision = {"decision": "approve"}

    first = asyncio.create_task(workflow.decide("incident-1", decision))
    await graph.resume_started.wait()
    second = asyncio.create_task(workflow.decide("incident-1", decision))
    graph.release_resume.set()

    assert await asyncio.gather(first, second) == ["APPLIED_UNVERIFIED", "APPLIED_UNVERIFIED"]
    assert graph.resume_calls == 1


@pytest.mark.asyncio
async def test_rejected_decision_retry_returns_rejected_without_resuming_graph_again():
    from qshield.runtime import IncidentWorkflow

    decision = {"decision": "reject", "incident_id": "incident-1"}

    class Repository:
        def get(self, _incident_id):
            return {"status": "REJECTED", "approval": decision}

    class Graph:
        def __init__(self):
            self.resume_calls = 0

        async def aget_state(self, _config):
            if self.resume_calls:
                return SimpleNamespace(next=(), values={
                    "approval_status": "REJECTED", "containment_status": "NOT_REQUESTED",
                })
            return SimpleNamespace(next=("approval",), values={}, tasks=[SimpleNamespace(interrupts=("pending",))])

        async def ainvoke(self, _command, _config):
            self.resume_calls += 1
            return {"approval_status": "REJECTED", "containment_status": "NOT_REQUESTED"}

    workflow = IncidentWorkflow(repository=Repository())
    graph = Graph()
    workflow.graph = graph

    assert await workflow.decide("incident-1", decision) == "REJECTED"
    assert await workflow.decide("incident-1", decision) == "REJECTED"
    assert graph.resume_calls == 1


@pytest.mark.asyncio
async def test_runtime_retries_failed_containment_node_without_replaying_approval():
    from qshield.runtime import IncidentWorkflow

    class Repository:
        def get(self, _incident_id):
            return {"status": "WORKFLOW_FAILED"}

    class Graph:
        async def aget_state(self, _config):
            return SimpleNamespace(
                next=("containment",), values={}, tasks=[SimpleNamespace(interrupts=())],
            )

        async def ainvoke(self, command, _config):
            assert command is None
            return {"containment_status": "APPLIED_UNVERIFIED"}

    workflow = IncidentWorkflow(repository=Repository())
    workflow.graph = Graph()

    assert await workflow.decide("incident-1", {"decision": "approve"}) == "APPLIED_UNVERIFIED"


@pytest.mark.asyncio
async def test_unknown_containment_mcp_patch_outcome_remains_resumable(monkeypatch):
    from datetime import datetime, timedelta, timezone
    from uuid import uuid4

    from qshield import runtime
    from qshield.runtime import IncidentWorkflow

    workflow = IncidentWorkflow(repository=object())
    incident_id = str(uuid4())
    uid = str(uuid4())
    digest = "a" * 64
    decision = {
        "decision": "approve", "actor": "operator", "incident_id": incident_id,
        "pod_uid": uid, "resource_version": "12", "evidence_sha256": digest,
        "action": "isolate_pod_network",
        "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=4)).isoformat(),
    }

    async def tool(*_args, **_kwargs):
        return {"status": "APPLY_OUTCOME_UNKNOWN"}

    monkeypatch.setattr(workflow, "_tool", tool)
    monkeypatch.setattr(runtime, "load_approval_key", lambda _: b"k" * 32)
    monkeypatch.setattr(runtime, "sign_approval", lambda *_: "signature")

    with pytest.raises(ConnectionError, match="patch outcome is unknown"):
        await workflow.contain(
            {"cluster": "local", "namespace": "boutique", "name": "payment", "uid": uid,
             "resource_version": "12"},
            decision,
            {"archive_sha256": digest},
        )


@pytest.mark.asyncio
async def test_process_recovers_persisted_approval_interrupt_without_recollecting_evidence():
    from qshield.runtime import IncidentWorkflow

    incident_id = "incident-1"
    evidence = {"status": "EVIDENCE_VERIFIED", "archive_sha256": "a" * 64, "version_id": "v1"}
    rca = {"summary": "safe finding"}
    snapshot = SimpleNamespace(
        next=("approval",),
        values={"incident_id": incident_id, "evidence_status": "EVIDENCE_VERIFIED",
                "evidence": evidence, "rca": rca},
        tasks=[SimpleNamespace(interrupts=("approval",))],
    )

    class Repository:
        evidence = None
        rca = None

        def set_evidence_result(self, _incident_id, evidence_value, rca_value):
            self.evidence = evidence_value
            self.rca = rca_value

    class Graph:
        async def aget_state(self, _config):
            return snapshot

        async def ainvoke(self, *_args):
            raise AssertionError("approval interrupt must not restart the graph")

    repository = Repository()
    workflow = IncidentWorkflow(repository=repository)
    workflow.graph = Graph()

    await workflow.process({"id": incident_id, "event": {}, "target": {}})

    assert repository.evidence == evidence
    assert repository.rca == rca


@pytest.mark.asyncio
async def test_process_filters_untrusted_event_before_initial_checkpoint():
    from qshield.runtime import IncidentWorkflow

    class Repository:
        def set_workflow_failure(self, *_args):
            pass

    class Graph:
        initial_state = None

        async def aget_state(self, _config):
            return None

        async def ainvoke(self, initial_state, _config):
            self.initial_state = initial_state
            return {"evidence_status": "EVIDENCE_FAILED"}

    graph = Graph()
    workflow = IncidentWorkflow(repository=Repository())
    workflow.graph = graph
    raw_rule = "credential access by alice@example.com"

    await workflow.process({
        "id": "incident-1",
        "event": {
            "source": "falco",
            "rule": raw_rule,
            "priority": "Warning",
            "output_sha256": "a" * 64,
        },
        "target": {},
    })

    assert graph.initial_state["event"] == {
        "source": "falco",
        "priority": "Warning",
        "output_sha256": "a" * 64,
    }
    assert raw_rule not in repr(graph.initial_state)


@pytest.mark.asyncio
async def test_runtime_uses_mcp_python_result_fields_and_rejects_tool_errors(monkeypatch):
    from qshield import runtime

    calls = []
    clients = []

    class HttpClient:
        def __init__(self, *, headers, timeout):
            self.headers = headers
            self.timeout = timeout

        async def __aenter__(self):
            clients.append(self)
            return self

        async def __aexit__(self, *_):
            return False

    for service, token in zip(
        ("K8S", "FORENSICS", "GITHUB", "CONTAINMENT", "TRIVY"),
        ("a", "b", "c", "d", "e"),
    ):
        monkeypatch.setenv(f"QS_{service}_MCP_TOKEN", token * 64)
    monkeypatch.setattr(runtime.httpx2, "AsyncClient", HttpClient)

    @asynccontextmanager
    async def transport(url, *, http_client):
        calls.append(url)
        assert http_client is clients[-1]
        yield object(), object()

    class Session:
        def __init__(self, *_):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return False

        async def initialize(self):
            return None

        async def call_tool(self, name, arguments):
            assert name == "inspect_pod" and arguments == {"target": "pod"}
            return SimpleNamespace(is_error=False, structured_content={"status": "ok"})

    monkeypatch.setattr(runtime, "streamable_http_client", transport)
    monkeypatch.setattr(runtime, "ClientSession", Session)
    workflow = runtime.IncidentWorkflow(repository=None)

    assert await workflow._tool("k8s-mcp", 8000, "inspect_pod", {"target": "pod"}) == {"status": "ok"}
    assert calls == ["http://k8s-mcp.security-ops.svc:8000/mcp"]
    assert clients[0].headers == {"Authorization": f"Bearer {'a' * 64}"}

    class FailedSession(Session):
        async def call_tool(self, *_):
            return SimpleNamespace(is_error=True, structured_content={"status": "denied"})

    monkeypatch.setattr(runtime, "ClientSession", FailedSession)
    with pytest.raises(RuntimeError, match="invalid MCP result"):
        await workflow._tool("k8s-mcp", 8000, "inspect_pod", {})

    class RetryableSession(Session):
        async def call_tool(self, *_):
            return SimpleNamespace(
                is_error=False, structured_content={"status": "RETRYABLE_TRANSPORT_ERROR"},
            )

    monkeypatch.setattr(runtime, "ClientSession", RetryableSession)
    with pytest.raises(ConnectionError, match="transient provider failure"):
        await workflow._tool("k8s-mcp", 8000, "inspect_pod", {})


@pytest.mark.asyncio
async def test_runtime_rejects_missing_mcp_bearer_token(monkeypatch):
    from qshield import runtime

    monkeypatch.delenv("QS_K8S_MCP_TOKEN", raising=False)
    workflow = runtime.IncidentWorkflow(repository=None)

    with pytest.raises(RuntimeError, match="MCP bearer token is missing"):
        await workflow._tool("k8s-mcp", 8000, "inspect_pod", {})


@pytest.mark.parametrize("failure", [
    "missing", "duplicate", "invalid", "credential-reuse", "approval-key-reuse", "operator-key-reuse",
])
def test_mcp_tokens_must_be_complete_valid_and_distinct(monkeypatch, failure):
    from qshield.runtime import load_mcp_tokens

    tokens = dict(zip(
        ("k8s-mcp", "forensics-mcp", "github-mcp", "containment-mcp", "trivy-mcp"),
        tuple(letter * 64 for letter in "abcde"),
    ))
    if failure == "missing":
        del tokens["trivy-mcp"]
    elif failure == "duplicate":
        tokens["forensics-mcp"] = tokens["k8s-mcp"]
    elif failure == "invalid":
        tokens["k8s-mcp"] = "g" * 64
    for service, token in tokens.items():
        monkeypatch.setenv(f"QS_{service.upper().replace('-', '_')}_TOKEN", token)
    if failure == "missing":
        monkeypatch.delenv("QS_TRIVY_MCP_TOKEN", raising=False)
    if failure == "credential-reuse":
        monkeypatch.setenv("QS_OPERATOR_TOKEN", tokens["k8s-mcp"])
    if failure == "approval-key-reuse":
        tokens["k8s-mcp"] = "a" * 64
        monkeypatch.setenv("QS_K8S_MCP_TOKEN", tokens["k8s-mcp"])
    approval_key = bytes.fromhex(tokens["k8s-mcp"]) if failure == "approval-key-reuse" else None
    if failure == "operator-key-reuse":
        monkeypatch.setenv("QS_OPERATOR_TOKEN", "f" * 64)
        approval_key = bytes.fromhex("f" * 64)

    with pytest.raises(RuntimeError, match="MCP bearer token|must differ"):
        load_mcp_tokens(approval_key=approval_key)


@pytest.mark.asyncio
@pytest.mark.parametrize("key", [None, b"short"])
async def test_workflow_startup_fails_when_approval_key_is_missing_or_short(tmp_path, monkeypatch, key):
    from qshield.runtime import IncidentWorkflow

    key_path = tmp_path / "approval-hmac"
    for service, token in zip(
        ("K8S", "FORENSICS", "GITHUB", "CONTAINMENT", "TRIVY"),
        ("a", "b", "c", "d", "e"),
    ):
        monkeypatch.setenv(f"QS_{service}_MCP_TOKEN", token * 64)
    if key is not None:
        key_path.write_bytes(key)
    monkeypatch.setenv("QS_APPROVAL_HMAC_FILE", str(key_path))

    with pytest.raises(RuntimeError, match="approval HMAC key"):
        await IncidentWorkflow(repository=None).__aenter__()


@pytest.mark.asyncio
@pytest.mark.parametrize("provenance", ["local_mock", "aws_s3_object_lock", "minio_object_lock"])
async def test_collect_evidence_binds_store_provenance_to_verification(provenance):
    from qshield.runtime import IncidentWorkflow

    target = {
        "cluster": "local", "namespace": "boutique", "name": "payment-0",
        "uid": "4b4063d7-83b9-4cf7-bb92-7dce02ae96fb", "resource_version": "12",
    }
    receipt = {
        "status": "EVIDENCE_VERIFIED", "version_id": "version-1", "archive_sha256": "a" * 64,
        "manifest": {"target": target}, "provenance": provenance,
    }
    workflow = IncidentWorkflow(repository=None)

    async def tool(_service, _port, name, _arguments):
        if name == "capture_and_sign_pod_forensics":
            return receipt
        return {
            "status": "EVIDENCE_VERIFIED", "version_id": "version-1", "archive_sha256": "a" * 64,
            "target": target, "provenance": provenance,
        }

    workflow._tool = tool
    result = await workflow.collect_evidence(target)

    assert result["provenance"] == provenance
    assert result["status"] == "EVIDENCE_VERIFIED"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("receipt_provenance", "verified_provenance"),
    [("local_mock", "aws_s3_object_lock"), ("unknown", "unknown"), ([], [])],
)
async def test_collect_evidence_rejects_unbound_store_provenance(receipt_provenance, verified_provenance):
    from qshield.runtime import IncidentWorkflow

    target = {
        "cluster": "local", "namespace": "boutique", "name": "payment-0",
        "uid": "4b4063d7-83b9-4cf7-bb92-7dce02ae96fb", "resource_version": "12",
    }
    receipt = {
        "status": "EVIDENCE_VERIFIED", "version_id": "version-1", "archive_sha256": "a" * 64,
        "manifest": {"target": target}, "provenance": receipt_provenance,
    }
    workflow = IncidentWorkflow(repository=None)

    async def tool(_service, _port, name, _arguments):
        if name == "capture_and_sign_pod_forensics":
            return receipt
        return {
            "status": "EVIDENCE_VERIFIED", "version_id": "version-1", "archive_sha256": "a" * 64,
            "target": target, "provenance": verified_provenance,
        }

    workflow._tool = tool
    with pytest.raises(ValueError, match="store provenance"):
        await workflow.collect_evidence(target)


@pytest.mark.asyncio
async def test_investigation_reads_exact_uid_and_digest_bound_trivy_report():
    from qshield.runtime import IncidentWorkflow

    target = {
        "cluster": "local", "namespace": "boutique", "name": "payment-0",
        "uid": "4b4063d7-83b9-4cf7-bb92-7dce02ae96fb", "resource_version": "12",
    }
    digest = "sha256:" + "a" * 64
    pod_item = {"name": "pod", "source": "kubernetes_api", "status": "collected",
                "size": 128, "truncated": False, "sha256": "c" * 64}
    calls = []

    async def tool(service, port, name, arguments):
        calls.append((service, port, name, arguments))
        if service == "k8s-mcp":
            assert arguments["target"]["resource_version"] is None
            return {
                "provenance": "kubernetes_api",
                "target": target,
                "images": [{"container": "server", "digest": digest}],
                "items": [pod_item],
            }
        return {
            "provenance": "local_report", "image_digest": digest,
            "source_report_sha256": "b" * 64,
            "vulnerabilities_by_severity": {"CRITICAL": 1, "HIGH": 2},
        }

    workflow = IncidentWorkflow(repository=None)
    workflow._tool = tool
    report = await workflow.investigate(
        {"rule": "safe canary"},
        {"version_id": "evidence-v1", "manifest": {"target": target, "items": [pod_item]}},
    )

    assert calls[0][0:3] == ("k8s-mcp", 8000, "inspect_pod")
    assert calls[1] == ("trivy-mcp", 8004, "read_image_scan", {"image_digest": digest})
    assert report["severity"] == "critical"
    assert {digest, "b" * 64}.issubset(set(report["evidence_refs"]))
    assert "CRITICAL=1" in report["findings"][-1]
    assert "HIGH=2" in report["findings"][-1]


@pytest.mark.asyncio
async def test_deepseek_is_synthetic_only_and_advisory_context_has_no_identifiers():
    from qshield.llm import DeepSeekNarrative, LLMSettings
    from qshield.runtime import IncidentWorkflow

    target = {
        "cluster": "local", "namespace": "boutique", "name": "payment-0",
        "uid": "4b4063d7-83b9-4cf7-bb92-7dce02ae96fb", "resource_version": "12",
    }
    digest = "sha256:" + "a" * 64
    pod_item = {"name": "pod", "source": "kubernetes_api", "status": "collected",
                "size": 128, "truncated": False, "sha256": "c" * 64}

    class Provider:
        def __init__(self):
            self.contexts = []

        async def analyze(self, context):
            self.contexts.append(context)
            return DeepSeekNarrative(
                summary="Advisory narrative only.", findings=["Several high findings were counted."],
                uncertainty=["Package-level details were not supplied."],
            )

    provider = Provider()

    async def tool(service, _port, _name, _arguments):
        if service == "k8s-mcp":
            return {
                "provenance": "kubernetes_api", "target": target,
                "images": [{"container": "server", "digest": digest}], "items": [pod_item],
            }
        return {
            "provenance": "local_report", "image_digest": digest,
            "source_report_sha256": "b" * 64,
            "vulnerabilities_by_severity": {"HIGH": 3},
        }

    workflow = IncidentWorkflow(
        repository=None,
        llm_settings=LLMSettings(mode="deepseek", allow_synthetic_incidents=True, api_key="hidden-test-key"),
        llm_provider=provider,
    )
    workflow._tool = tool
    event = {"provenance": "synthetic_replay", "rule": "private-event-marker", "output": "raw-detail-marker"}
    evidence = {"version_id": "evidence-v1", "manifest": {"target": target, "items": [pod_item]}}

    report = await workflow.investigate(event, evidence)

    assert report["analysis_source"] == "deepseek"
    assert report["analysis_model"] == "deepseek-flash"
    assert report["ai_summary"] == "Advisory narrative only."
    assert report["severity"] == "high"
    assert report["recommended_action"] == "isolate_pod"
    assert len(provider.contexts) == 1
    context_dump = provider.contexts[0].model_dump_json()
    assert "private-event-marker" not in context_dump
    assert "raw-detail-marker" not in context_dump
    assert target["uid"] not in context_dump
    assert "evidence-v1" not in context_dump
    assert "hidden-test-key" not in context_dump


@pytest.mark.asyncio
async def test_deepseek_provider_error_falls_back_without_leaking_error_details():
    from qshield.llm import LLMSettings
    from qshield.runtime import IncidentWorkflow

    target = {
        "cluster": "local", "namespace": "boutique", "name": "payment-0",
        "uid": "4b4063d7-83b9-4cf7-bb92-7dce02ae96fb", "resource_version": "12",
    }
    digest = "sha256:" + "a" * 64
    pod_item = {"name": "pod", "source": "kubernetes_api", "status": "collected",
                "size": 128, "truncated": False, "sha256": "c" * 64}

    class Provider:
        async def analyze(self, _context):
            raise RuntimeError("response contained secret-marker and provider body")

    async def tool(service, _port, _name, _arguments):
        if service == "k8s-mcp":
            return {
                "provenance": "kubernetes_api", "target": target,
                "images": [{"container": "server", "digest": digest}], "items": [pod_item],
            }
        return {
            "provenance": "local_report", "image_digest": digest,
            "source_report_sha256": "b" * 64, "vulnerabilities_by_severity": {"HIGH": 1},
        }

    workflow = IncidentWorkflow(
        repository=None,
        llm_settings=LLMSettings(mode="deepseek", allow_synthetic_incidents=True, api_key="configured"),
        llm_provider=Provider(),
    )
    workflow._tool = tool

    report = await workflow.investigate(
        {"provenance": "synthetic_replay"},
        {"version_id": "evidence-v1", "manifest": {"target": target, "items": [pod_item]}},
    )

    assert report["analysis_source"] == "local_fallback"
    assert report["severity"] == "high"
    assert report["recommended_action"] == "isolate_pod"
    assert "secret-marker" not in str(report)
    assert "provider body" not in str(report)


@pytest.mark.asyncio
async def test_deepseek_never_receives_native_falco_events():
    from qshield.llm import LLMSettings
    from qshield.runtime import IncidentWorkflow

    target = {
        "cluster": "local", "namespace": "boutique", "name": "payment-0",
        "uid": "4b4063d7-83b9-4cf7-bb92-7dce02ae96fb", "resource_version": "12",
    }
    digest = "sha256:" + "a" * 64
    pod_item = {"name": "pod", "source": "kubernetes_api", "status": "collected",
                "size": 128, "truncated": False, "sha256": "c" * 64}

    class Provider:
        def __init__(self):
            self.calls = 0

        async def analyze(self, _context):
            self.calls += 1
            raise AssertionError("native Falco event must not be sent to DeepSeek")

    provider = Provider()

    async def tool(service, _port, _name, _arguments):
        if service == "k8s-mcp":
            return {
                "provenance": "kubernetes_api", "target": target,
                "images": [{"container": "server", "digest": digest}], "items": [pod_item],
            }
        return {
            "provenance": "local_report", "image_digest": digest,
            "source_report_sha256": "b" * 64, "vulnerabilities_by_severity": {"HIGH": 1},
        }

    workflow = IncidentWorkflow(
        repository=None,
        llm_settings=LLMSettings(mode="deepseek", allow_synthetic_incidents=True, api_key="configured"),
        llm_provider=provider,
    )
    workflow._tool = tool
    report = await workflow.investigate(
        {"provenance": "falco", "rule": "native event"},
        {"version_id": "evidence-v1", "manifest": {"target": target, "items": [pod_item]}},
    )

    assert report["analysis_source"] == "deterministic_local"
    assert provider.calls == 0


@pytest.mark.asyncio
async def test_investigation_rejects_pod_changed_since_signed_evidence_snapshot():
    from qshield.runtime import IncidentWorkflow

    target = {
        "cluster": "local", "namespace": "boutique", "name": "payment-0",
        "uid": "4b4063d7-83b9-4cf7-bb92-7dce02ae96fb", "resource_version": "12",
    }
    pod_item = {"name": "pod", "source": "kubernetes_api", "status": "collected",
                "size": 128, "truncated": False, "sha256": "c" * 64}
    calls = []

    async def tool(service, *_):
        calls.append(service)
        return {
            "provenance": "kubernetes_api", "target": {**target, "resource_version": "13"},
            "images": [{"container": "server", "digest": "sha256:" + "a" * 64}],
            "items": [pod_item],
        }

    workflow = IncidentWorkflow(repository=None)
    workflow._tool = tool
    with pytest.raises(ValueError, match="resourceVersion.*signed evidence"):
        await workflow.investigate({}, {"version_id": "v1", "manifest": {"target": target, "items": [pod_item]}})
    assert calls == ["k8s-mcp"]


@pytest.mark.asyncio
async def test_investigation_rejects_pod_snapshot_hash_mismatch():
    from qshield.runtime import IncidentWorkflow

    target = {
        "cluster": "local", "namespace": "boutique", "name": "payment-0",
        "uid": "4b4063d7-83b9-4cf7-bb92-7dce02ae96fb", "resource_version": "12",
    }
    evidence_item = {"name": "pod", "source": "kubernetes_api", "status": "collected",
                     "size": 128, "truncated": False, "sha256": "c" * 64}
    live_item = {**evidence_item, "sha256": "d" * 64}
    calls = []

    async def tool(service, *_):
        calls.append(service)
        return {
            "provenance": "kubernetes_api", "target": target,
            "images": [{"container": "server", "digest": "sha256:" + "a" * 64}],
            "items": [live_item],
        }

    workflow = IncidentWorkflow(repository=None)
    workflow._tool = tool
    with pytest.raises(ValueError, match="Pod snapshot.*signed evidence"):
        await workflow.investigate(
            {}, {"version_id": "v1", "manifest": {"target": target, "items": [evidence_item]}}
        )
    assert calls == ["k8s-mcp"]


@pytest.mark.asyncio
async def test_investigation_fails_closed_when_pod_image_has_no_exact_digest():
    from qshield.runtime import IncidentWorkflow

    target = {
        "cluster": "local", "namespace": "boutique", "name": "payment-0",
        "uid": "4b4063d7-83b9-4cf7-bb92-7dce02ae96fb", "resource_version": "12",
    }
    pod_item = {"name": "pod", "source": "kubernetes_api", "status": "collected",
                "size": 128, "truncated": False, "sha256": "c" * 64}
    calls = []

    async def tool(service, *_):
        calls.append(service)
        return {
            "provenance": "kubernetes_api", "target": target,
            "images": [{"container": "server", "digest": None}],
            "items": [pod_item],
        }

    workflow = IncidentWorkflow(repository=None)
    workflow._tool = tool
    with pytest.raises(ValueError, match="exact Trivy lookup"):
        await workflow.investigate({}, {"version_id": "v1", "manifest": {"target": target, "items": [pod_item]}})
    assert calls == ["k8s-mcp"]


@pytest.mark.asyncio
async def test_investigation_rejects_same_name_replacement_pod_uid():
    from qshield.runtime import IncidentWorkflow

    target = {
        "cluster": "local", "namespace": "boutique", "name": "payment-0",
        "uid": "4b4063d7-83b9-4cf7-bb92-7dce02ae96fb", "resource_version": "12",
    }
    pod_item = {"name": "pod", "source": "kubernetes_api", "status": "collected",
                "size": 128, "truncated": False, "sha256": "c" * 64}
    calls = []

    async def tool(service, *_):
        calls.append(service)
        return {
            "provenance": "kubernetes_api",
            "target": {**target, "uid": "9f7765d7-f6e8-44aa-9617-c3a87d8cd912"},
            "images": [{"container": "server", "digest": "sha256:" + "a" * 64}],
            "items": [pod_item],
        }

    workflow = IncidentWorkflow(repository=None)
    workflow._tool = tool
    with pytest.raises(ValueError, match="Pod UID"):
        await workflow.investigate({}, {"version_id": "v1", "manifest": {"target": target, "items": [pod_item]}})
    assert calls == ["k8s-mcp"]


@pytest.mark.asyncio
async def test_investigation_rejects_trivy_report_for_another_digest():
    from qshield.runtime import IncidentWorkflow

    target = {
        "cluster": "local", "namespace": "boutique", "name": "payment-0",
        "uid": "4b4063d7-83b9-4cf7-bb92-7dce02ae96fb", "resource_version": "12",
    }
    digest = "sha256:" + "a" * 64
    pod_item = {"name": "pod", "source": "kubernetes_api", "status": "collected",
                "size": 128, "truncated": False, "sha256": "c" * 64}
    calls = []

    async def tool(service, *_):
        calls.append(service)
        if service == "k8s-mcp":
            return {
                "provenance": "kubernetes_api", "target": target,
                "images": [{"container": "server", "digest": digest}],
                "items": [pod_item],
            }
        return {
            "provenance": "local_report", "image_digest": "sha256:" + "b" * 64,
            "vulnerabilities_by_severity": {},
        }

    workflow = IncidentWorkflow(repository=None)
    workflow._tool = tool
    with pytest.raises(ValueError, match="exact image digest"):
        await workflow.investigate({}, {"version_id": "v1", "manifest": {"target": target, "items": [pod_item]}})
    assert calls == ["k8s-mcp", "trivy-mcp"]


@pytest.mark.asyncio
async def test_probe_report_requires_current_kubernetes_quarantine_and_service_evidence():
    from datetime import datetime, timezone
    from uuid import uuid4

    from qshield.runtime import IncidentWorkflow

    target = {
        "cluster": "local", "namespace": "boutique", "name": "payment-target",
        "uid": str(uuid4()), "resource_version": "12",
    }
    sibling_uid, source_uid = str(uuid4()), str(uuid4())
    report = {
        "probe_id": str(uuid4()), "incident_id": str(uuid4()), "cluster": "local",
        "namespace": "boutique", "pod_name": target["name"], "pod_uid": target["uid"],
        "source_pod_uid": source_uid, "sibling_pod_uid": sibling_uid,
        "resource_version": "19", "probe_image_sha256": "dc2d74b28e4cf8984fa52af1f39bc7c3d9c73760b41a74d629f5d11b1ab28616",
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "checks": {
            "ingress_blocked": True, "egress_blocked": True,
            "source_to_sibling_reachable": True, "sibling_to_source_reachable": True,
            "service_excludes_target": True, "healthy_sibling_remains": True,
            "target_still_quarantined": True, "source_probe_removed": True,
        },
    }
    workflow = IncidentWorkflow(repository=None)
    calls = []

    async def live_check(service, port, name, arguments):
        calls.append((service, port, name, arguments))
        return {
            "target_uid": target["uid"], "target_resource_version": "19",
            "target_network_state": "quarantined", "service_excludes_target": True,
            "sibling_uid": sibling_uid, "sibling_active": True, "provenance": "kubernetes_api",
        }

    workflow._tool = live_check
    await workflow.verify_isolation_report(report, target)
    assert calls == [("k8s-mcp", 8000, "verify_isolation_target", {
        "target": {**target, "resource_version": None}, "sibling_pod_uid": sibling_uid,
    })]

    async def reopened_target(*_):
        return {
            "target_uid": target["uid"], "target_resource_version": "20",
            "target_network_state": "active", "service_excludes_target": False,
            "sibling_uid": sibling_uid, "sibling_active": True, "provenance": "kubernetes_api",
        }

    workflow._tool = reopened_target
    with pytest.raises(ValueError, match="does not confirm current quarantine"):
        await workflow.verify_isolation_report(report, target)

    async def changed_resource_version(*_):
        return {
            "target_uid": target["uid"], "target_resource_version": "20",
            "target_network_state": "quarantined", "service_excludes_target": True,
            "sibling_uid": sibling_uid, "sibling_active": True, "provenance": "kubernetes_api",
        }

    workflow._tool = changed_resource_version
    with pytest.raises(ValueError, match="does not confirm current quarantine"):
        await workflow.verify_isolation_report(report, target)


@pytest.mark.asyncio
async def test_release_retry_records_ambiguous_success_only_for_same_pending_actor():
    from datetime import datetime, timedelta, timezone
    from uuid import uuid4

    from qshield.mcp.approval import ReleaseDecision
    from qshield.runtime import IncidentWorkflow

    target = {
        "cluster": "local", "namespace": "boutique", "name": "payment-0",
        "uid": str(uuid4()), "resource_version": "12",
    }
    approval = ReleaseDecision(
        decision="approve", actor="configured-operator", incident_id="incident-1",
        pod_uid=target["uid"], resource_version="13", evidence_sha256="a" * 64,
        action="release_pod_isolation",
        expires_at=(datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(),
    ).model_dump(mode="json")

    class Repository:
        completed = []

        def get(self, _incident_id):
            return {
                "status": "ISOLATED_VERIFIED", "target": target,
                "evidence": {"archive_sha256": "a" * 64},
                "release_status": "PENDING", "release_approval": approval,
            }

        def complete_release(self, incident_id, decision):
            self.completed.append((incident_id, decision))

    repo = Repository()
    workflow = IncidentWorkflow(repository=repo)
    calls = []

    async def inspect(service, port, name, arguments):
        calls.append((service, port, name, arguments))
        return {
            "provenance": "kubernetes_api", "target": {**target, "resource_version": "14"},
            "network_state": "active",
        }

    workflow._tool = inspect

    assert await workflow.release("incident-1", "configured-operator") == "RELEASED_UNVERIFIED"
    assert calls[0][:3] == ("k8s-mcp", 8000, "inspect_pod")
    assert len(calls) == 1
    assert repo.completed == [("incident-1", approval)]
    with pytest.raises(ValueError, match="not quarantined"):
        await workflow.release("incident-1", "different-operator")
    assert len(repo.completed) == 1


@pytest.mark.asyncio
async def test_release_retry_does_not_complete_active_pod_with_expired_approval():
    from datetime import datetime, timedelta, timezone
    from uuid import uuid4

    from qshield.mcp.approval import ReleaseDecision
    from qshield.runtime import IncidentWorkflow

    target = {
        "cluster": "local", "namespace": "boutique", "name": "payment-0",
        "uid": str(uuid4()), "resource_version": "12",
    }
    approval = ReleaseDecision(
        decision="approve", actor="configured-operator", incident_id="incident-1",
        pod_uid=target["uid"], resource_version="13", evidence_sha256="a" * 64,
        action="release_pod_isolation",
        expires_at=(datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(),
    ).model_dump(mode="json")
    approval["expires_at"] = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()

    class Repository:
        def get(self, _incident_id):
            return {
                "status": "ISOLATED_VERIFIED", "target": target,
                "evidence": {"archive_sha256": "a" * 64},
                "release_status": "PENDING", "release_approval": approval,
            }

        def complete_release(self, *_):
            raise AssertionError("invalid approval must not complete release")

    workflow = IncidentWorkflow(repository=Repository())

    async def inspect(*_):
        return {
            "provenance": "kubernetes_api", "target": {**target, "resource_version": "14"},
            "network_state": "active",
        }

    workflow._tool = inspect
    with pytest.raises(ValueError, match="not quarantined"):
        await workflow.release("incident-1", "configured-operator")


@pytest.mark.asyncio
async def test_release_uses_fresh_pod_version_and_separate_evidence_bound_approval(monkeypatch, tmp_path):
    from uuid import uuid4

    from qshield.runtime import IncidentWorkflow

    target = {
        "cluster": "local", "namespace": "boutique", "name": "payment-0",
        "uid": str(uuid4()), "resource_version": "12",
    }

    class Repository:
        pending = None
        completed = None

        def get(self, _incident_id):
            return {
                "status": "ISOLATED_VERIFIED", "target": target,
                "evidence": {"archive_sha256": "a" * 64},
                "release_status": "NOT_REQUESTED", "release_approval": None,
            }

        def set_release_decision(self, _incident_id, decision):
            self.pending = decision

        def complete_release(self, incident_id, decision):
            self.completed = (incident_id, decision)

    repo = Repository()
    workflow = IncidentWorkflow(repository=repo)
    calls = []
    live = {**target, "resource_version": "14"}

    async def tool(service, port, name, arguments):
        calls.append((service, port, name, arguments))
        if service == "k8s-mcp":
            assert arguments["target"]["resource_version"] is None
            return {"provenance": "kubernetes_api", "target": live, "network_state": "quarantined"}
        assert name == "release_pod_isolation"
        assert arguments["target"] == live
        assert arguments["approval"]["action"] == "release_pod_isolation"
        assert arguments["approval"]["resource_version"] == "14"
        assert arguments["evidence_sha256"] == "a" * 64
        return {"status": "RELEASED_UNVERIFIED", "network_state": "active", "target": live}

    key_file = tmp_path / "approval-hmac"
    key_file.write_bytes(b"test approval key material".ljust(32, b"."))
    monkeypatch.setenv("QS_APPROVAL_HMAC_FILE", str(key_file))
    workflow._tool = tool

    assert await workflow.release("incident-1", "configured-operator") == "RELEASED_UNVERIFIED"
    assert len(calls) == 2
    assert repo.pending == repo.completed[1]
    assert repo.completed[0] == "incident-1"

