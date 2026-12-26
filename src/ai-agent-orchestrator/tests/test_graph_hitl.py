from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest


def test_retry_classifier_accepts_mcp_transport_errors_only():
    from qshield.graph import _retryable_transport_error

    class ReadTimeout(Exception):
        __module__ = "httpx2._exceptions"

    class McpToolFailure(Exception):
        __module__ = "mcp.shared.exceptions"

    assert _retryable_transport_error(ReadTimeout())
    assert _retryable_transport_error(ExceptionGroup("transport", [ReadTimeout()]))
    assert not _retryable_transport_error(McpToolFailure())
    assert not _retryable_transport_error(ValueError("invalid RCA"))
    assert not _retryable_transport_error(PermissionError("local file access denied"))
    assert not _retryable_transport_error(FileNotFoundError("local file is missing"))


@pytest.mark.asyncio
async def test_graph_retries_transient_investigation_transport_errors_only():
    from langgraph.checkpoint.memory import InMemorySaver

    from qshield.graph import build_incident_graph

    target, evidence = _graph_fixture()
    calls = []

    def investigate(*_):
        calls.append("investigate")
        if len(calls) < 3:
            raise ConnectionError("temporary MCP transport failure")
        return {
            "summary": "Safe canary finding.", "severity": "low", "confidence": 0.5,
            "findings": [], "evidence_refs": [evidence["version_id"]],
            "uncertainty": [], "recommended_action": "isolate_pod",
        }

    graph = build_incident_graph(
        checkpointer=InMemorySaver(),
        collect_evidence=lambda _: evidence,
        investigate=investigate,
        contain=lambda *_: pytest.fail("containment must wait for operator approval"),
        verify_containment=lambda _: "APPLIED_UNVERIFIED",
    )
    incident_id = str(uuid4())
    result = await graph.ainvoke(
        {"incident_id": incident_id, "event": {}, "target": target},
        {"configurable": {"thread_id": incident_id}},
    )

    assert calls == ["investigate", "investigate", "investigate"]
    assert result["approval_status"] == "PENDING"
    assert result["containment_status"] == "NOT_REQUESTED"

    invalid_calls = []

    def invalid_investigation(*_):
        invalid_calls.append("investigate")
        raise ValueError("invalid RCA")

    invalid_graph = build_incident_graph(
        checkpointer=InMemorySaver(),
        collect_evidence=lambda _: evidence,
        investigate=invalid_investigation,
        contain=lambda *_: pytest.fail("containment must not run after invalid RCA"),
        verify_containment=lambda _: "APPLIED_UNVERIFIED",
    )
    invalid_id = str(uuid4())
    invalid_result = await invalid_graph.ainvoke(
        {"incident_id": invalid_id, "event": {}, "target": target},
        {"configurable": {"thread_id": invalid_id}},
    )
    assert invalid_calls == ["investigate"]
    assert invalid_result["errors"] == ["investigation failed"]
    assert invalid_result["approval_status"] == "NOT_REQUESTED"

    exhausted_calls = []

    def unavailable_investigation(*_):
        exhausted_calls.append("investigate")
        raise ConnectionError("MCP remains unavailable")

    exhausted_graph = build_incident_graph(
        checkpointer=InMemorySaver(),
        collect_evidence=lambda _: evidence,
        investigate=unavailable_investigation,
        contain=lambda *_: pytest.fail("containment must not run after retry exhaustion"),
        verify_containment=lambda _: "APPLIED_UNVERIFIED",
    )
    exhausted_id = str(uuid4())
    with pytest.raises(ConnectionError, match="MCP remains unavailable"):
        await exhausted_graph.ainvoke(
            {"incident_id": exhausted_id, "event": {}, "target": target},
            {"configurable": {"thread_id": exhausted_id}},
        )
    assert exhausted_calls == ["investigate", "investigate", "investigate"]


@pytest.mark.asyncio
async def test_graph_interrupts_before_containment_and_requires_bound_approval():
    from langgraph.checkpoint.memory import InMemorySaver
    from langgraph.types import Command

    from qshield.graph import build_incident_graph

    calls = []
    remediation_calls = []
    target = {
        "cluster": "local-test",
        "namespace": "boutique",
        "name": "paymentservice-0",
        "uid": "4b4063d7-83b9-4cf7-bb92-7dce02ae96fb",
        "resource_version": "12",
    }
    _, evidence = _graph_fixture()

    def collect(requested_target):
        assert requested_target == target
        return evidence

    def investigate(safe_event, verified_evidence):
        assert verified_evidence["status"] == "EVIDENCE_VERIFIED"
        return {
            "summary": "Canary event observed on the target Pod.",
            "severity": "medium",
            "confidence": 0.99,
            "findings": ["Synthetic defensive canary"],
            "evidence_refs": ["local-version-1"],
            "uncertainty": [],
            "recommended_action": "isolate_pod",
        }

    def contain(requested_target, decision, verified_evidence):
        calls.append((requested_target, decision, verified_evidence))
        return "APPLIED_UNVERIFIED"

    def verify(requested_target):
        assert requested_target == target
        return "ISOLATED_VERIFIED"

    graph = build_incident_graph(
        checkpointer=InMemorySaver(),
        collect_evidence=collect,
        investigate=investigate,
        contain=contain,
        verify_containment=verify,
        preview_remediation=lambda requested_id: remediation_calls.append(requested_id) or {
            "status": "PREVIEW", "provenance": "local_mock",
            "branch": f"remediation/{requested_id}", "title": "Review remediation",
        },
    )
    incident_id = str(uuid4())
    config = {"configurable": {"thread_id": incident_id}}
    initial = {
        "incident_id": incident_id,
        "event": {"source": "synthetic_replay", "rule": "safe canary", "priority": "Warning"},
        "target": target,
    }

    paused = await graph.ainvoke(initial, config)
    assert calls == []
    assert paused["evidence_status"] == "EVIDENCE_VERIFIED"
    assert paused["approval_status"] == "PENDING"

    decision = {
        "decision": "approve",
        "actor": "operator-1",
        "incident_id": incident_id,
        "pod_uid": target["uid"],
        "resource_version": target["resource_version"],
        "evidence_sha256": evidence["archive_sha256"],
        "action": "isolate_pod_network",
        "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(),
    }
    completed = await graph.ainvoke(Command(resume=decision), config)

    assert len(calls) == 1
    assert calls[0][0] == target
    assert completed["containment_status"] == "ISOLATED_VERIFIED"
    assert remediation_calls == [incident_id]
    assert completed["remediation_status"] == "PREVIEW"
    assert completed["remediation"]["provenance"] == "local_mock"


@pytest.mark.asyncio
async def test_langgraph_deepseek_mcp_flow_pauses_for_operator_before_containment(monkeypatch):
    import hashlib
    from datetime import datetime, timedelta, timezone
    from uuid import uuid4

    from langgraph.checkpoint.memory import InMemorySaver
    from langgraph.types import Command

    from qshield import runtime
    from qshield.evidence import canonical_json
    from qshield.graph import build_incident_graph
    from qshield.llm import DeepSeekNarrative, LLMSettings
    from qshield.mcp.approval import sign_approval

    target, evidence = _graph_fixture()
    pod_item = {
        "name": "pod", "source": "kubernetes_api", "status": "collected",
        "size": 128, "truncated": False, "sha256": "c" * 64,
    }
    evidence["manifest"]["items"] = [pod_item]
    evidence["signature"]["manifest_sha256"] = hashlib.sha256(
        canonical_json(evidence["manifest"])
    ).hexdigest()
    image_digest = "sha256:" + "b" * 64
    approval_key = b"local-e2e-approval-key-material-32-bytes!"
    monkeypatch.setattr(runtime, "load_approval_key", lambda _path: approval_key)

    class Provider:
        def __init__(self):
            self.contexts = []

        async def analyze(self, context):
            self.contexts.append(context)
            return DeepSeekNarrative(
                summary="Synthetic scan has elevated findings.",
                findings=["One critical and two high findings were counted."],
                uncertainty=["Package-level impact is not included in the aggregate."],
            )

    provider = Provider()
    mcp_calls = []

    async def fake_mcp(service, _port, name, arguments):
        mcp_calls.append((service, name))
        if service == "forensics-mcp" and name == "capture_and_sign_pod_forensics":
            return evidence
        if service == "forensics-mcp" and name == "verify_forensic_evidence":
            receipt = arguments["receipt"]
            return {
                "status": "EVIDENCE_VERIFIED",
                "target": receipt["manifest"]["target"],
                "archive_sha256": receipt["archive_sha256"],
                "version_id": receipt["version_id"],
                "provenance": receipt["provenance"],
            }
        if service == "k8s-mcp" and name == "inspect_pod":
            return {
                "provenance": "kubernetes_api", "target": target,
                "images": [{"container": "server", "digest": image_digest}],
                "items": [pod_item],
            }
        if service == "trivy-mcp" and name == "read_image_scan":
            assert arguments["image_digest"] == image_digest
            return {
                "provenance": "local_report", "image_digest": image_digest,
                "source_report_sha256": "d" * 64,
                "vulnerabilities_by_severity": {"HIGH": 2, "CRITICAL": 1},
            }
        if service == "containment-mcp" and name == "isolate_pod_network":
            expected_hmac = sign_approval(
                approval_key, arguments["target"], arguments["approval"], arguments["evidence_sha256"],
            )
            assert arguments["approval_hmac"] == expected_hmac
            return {
                "status": "APPLIED_UNVERIFIED", "network_state": "quarantined",
                "target": arguments["target"],
            }
        raise AssertionError(f"unexpected MCP call: {service}/{name}")

    workflow = runtime.IncidentWorkflow(
        repository=None,
        llm_settings=LLMSettings(
            mode="deepseek", allow_synthetic_incidents=True, api_key="fixture-only-key",
        ),
        llm_provider=provider,
    )
    workflow._tool = fake_mcp
    incident_id = str(uuid4())
    config = {"configurable": {"thread_id": incident_id}}
    graph = build_incident_graph(
        checkpointer=InMemorySaver(),
        collect_evidence=workflow.collect_evidence,
        investigate=workflow.investigate,
        contain=workflow.contain,
        verify_containment=workflow.verify_containment,
        preview_remediation=lambda requested_id: {
            "status": "PREVIEW", "provenance": "local_mock",
            "branch": f"remediation/{requested_id}", "title": "Review synthetic incident remediation",
        },
    )

    paused = await graph.ainvoke({
        "incident_id": incident_id,
        "event": {
            "provenance": "synthetic_replay", "source": "test_fixture",
            "rule": "private-event-marker", "output": "raw-detail-marker",
        },
        "target": target,
    }, config)

    assert paused["evidence_status"] == "EVIDENCE_VERIFIED"
    assert paused["approval_status"] == "PENDING"
    assert paused["rca"]["analysis_source"] == "deepseek"
    assert paused["rca"]["severity"] == "critical"
    assert paused["rca"]["recommended_action"] == "isolate_pod"
    assert paused["rca"]["ai_summary"] == "Synthetic scan has elevated findings."
    assert [name for _service, name in mcp_calls] == [
        "capture_and_sign_pod_forensics", "verify_forensic_evidence", "inspect_pod", "read_image_scan",
    ]
    assert len(provider.contexts) == 1
    provider_context = provider.contexts[0].model_dump_json()
    assert incident_id not in provider_context
    assert target["uid"] not in provider_context
    assert "private-event-marker" not in provider_context
    assert "raw-detail-marker" not in provider_context
    assert not any(service == "containment-mcp" for service, _name in mcp_calls)

    decision = {
        "decision": "approve", "actor": "operator-test", "incident_id": incident_id,
        "pod_uid": target["uid"], "resource_version": target["resource_version"],
        "evidence_sha256": evidence["archive_sha256"], "action": "isolate_pod_network",
        "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=4)).isoformat(),
    }
    completed = await graph.ainvoke(Command(resume=decision), config)

    assert mcp_calls[-1] == ("containment-mcp", "isolate_pod_network")
    assert completed["approval_status"] == "APPROVED"
    assert completed["containment_status"] == "APPLIED_UNVERIFIED"
    assert completed["remediation_status"] == "PREVIEW"
    assert completed["remediation"]["provenance"] == "local_mock"


@pytest.mark.asyncio
async def test_evidence_failure_never_requests_approval_or_containment():
    from langgraph.checkpoint.memory import InMemorySaver
    from qshield.graph import build_incident_graph

    calls = []
    target = {
        "cluster": "local-test",
        "namespace": "boutique",
        "name": "paymentservice-0",
        "uid": "4b4063d7-83b9-4cf7-bb92-7dce02ae96fb",
        "resource_version": "12",
    }
    graph = build_incident_graph(
        checkpointer=InMemorySaver(),
        collect_evidence=lambda _: {"status": "EVIDENCE_FAILED", "error": "signature invalid"},
        investigate=lambda *_: calls.append("investigate"),
        contain=lambda *_: calls.append("contain"),
        verify_containment=lambda *_: calls.append("verify"),
    )
    incident_id = str(uuid4())
    result = await graph.ainvoke(
        {"incident_id": incident_id, "event": {"rule": "test"}, "target": target},
        {"configurable": {"thread_id": incident_id}},
    )

    assert result["approval_status"] == "NOT_REQUESTED"
    assert result["containment_status"] == "NOT_REQUESTED"
    assert calls == []


@pytest.mark.asyncio
async def test_forensics_transport_failure_keeps_checkpoint_resumable():
    from langgraph.checkpoint.memory import InMemorySaver
    from qshield.graph import build_incident_graph

    target, evidence = _graph_fixture()
    calls = []

    def collect(_):
        calls.append("forensics")
        if len(calls) == 1:
            raise ConnectionError("temporary WORM transport failure")
        return evidence

    graph = build_incident_graph(
        checkpointer=InMemorySaver(),
        collect_evidence=collect,
        investigate=lambda *_: {
            "summary": "Safe canary finding.", "severity": "low", "confidence": 0.5,
            "findings": [], "evidence_refs": [evidence["version_id"]],
            "uncertainty": [], "recommended_action": "isolate_pod",
        },
        contain=lambda *_: pytest.fail("containment must wait for operator approval"),
        verify_containment=lambda _: "APPLIED_UNVERIFIED",
    )
    incident_id = str(uuid4())
    config = {"configurable": {"thread_id": incident_id}}
    with pytest.raises(ConnectionError, match="temporary WORM transport failure"):
        await graph.ainvoke(
            {"incident_id": incident_id, "event": {}, "target": target}, config,
        )

    checkpoint = await graph.aget_state(config)
    result = await graph.ainvoke(None, config)

    assert checkpoint.next == ("forensics",)
    assert calls == ["forensics", "forensics"]
    assert result["evidence_status"] == "EVIDENCE_VERIFIED"
    assert result["approval_status"] == "PENDING"


@pytest.mark.asyncio
async def test_graph_rejects_approval_for_stale_resource_version():
    from langgraph.checkpoint.memory import InMemorySaver
    from langgraph.types import Command

    from qshield.graph import build_incident_graph

    calls = []
    target, evidence = _graph_fixture()
    graph = build_incident_graph(
        checkpointer=InMemorySaver(), collect_evidence=lambda _: evidence,
        investigate=lambda *_: {"summary": "safe finding", "severity": "low", "confidence": 0.5,
                                "findings": [], "evidence_refs": ["v1"], "uncertainty": [],
                                "recommended_action": "isolate_pod"},
        contain=lambda *_: calls.append("contain"), verify_containment=lambda *_: "ISOLATED_VERIFIED",
    )
    incident_id = str(uuid4())
    config = {"configurable": {"thread_id": incident_id}}
    await graph.ainvoke({"incident_id": incident_id, "event": {}, "target": target}, config)
    decision = {"decision": "approve", "actor": "operator", "incident_id": incident_id,
                "pod_uid": target["uid"], "resource_version": "11", "evidence_sha256": "a" * 64,
                "action": "isolate_pod_network",
                "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()}

    result = await graph.ainvoke(Command(resume=decision), config)

    assert result["approval_status"] == "INVALID"
    assert result["containment_status"] == "NOT_REQUESTED"
    assert calls == []


def _build_test_graph(checkpointer, target, evidence, containment_calls):
    from qshield.graph import build_incident_graph

    def contain(requested_target, decision, verified_evidence):
        containment_calls.append((requested_target, decision, verified_evidence))
        return "APPLIED_UNVERIFIED"

    return build_incident_graph(
        checkpointer=checkpointer,
        collect_evidence=lambda _: evidence,
        investigate=lambda *_: {
            "summary": "Safe canary finding.",
            "severity": "low",
            "confidence": 0.5,
            "findings": ["Synthetic event"],
            "evidence_refs": [evidence["version_id"]],
            "uncertainty": [],
            "recommended_action": "isolate_pod",
        },
        contain=contain,
        verify_containment=lambda _: "APPLIED_UNVERIFIED",
    )


@pytest.mark.asyncio
async def test_checkpoint_does_not_copy_untrusted_rule_text():
    from langgraph.checkpoint.memory import InMemorySaver
    from qshield.graph import checkpoint_event

    target, evidence = _graph_fixture()
    checkpointer = InMemorySaver()
    graph = _build_test_graph(checkpointer, target, evidence, [])
    incident_id = str(uuid4())
    config = {"configurable": {"thread_id": incident_id}}
    raw_rule = "credential access by alice@example.com"
    event = checkpoint_event(
        {"source": "falco", "rule": raw_rule, "priority": "Warning"}
    )
    assert event == {"source": "falco", "priority": "Warning"}

    await graph.ainvoke(
        {
            "incident_id": incident_id,
            "event": event,
            "target": target,
        },
        config,
    )

    checkpoint = await graph.aget_state(config)
    assert checkpoint.values["event"] == {"source": "falco", "priority": "Warning"}
    assert raw_rule not in repr(checkpoint.values)


def _graph_fixture():
    import hashlib

    target = {
        "cluster": "local-test",
        "namespace": "boutique",
        "name": "paymentservice-0",
        "uid": "4b4063d7-83b9-4cf7-bb92-7dce02ae96fb",
        "resource_version": "12",
    }
    manifest = {
        "schema_version": "1",
        "captured_at": "2026-12-09T00:00:00Z",
        "target": target,
        "archive_sha256": "a" * 64,
        "archive_size": 1,
        "retention_until": "2027-12-09T00:00:00Z",
        "object_key": "sha256/" + "a" * 64,
        "storage_version_id": "local-version-1",
        "signer_key_id": "local-key",
        "items": [],
    }
    from qshield.evidence import MLDSA65_SIGNATURE_BASE64_CHARS, canonical_json

    evidence = {
        "status": "EVIDENCE_VERIFIED",
        "archive_sha256": "a" * 64,
        "version_id": "local-version-1",
        "object_key": manifest["object_key"],
        "manifest": manifest,
        "signature": {
            "algorithm": "ML-DSA-65",
            "key_id": manifest["signer_key_id"],
            "manifest_sha256": hashlib.sha256(canonical_json(manifest)).hexdigest(),
            "signature_base64": "A" * MLDSA65_SIGNATURE_BASE64_CHARS,
        },
        "provenance": "local_mock",
    }
    return target, evidence


def test_verified_evidence_rejects_unexpected_fields_before_checkpointing():
    from qshield.evidence import MLDSA65_SIGNATURE_BASE64_CHARS
    from qshield.graph import _verified_evidence

    target, evidence = _graph_fixture()
    assert _verified_evidence(evidence, target)
    assert _verified_evidence(
        evidence, {key: value for key, value in target.items() if key != "resource_version"}
    )
    assert not _verified_evidence({**evidence, "raw_logs": "sensitive"}, target)
    assert not _verified_evidence(
        {**evidence, "manifest": {**evidence["manifest"], "raw_payload": "sensitive"}}, target
    )
    assert not _verified_evidence({**evidence, "signature": {}}, target)
    assert not _verified_evidence(
        {
            **evidence,
            "signature": {
                **evidence["signature"],
                "signature_base64": "A" * (MLDSA65_SIGNATURE_BASE64_CHARS - 1) + "!",
            },
        },
        target,
    )
    assert not _verified_evidence(
        {**evidence, "signature": {**evidence["signature"], "signature_base64": "A" * 4_408}}, target
    )
    assert not _verified_evidence(
        {**evidence, "manifest": {**evidence["manifest"], "archive_sha256": "b" * 64}}, target
    )
    assert not _verified_evidence(
        {**evidence, "signature": {**evidence["signature"], "manifest_sha256": "b" * 64}}, target
    )
    assert not _verified_evidence(
        {**evidence, "object_key": "sha256/other"}, target
    )
    assert not _verified_evidence(
        {**evidence, "version_id": "different-version"}, target
    )
    assert not _verified_evidence(
        {**evidence, "manifest": {**evidence["manifest"], "target": {**target, "resource_version": "11"}}},
        target,
    )


def _approval(incident_id, target, evidence, decision, expires_at):
    return {
        "decision": decision,
        "actor": "operator-1",
        "incident_id": incident_id,
        "pod_uid": target["uid"],
        "resource_version": target["resource_version"],
        "evidence_sha256": evidence["archive_sha256"],
        "action": "isolate_pod_network",
        "expires_at": expires_at,
    }


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("decision", "expires_in", "expected_status"),
    [
        ("reject", timedelta(minutes=5), "REJECTED"),
        ("approve", timedelta(seconds=-1), "INVALID"),
    ],
)
async def test_rejection_or_expiry_never_invokes_containment(decision, expires_in, expected_status):
    from langgraph.checkpoint.memory import InMemorySaver
    from langgraph.types import Command

    calls = []
    target, evidence = _graph_fixture()
    graph = _build_test_graph(InMemorySaver(), target, evidence, calls)
    incident_id = str(uuid4())
    config = {"configurable": {"thread_id": incident_id}}
    await graph.ainvoke(
        {"incident_id": incident_id, "event": {}, "target": target}, config
    )

    decision_data = _approval(
        incident_id,
        target,
        evidence,
        decision,
        (datetime.now(timezone.utc) + expires_in).isoformat(),
    )
    result = await graph.ainvoke(Command(resume=decision_data), config)

    assert result["approval_status"] == expected_status
    assert result["containment_status"] == "NOT_REQUESTED"
    assert calls == []


@pytest.mark.asyncio
async def test_sqlite_checkpoint_resumes_approval_after_graph_restart(tmp_path):
    from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
    from langgraph.types import Command

    calls = []
    target, evidence = _graph_fixture()
    incident_id = str(uuid4())
    config = {"configurable": {"thread_id": incident_id}}
    initial = {"incident_id": incident_id, "event": {}, "target": target}
    database = str(tmp_path / "checkpoints.sqlite")

    async with AsyncSqliteSaver.from_conn_string(database) as checkpointer:
        graph = _build_test_graph(checkpointer, target, evidence, calls)
        paused = await graph.ainvoke(initial, config)
    assert paused["approval_status"] == "PENDING"
    assert calls == []

    async with AsyncSqliteSaver.from_conn_string(database) as checkpointer:
        restarted_graph = _build_test_graph(checkpointer, target, evidence, calls)
        result = await restarted_graph.ainvoke(
            Command(
                resume=_approval(
                    incident_id,
                    target,
                    evidence,
                    "approve",
                    (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(),
                )
            ),
            config,
        )

    assert len(calls) == 1
    assert calls[0][0] == target
    assert result["containment_status"] == "APPLIED_UNVERIFIED"


@pytest.mark.asyncio
async def test_transport_failure_during_containment_waits_for_operator_retry():
    from langgraph.checkpoint.memory import InMemorySaver
    from langgraph.types import Command

    from qshield.graph import build_incident_graph

    target, evidence = _graph_fixture()
    calls = []

    def contain(*_):
        calls.append("contain")
        if len(calls) == 1:
            raise ConnectionError("containment response was lost")
        return "APPLIED_UNVERIFIED"

    graph = build_incident_graph(
        checkpointer=InMemorySaver(), collect_evidence=lambda _: evidence,
        investigate=lambda *_: {
            "summary": "Safe canary finding.", "severity": "low", "confidence": 0.5,
            "findings": [], "evidence_refs": [evidence["version_id"]], "uncertainty": [],
            "recommended_action": "isolate_pod",
        },
        contain=contain, verify_containment=lambda _: "APPLIED_UNVERIFIED",
    )
    incident_id = str(uuid4())
    config = {"configurable": {"thread_id": incident_id}}
    await graph.ainvoke(
        {"incident_id": incident_id, "event": {}, "target": target}, config,
    )
    with pytest.raises(ConnectionError, match="response was lost"):
        await graph.ainvoke(
            Command(resume=_approval(
                incident_id, target, evidence, "approve",
                (datetime.now(timezone.utc) + timedelta(minutes=4)).isoformat(),
            )),
            config,
        )

    checkpoint = await graph.aget_state(config)
    assert checkpoint.next == ("containment",)
    assert not any(task.interrupts for task in checkpoint.tasks)
    assert calls == ["contain"]

    resumed = await graph.ainvoke(None, config)

    assert resumed["containment_status"] == "APPLIED_UNVERIFIED"
    assert calls == ["contain", "contain"]
