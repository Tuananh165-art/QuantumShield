import io
import json
from unittest.mock import Mock
from uuid import uuid4

import pytest

from qshield.mcp import github_server, trivy_server
from qshield import trivy_report
from qshield.trivy_report import configmap_manifest, summarize_trivy_report


def test_github_preview_is_mock_only():
    incident = uuid4()
    preview = github_server.preview_remediation_pr(incident)
    assert preview["provenance"] == "local_mock" and preview["status"] == "PREVIEW"
    assert preview["branch"] == f"remediation/{incident}"
    with pytest.raises(ValueError, match="mock"):
        github_server.preview_remediation_pr(incident, mode="remote")


def test_supplied_trivy_report_exact_digest_only(monkeypatch):
    digest = "sha256:" + "a" * 64
    report = {"ArtifactType": "container_image", "Metadata": {"RepoDigests": [f"registry/app@{digest}"]},
              "Results": [{"Target": "registry/app", "Type": "alpine",
                           "Vulnerabilities": [{"Severity": "HIGH", "Description": "private details"}]}]}
    raw = json.dumps(report).encode()
    summary = summarize_trivy_report(raw, digest)
    assert summary["source_report_sha256"]
    assert "private details" not in json.dumps(summary)
    with pytest.raises(ValueError, match="does not match"):
        summarize_trivy_report(raw, "sha256:" + "b" * 64)
    monkeypatch.setattr(trivy_server, "REPORT_FILE", Mock(open=lambda _: io.BytesIO(json.dumps(summary).encode())))
    result = trivy_server.read_image_scan(digest)
    assert result == {
        "image_digest": digest,
        "source_report_sha256": summary["source_report_sha256"],
        "provenance": "local_report",
        "vulnerabilities_by_severity": {"HIGH": 1},
    }
    numeric_summary = {**summary, "source_report_sha256": 10**63}
    monkeypatch.setattr(
        trivy_server, "REPORT_FILE", Mock(open=lambda _: io.BytesIO(json.dumps(numeric_summary).encode()))
    )
    with pytest.raises(ValueError, match="summary does not match"):
        trivy_server.read_image_scan(digest)
    for wrong in ("latest", "https://example.invalid", "sha256:" + "b" * 64, f"registry/app@{digest}"):
        with pytest.raises(ValueError):
            trivy_server.read_image_scan(wrong)


def test_trivy_report_binds_local_runtime_image_id_to_scanned_repo_digest(monkeypatch):
    digest = "sha256:" + "a" * 64
    runtime_image_id = "sha256:" + "b" * 64
    raw = json.dumps({
        "ArtifactType": "container_image",
        "Metadata": {"ImageID": runtime_image_id, "RepoDigests": [f"registry/app@{digest}"]},
        "Results": [{"Target": "registry/app", "Type": "alpine", "Vulnerabilities": []}],
    }).encode()
    summary = summarize_trivy_report(raw, digest, runtime_image_ids=[runtime_image_id])
    monkeypatch.setattr(
        trivy_server, "REPORT_FILE", Mock(open=lambda _: io.BytesIO(json.dumps(summary).encode()))
    )

    result = trivy_server.read_image_scan(runtime_image_id)

    assert result["image_digest"] == runtime_image_id
    assert result["scan_image_digest"] == digest
    assert result["source_report_sha256"] == summary["source_report_sha256"]
    with pytest.raises(ValueError, match="does not match"):
        trivy_server.read_image_scan("sha256:" + "c" * 64)


def test_trivy_report_can_bind_exact_runtime_image_id_without_repo_digest():
    runtime_image_id = "sha256:" + "b" * 64
    raw = json.dumps({
        "ArtifactType": "container_image",
        "Metadata": {"ImageID": runtime_image_id, "RepoTags": ["quantumshield/paymentservice:local-v1"]},
        "Results": [{"Target": "alpine:3.24.1", "Type": "alpine", "Vulnerabilities": []}],
    }).encode()
    summary = summarize_trivy_report(raw, runtime_image_id)
    assert summary["image_digest"] == runtime_image_id
    assert summary["vulnerabilities_by_severity"] == {}
    with pytest.raises(ValueError, match="does not match"):
        summarize_trivy_report(raw, "sha256:" + "c" * 64)


@pytest.mark.parametrize("raw", [
    b'{"ArtifactType":"other","ArtifactType":"container_image",'
    b'"Metadata":{"RepoDigests":["registry/app@sha256:' + b"a" * 64 + b'"]},"Results":[]}',
    b'{"ArtifactType":"container_image","Metadata":{"RepoDigests":[],"RepoDigests":'
    b'["registry/app@sha256:' + b"a" * 64 + b'"]},"Results":[]}',
])
def test_trivy_report_rejects_duplicate_json_keys_at_any_depth(raw):
    with pytest.raises(ValueError, match="duplicate"):
        summarize_trivy_report(raw, "sha256:" + "a" * 64)


@pytest.mark.parametrize("duplicate_field", ["image_digest", "HIGH"])
def test_trivy_summary_reader_rejects_duplicate_json_keys(duplicate_field, monkeypatch):
    digest = "sha256:" + "a" * 64
    summary = {
        "schema_version": 1, "source": "trivy", "image_digest": digest,
        "source_report_sha256": "b" * 64, "vulnerabilities_by_severity": {"HIGH": 1},
    }
    raw = json.dumps(summary)
    if duplicate_field == "image_digest":
        raw = raw.replace(f'"image_digest": "{digest}"',
                          f'"image_digest": "sha256:{"c" * 64}", "image_digest": "{digest}"')
    else:
        raw = raw.replace('"HIGH": 1', '"HIGH": 0, "HIGH": 1')
    monkeypatch.setattr(trivy_server, "REPORT_FILE", Mock(open=lambda _: io.BytesIO(raw.encode())))

    with pytest.raises(ValueError, match="duplicate"):
        trivy_server.read_image_scan(digest)


@pytest.mark.parametrize("number", [b"NaN", b"Infinity", b"1e9999"])
def test_trivy_report_rejects_non_finite_json_numbers(number):
    raw = (b'{"ArtifactType":"container_image","Metadata":{"RepoDigests":'
           b'["registry/app@sha256:' + b"a" * 64 + b'" ]},"Results":[],"extra":' + number + b'}')

    with pytest.raises(ValueError):
        summarize_trivy_report(raw, "sha256:" + "a" * 64)


@pytest.mark.parametrize("vulnerabilities", [{}, "", 0, False])
def test_trivy_report_rejects_falsey_non_list_vulnerability_values(vulnerabilities):
    digest = "sha256:" + "a" * 64
    raw = json.dumps({
        "ArtifactType": "container_image",
        "Metadata": {"RepoDigests": [f"registry/app@{digest}"]},
        "Results": [{"Target": "registry/app", "Type": "alpine", "Vulnerabilities": vulnerabilities}],
    }).encode()

    with pytest.raises(ValueError, match="vulnerability list"):
        summarize_trivy_report(raw, digest)


def test_trivy_report_treats_null_vulnerability_list_as_no_findings():
    digest = "sha256:" + "a" * 64
    raw = json.dumps({
        "ArtifactType": "container_image",
        "Metadata": {"RepoDigests": [f"registry/app@{digest}"]},
        "Results": [{"Target": "registry/app", "Type": "alpine", "Vulnerabilities": None}],
    }).encode()

    assert summarize_trivy_report(raw, digest)["vulnerabilities_by_severity"] == {}


def test_trivy_report_rejects_empty_scanned_results():
    digest = "sha256:" + "a" * 64
    raw = json.dumps({
        "ArtifactType": "container_image",
        "Metadata": {"RepoDigests": [f"registry/app@{digest}"]},
        "Results": [],
    }).encode()

    with pytest.raises(ValueError, match="no scanned result"):
        summarize_trivy_report(raw, digest)


def test_trivy_report_rejects_results_without_a_scan_target():
    digest = "sha256:" + "a" * 64
    raw = json.dumps({
        "ArtifactType": "container_image",
        "Metadata": {"RepoDigests": [f"registry/app@{digest}"]},
        "Results": [{}],
    }).encode()

    with pytest.raises(ValueError, match="result entry is invalid"):
        summarize_trivy_report(raw, digest)


def test_trivy_summary_configmap_is_digest_bound_and_contains_no_raw_findings():
    digest = "sha256:" + "c" * 64
    raw = json.dumps({
        "ArtifactType": "container_image",
        "Metadata": {"RepoDigests": [f"registry/app@{digest}"]},
        "Results": [{"Target": "registry/app", "Type": "alpine", "Vulnerabilities": [
            {"Severity": "CRITICAL", "Description": "unneeded vulnerability detail"},
            {"Severity": "LOW", "Description": "another detail"},
        ]}],
    }).encode()

    manifest = configmap_manifest(summarize_trivy_report(raw, digest))
    compact = json.loads(manifest["data"]["trivy-summary.json"])

    assert manifest["metadata"]["name"] == "qshield-trivy-report"
    assert compact["image_digest"] == digest
    assert compact["vulnerabilities_by_severity"] == {"CRITICAL": 1, "LOW": 1}
    assert "unneeded vulnerability detail" not in json.dumps(manifest)
    assert len(manifest["data"]["trivy-summary.json"]) < 16 * 1024


def test_mcp_v2_streamable_http_role_discovery_and_call():
    from starlette.testclient import TestClient

    from qshield.mcp import containment_server, forensics_server, k8s_server
    from qshield.mcp.transport import create_server

    roles = {
        "k8s": [k8s_server.inspect_pod, k8s_server.verify_isolation_target],
        "forensics": [forensics_server.capture_and_sign_pod_forensics,
                      forensics_server.verify_forensic_evidence],
        "github": [github_server.preview_remediation_pr],
        "containment": [containment_server.isolate_pod_network, containment_server.release_pod_isolation],
        "trivy": [trivy_server.read_image_scan],
    }
    for role, tools in roles.items():
        app = create_server(role, *tools).streamable_http_app(stateless_http=True, json_response=True)
        with TestClient(app, base_url="http://127.0.0.1:8000") as client:
            assert client.get("/healthz").json() == {"status": "ok"}

            def rpc(method, params):
                response = client.post("/mcp", headers={"Accept": "application/json, text/event-stream"},
                                       json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
                assert response.status_code == 200, response.text
                return response.json()["result"]

            result = rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                       "clientInfo": {"name": "test", "version": "1"}})
            assert result["serverInfo"]["name"] == role
            names = {tool["name"] for tool in rpc("tools/list", {})["tools"]}
            assert names == {tool.__name__ for tool in tools}
            if role == "github":
                result = rpc("tools/call", {"name": "preview_remediation_pr", "arguments": {"incident_id": str(uuid4())}})
                assert result["structuredContent"]["provenance"] == "local_mock"
                blocked = rpc("tools/call", {"name": "preview_remediation_pr",
                                             "arguments": {"incident_id": str(uuid4()), "mode": "remote"}})
                assert blocked["isError"]
