import base64
import hashlib
import hmac
import json
import tempfile
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest

from qshield.api import create_app
from qshield.contracts import FalcoAlert, PodTarget
from qshield.evidence import EvidenceSigner, MLDSA65_SIGNATURE_BASE64_CHARS, canonical_json
from qshield.repository import IncidentRepository

OPERATOR_TOKEN = "b" * 64
WEBHOOK_SECRET = "c" * 64
FALCO_FORWARDER_TOKEN = "d" * 64


def test_configured_database_path_does_not_require_temp_directory(monkeypatch, tmp_path):
    monkeypatch.setenv("QS_DATABASE_PATH", str(tmp_path / "incidents.sqlite"))

    def fail_if_tempdir_is_needed():
        raise AssertionError("configured database path must not require a writable temp directory")

    monkeypatch.setattr(tempfile, "gettempdir", fail_if_tempdir_is_needed)
    create_app(workflow=False)


def _payload():
    return {
        "uuid": "evt-webhook-1",
        "source": "syscall",
        "rule": "QuantumShield safe canary",
        "priority": "Warning",
        "output": "safe probe opened /tmp/canary",
        "output_fields": {
            "k8s.ns.name": "boutique",
            "k8s.pod.name": "paymentservice-abc",
            "k8s.pod.uid": "4b4063d7-83b9-4cf7-bb92-7dce02ae96fb",
        },
    }


def _sig(body: bytes, secret=WEBHOOK_SECRET):
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def _evidence(target, digest, version="v1"):
    bound_target = {**target, "resource_version": target.get("resource_version") or "12"}
    manifest = {
        "schema_version": "1", "captured_at": "2026-12-09T00:00:00Z",
        "target": bound_target, "archive_sha256": digest, "archive_size": 1,
        "retention_until": "2027-12-09T00:00:00Z", "object_key": f"sha256/{digest}",
        "storage_version_id": version, "signer_key_id": "local-key", "items": [],
    }
    return {
        "status": "EVIDENCE_VERIFIED", "archive_sha256": digest, "version_id": version,
        "object_key": manifest["object_key"], "manifest": manifest,
        "signature": {
            "algorithm": "ML-DSA-65", "key_id": "local-key",
            "manifest_sha256": hashlib.sha256(canonical_json(manifest)).hexdigest(),
            "signature_base64": "A" * MLDSA65_SIGNATURE_BASE64_CHARS,
        },
        "provenance": "local_mock",
    }


def _system_cbom_fixture():
    entries = [
        {"component": "cloudflare/cloudflared", "version": None,
         "primitive": "QUIC post-quantum tunnel", "hop": "Cloudflare tunnel",
         "source": "kustomize/overlays/onprem-cloudflare/cloudflared.yaml",
         "status": "source_reference", "confidence": "static", "weight": 0.2, "verified": 0.0},
        {"component": "nginx-pqc-gateway", "version": None,
         "primitive": "X25519MLKEM768", "hop": "NGINX origin TLS",
         "source": "kustomize/components/pqc-nginx/nginx.conf",
         "status": "source_reference", "confidence": "static", "weight": 0.2, "verified": 0.0},
        {"component": "istio-ambient", "version": None,
         "primitive": "PQC HBONE policy", "hop": "Istio Ambient HBONE",
         "source": "kustomize/components/istio-ambient-pqc/ztunnel-values.yaml",
         "status": "source_reference", "confidence": "static", "weight": 0.4, "verified": 0.0},
    ]
    for service in ("checkoutservice", "frontend", "productcatalogservice", "shippingservice"):
        entries.append({
            "component": service, "version": None,
            "primitive": "application crypto inventory", "hop": f"Go service: {service}",
            "source": f"src/{service}/go.mod", "status": "unknown", "confidence": "unknown",
            "weight": 0.025, "verified": 0.0,
        })
    entries.append({
        "component": "cryptography", "version": "50.0.2", "primitive": "ML-DSA-65",
        "hop": "forensic manifest", "source": "qshield/evidence.py",
        "status": "source_reference", "confidence": "static", "weight": 0.1, "verified": 0.0,
    })
    return {
        "image_sha256": "a" * 64, "scope": "quantumshield-system", "entries": entries,
        "verified_score": 0.0, "coverage": 90.0, "runtime_coverage": 0.0,
    }


def _signed_readiness_files(tmp_path, *, observed_at=None, expected_subject=None, approved_hash=None):
    signer = EvidenceSigner.generate()
    deployment_id = "e" * 64
    subject = "c" * 64
    manifest = {
        "schema_version": "quantumshield.readiness-report.v1",
        "deployment_id": deployment_id,
        "observed_at_epoch_s": int(datetime.now(timezone.utc).timestamp()) if observed_at is None else observed_at,
        "signer_key_id": signer.key_id,
        "slots": {
            "NGINX origin TLS": {
                "kind": "pqc_nginx_deployment_tls_v1",
                "subject_sha256": subject,
                "receipt_sha256": "d" * 64,
            },
        },
    }
    report = {"manifest": manifest, "signature": signer.sign(manifest)}
    report_bytes = json.dumps(report, separators=(",", ":")).encode("utf-8")
    report_path = tmp_path / "readiness-report.json"
    report_path.write_bytes(report_bytes)
    trust = {
        "schema_version": "quantumshield.readiness-trust.v1",
        "deployment_id": deployment_id,
        "approved_report_sha256": approved_hash or hashlib.sha256(report_bytes).hexdigest(),
        "max_age_seconds": 3600,
        "expected_subjects": {"NGINX origin TLS": expected_subject or subject},
        "keyring": {
            "algorithm": "ML-DSA-65",
            "keys": {signer.key_id: base64.b64encode(signer.public_key_bytes).decode("ascii")},
        },
    }
    trust_path = tmp_path / "readiness-trust.json"
    trust_path.write_text(json.dumps(trust, separators=(",", ":")), encoding="utf-8")
    return report_path, trust_path


def test_readiness_requires_operator_authentication_configuration():
    not_ready = TestClient(create_app(
        repository=IncidentRepository(":memory:"),
        workflow=False,
    ))
    ready = TestClient(create_app(
        repository=IncidentRepository(":memory:"),
        operator_token=OPERATOR_TOKEN,
        webhook_secret=WEBHOOK_SECRET,
        falco_forwarder_token=FALCO_FORWARDER_TOKEN,
        workflow=False,
    ))
    operator_only = TestClient(create_app(
        repository=IncidentRepository(":memory:"),
        operator_token=OPERATOR_TOKEN,
        workflow=False,
    ))
    missing_forwarder = TestClient(create_app(
        repository=IncidentRepository(":memory:"),
        operator_token=OPERATOR_TOKEN,
        webhook_secret=WEBHOOK_SECRET,
        workflow=False,
    ))

    assert not_ready.get("/healthz").status_code == 200
    assert not_ready.get("/readyz").status_code == 503
    assert operator_only.get("/readyz").status_code == 503
    assert missing_forwarder.get("/readyz").status_code == 503
    assert ready.get("/readyz").json() == {"status": "ready"}


def test_falco_webhook_requires_hmac_and_assigns_native_provenance():
    client = TestClient(
        create_app(
            repository=IncidentRepository(":memory:"),
            webhook_secret=WEBHOOK_SECRET,
            operator_token=OPERATOR_TOKEN,
            workflow=False,
        )
    )
    body = json.dumps(_payload()).encode()

    denied = client.post("/webhook/falco", content=body)
    accepted = client.post(
        "/webhook/falco",
        content=body,
        headers={"X-QuantumShield-Signature": _sig(body)},
    )

    assert denied.status_code == 401
    assert accepted.status_code == 202
    incident = client.get(
        "/api/incidents", headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"}
    ).json()[0]
    assert incident["source"] == "falco"
    assert incident["event"]["source"] == "syscall"


def test_startup_recovers_incidents_inserted_before_workflow_started():
    repository = IncidentRepository(":memory:")
    alert = FalcoAlert.from_falco_payload(_payload(), provenance="falco")
    incident, created = repository.accept(alert, alert.pod_target(cluster="local"))
    assert created and incident["status"] == "NEW"

    class Workflow:
        calls = []

        async def process(self, pending):
            self.calls.append(pending["id"])
            repository.set_workflow_failure(pending["id"], "WORKFLOW_FAILED")

    worker = Workflow()
    with TestClient(create_app(repository=repository, workflow=worker)):
        pass

    assert worker.calls == [incident["id"]]
    assert repository.get(incident["id"])["status"] == "WORKFLOW_FAILED"


def test_transient_workflow_transport_failure_keeps_incident_retryable():
    repository = IncidentRepository(":memory:")
    app = create_app(
        repository=repository,
        webhook_secret=WEBHOOK_SECRET,
        operator_token=OPERATOR_TOKEN,
        workflow=False,
    )

    class Workflow:
        calls = 0

        async def process(self, incident):
            self.calls += 1
            if self.calls == 1:
                raise TimeoutError("MCP transport timed out")
            repository.set_workflow_failure(incident["id"], "WORKFLOW_FAILED")

    worker = Workflow()
    with TestClient(app) as client:
        app.state.workflow = worker
        body = json.dumps(_payload()).encode()
        headers = {"X-QuantumShield-Signature": _sig(body)}
        first = client.post("/webhook/falco", content=body, headers=headers)
        pending_id = first.json()["incident_id"]
        status_after_timeout = repository.get(pending_id)["status"]
        retry = client.post("/webhook/falco", content=body, headers=headers)

    assert first.status_code == retry.status_code == 202
    assert status_after_timeout == "NEW"
    assert repository.get(pending_id)["status"] == "WORKFLOW_FAILED"
    assert worker.calls == 2


def test_approval_notification_runs_after_persisted_approval_and_failure_is_nonfatal(monkeypatch):
    repository = IncidentRepository(":memory:")
    evidence_target = {
        "cluster": "local", "namespace": "boutique", "name": "paymentservice-abc",
        "uid": "4b4063d7-83b9-4cf7-bb92-7dce02ae96fb", "resource_version": "42",
    }
    evidence = _evidence(evidence_target, "a" * 64, "memory-v1")
    notifications = []
    monkeypatch.setenv("QS_ALERT_WEBHOOK_URL", "https://hooks.slack.com/services/T/B/token")

    async def notify(url, incident):
        notifications.append((url, incident["status"], incident["id"]))
        raise TimeoutError("provider is unavailable")

    monkeypatch.setattr("qshield.api.send_approval_notification", notify)

    class Workflow:
        async def process(self, incident):
            repository.set_evidence_result(incident["id"], evidence, {
                "summary": "bounded RCA", "severity": "medium", "confidence": 0.9,
                "findings": [], "evidence_refs": [], "uncertainty": [], "recommended_action": "isolate_pod",
            })

    app = create_app(repository=repository, webhook_secret=WEBHOOK_SECRET, workflow=Workflow())
    body = json.dumps(_payload()).encode()
    with TestClient(app) as client:
        response = client.post("/webhook/falco", content=body, headers={
            "X-QuantumShield-Signature": _sig(body),
        })

    incident_id = response.json()["incident_id"]
    assert response.status_code == 202
    assert notifications == [("https://hooks.slack.com/services/T/B/token", "NEEDS_APPROVAL", incident_id)]
    assert repository.get(incident_id)["status"] == "NEEDS_APPROVAL"


def test_falcosidekick_webhook_requires_dedicated_token_and_assigns_native_provenance():
    client = TestClient(create_app(
        repository=IncidentRepository(":memory:"),
        webhook_secret=WEBHOOK_SECRET,
        falco_forwarder_token="a" * 64,
        operator_token=OPERATOR_TOKEN,
        workflow=False,
    ))
    body = json.dumps(_payload()).encode()

    denied = client.post("/webhook/falcosidekick", content=body)
    hmac_key_denied = client.post(
        "/webhook/falcosidekick",
        content=body,
        headers={"X-QuantumShield-Falco-Token": "test-webhook-key"},
    )
    accepted = client.post(
        "/webhook/falcosidekick",
        content=body,
        headers={"X-QuantumShield-Falco-Token": "a" * 64},
    )

    assert denied.status_code == 401
    assert hmac_key_denied.status_code == 401
    assert accepted.status_code == 202
    incident = client.get(
        "/api/incidents", headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"}
    ).json()[0]
    assert incident["source"] == "falco"
    assert incident["event"]["source"] == "syscall"


@pytest.mark.parametrize("token", ["too-short", "z" * 64, "a" * 63])
def test_falcosidekick_token_requires_at_least_32_random_bytes_as_hex(token):
    with pytest.raises(ValueError, match="64 or more hexadecimal characters"):
        create_app(webhook_secret=WEBHOOK_SECRET, falco_forwarder_token=token)


@pytest.mark.parametrize("secret", ["too-short", "z" * 64, "a" * 63])
def test_falco_hmac_secret_requires_at_least_32_random_bytes_as_hex(secret):
    with pytest.raises(ValueError, match="64 or more hexadecimal characters"):
        create_app(webhook_secret=secret)


def test_falcosidekick_token_must_differ_from_body_hmac_secret():
    token = "a" * 64
    with pytest.raises(ValueError, match="must differ from the Falco HMAC secret"):
        create_app(webhook_secret=token, falco_forwarder_token=token)


@pytest.mark.parametrize("token", ["too-short", "z" * 64, "a" * 63])
def test_operator_token_requires_at_least_32_random_bytes_as_hex(token):
    with pytest.raises(ValueError, match="64 or more hexadecimal characters"):
        create_app(operator_token=token)


def test_operator_token_must_differ_from_webhook_credentials():
    token = "a" * 64
    with pytest.raises(ValueError, match="operator token must differ from the Falco HMAC secret"):
        create_app(operator_token=token, webhook_secret=token)
    with pytest.raises(ValueError, match="operator token must differ from the Falcosidekick token"):
        create_app(operator_token=token, falco_forwarder_token=token)


def test_non_ascii_webhook_signature_is_rejected_as_unauthorized():
    client = TestClient(create_app(
        repository=IncidentRepository(":memory:"),
        webhook_secret=WEBHOOK_SECRET,
        workflow=False,
    ))

    response = client.post(
        "/webhook/falco",
        content=json.dumps(_payload()).encode(),
        headers=[(b"X-QuantumShield-Signature", "sha256=é".encode("utf-8"))],
    )

    assert response.status_code == 401


def test_http_json_rejects_non_finite_numbers_on_webhook_and_operator_routes():
    repository = IncidentRepository(":memory:")
    client = TestClient(create_app(
        repository=repository,
        webhook_secret=WEBHOOK_SECRET,
        operator_token=OPERATOR_TOKEN,
        workflow=False,
    ))
    payload = _payload()
    payload["output_fields"]["non_finite"] = float("nan")
    body = json.dumps(payload).encode()
    webhook = client.post(
        "/webhook/falco", content=body,
        headers={"X-QuantumShield-Signature": _sig(body)},
    )
    decision = client.post(
        "/api/incidents/00000000-0000-0000-0000-000000000001/decision",
        content=b'{"decision":NaN}',
        headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
    )
    verification = client.post(
        "/api/incidents/00000000-0000-0000-0000-000000000001/isolation-verification",
        content=b'{"value":1e999}',
        headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
    )

    assert webhook.status_code == 400
    assert decision.status_code == 400
    assert verification.status_code == 400
    assert repository.list(limit=10) == []


def test_http_json_rejects_duplicate_keys_on_webhook_and_operator_routes():
    repository = IncidentRepository(":memory:")
    client = TestClient(create_app(
        repository=repository,
        webhook_secret=WEBHOOK_SECRET,
        operator_token=OPERATOR_TOKEN,
        workflow=False,
    ))
    webhook_body = b'{"rule":"unexpected","output_fields":{"value":1,"value":2}}'
    webhook = client.post(
        "/webhook/falco", content=webhook_body,
        headers={"X-QuantumShield-Signature": _sig(webhook_body)},
    )
    decision = client.post(
        "/api/incidents/00000000-0000-0000-0000-000000000001/decision",
        content=b'{"decision":"approve","decision":"reject"}',
        headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
    )
    verification = client.post(
        "/api/incidents/00000000-0000-0000-0000-000000000001/isolation-verification",
        content=b'{"probe_id":"first","probe_id":"second"}',
        headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
    )

    assert webhook.status_code == 400
    assert decision.status_code == 400
    assert verification.status_code == 400
    assert repository.list(limit=10) == []


def test_falco_webhook_enforces_body_limit_before_parsing():
    client = TestClient(
        create_app(
            repository=IncidentRepository(":memory:"),
            webhook_secret=WEBHOOK_SECRET,
            operator_token=OPERATOR_TOKEN,
            workflow=False,
            max_body_bytes=64,
        )
    )
    body = b" " * 65

    response = client.post(
        "/webhook/falco",
        content=body,
        headers={"X-QuantumShield-Signature": _sig(body)},
    )

    assert response.status_code == 413


def test_falco_webhook_rate_limits_only_after_valid_hmac():
    client = TestClient(
        create_app(
            repository=IncidentRepository(":memory:"),
            webhook_secret=WEBHOOK_SECRET,
            operator_token=OPERATOR_TOKEN,
            workflow=False,
            webhook_rate_limit=1,
        )
    )
    body = json.dumps(_payload()).encode()

    assert client.post("/webhook/falco", content=body).status_code == 401
    first = client.post("/webhook/falco", content=body, headers={"X-QuantumShield-Signature": _sig(body)})
    second = client.post("/webhook/falco", content=body, headers={"X-QuantumShield-Signature": _sig(body)})

    assert first.status_code == 202
    assert second.status_code == 429


def test_webhook_rate_limit_does_not_starve_operator_actions():
    client = TestClient(create_app(
        repository=IncidentRepository(":memory:"),
        webhook_secret=WEBHOOK_SECRET,
        operator_token=OPERATOR_TOKEN,
        workflow=False,
        webhook_rate_limit=1,
    ))
    body = json.dumps(_payload()).encode()
    headers = {"X-QuantumShield-Signature": _sig(body)}

    first = client.post("/webhook/falco", content=body, headers=headers)
    limited = client.post("/webhook/falco", content=body, headers=headers)
    operator = client.post(
        f"/api/incidents/{first.json()['incident_id']}/release",
        headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
    )

    assert first.status_code == 202
    assert limited.status_code == 429
    assert operator.status_code == 503


def test_only_authenticated_operator_can_submit_replay_and_it_is_labeled():
    client = TestClient(
        create_app(
            repository=IncidentRepository(":memory:"),
            webhook_secret=WEBHOOK_SECRET,
            operator_token=OPERATOR_TOKEN,
            workflow=False,
            allow_synthetic_replay=True,
        )
    )

    denied = client.post("/webhook/replay", json=_payload())
    accepted = client.post(
        "/webhook/replay",
        json=_payload(),
        headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
    )

    assert denied.status_code == 401
    assert accepted.status_code == 202
    assert client.get(
        "/api/incidents", headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"}
    ).json()[0]["source"] == "synthetic_replay"


def test_non_ascii_operator_authorization_is_rejected_as_unauthorized():
    client = TestClient(create_app(
        repository=IncidentRepository(":memory:"),
        operator_token=OPERATOR_TOKEN,
        workflow=False,
    ))

    response = client.get("/api/incidents", headers=[(b"Authorization", "Bearer é".encode("utf-8"))])

    assert response.status_code == 401


def test_synthetic_replay_environment_flag_is_opt_in(monkeypatch):
    monkeypatch.delenv("QS_ALLOW_SYNTHETIC_REPLAY", raising=False)
    client = TestClient(create_app(
        repository=IncidentRepository(":memory:"), operator_token=OPERATOR_TOKEN, workflow=False
    ))
    payload = _payload()
    headers = {"Authorization": f"Bearer {OPERATOR_TOKEN}"}
    assert client.post("/webhook/replay", json=payload, headers=headers).status_code == 404

    monkeypatch.setenv("QS_ALLOW_SYNTHETIC_REPLAY", "true")
    enabled = TestClient(create_app(
        repository=IncidentRepository(":memory:"), operator_token=OPERATOR_TOKEN, workflow=False
    ))
    assert enabled.post("/webhook/replay", json=payload, headers=headers).status_code == 202

    monkeypatch.setenv("QS_ALLOW_SYNTHETIC_REPLAY", "yes")
    invalid = TestClient(create_app(
        repository=IncidentRepository(":memory:"), operator_token=OPERATOR_TOKEN, workflow=False
    ))
    assert invalid.post("/webhook/replay", json=payload, headers=headers).status_code == 404


def test_incident_reads_and_decisions_require_operator_auth_and_verified_state():
    client = TestClient(
        create_app(
            repository=IncidentRepository(":memory:"),
            webhook_secret=WEBHOOK_SECRET,
            operator_token=OPERATOR_TOKEN,
            workflow=False,
        )
    )
    body = json.dumps(_payload()).encode()
    accepted = client.post(
        "/webhook/falco",
        content=body,
        headers={"X-QuantumShield-Signature": _sig(body)},
    )
    incident_id = accepted.json()["incident_id"]
    decision = {
        "decision": "approve",
        "actor": "untrusted-client-actor",
        "incident_id": incident_id,
        "pod_uid": _payload()["output_fields"]["k8s.pod.uid"],
        "resource_version": "12",
        "evidence_sha256": "a" * 64,
        "action": "isolate_pod_network",
        "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=4)).isoformat(),
    }

    read_denied = client.get("/api/incidents")
    decision_denied = client.post(f"/api/incidents/{incident_id}/decision", json=decision)
    decision_before_evidence = client.post(
        f"/api/incidents/{incident_id}/decision",
        json=decision,
        headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
    )

    assert read_denied.status_code == 401
    assert decision_denied.status_code == 401
    assert decision_before_evidence.status_code == 409
    assert client.get("/healthz").status_code == 200
    assert "user@example.com" not in client.get("/metrics").text


def test_operator_decision_enforces_body_limit():
    client = TestClient(create_app(
        repository=IncidentRepository(":memory:"),
        operator_token=OPERATOR_TOKEN,
        max_body_bytes=512,
        workflow=False,
    ))

    response = client.post(
        "/api/incidents/not-an-incident/decision",
        content=b" " * 513,
        headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
    )

    assert response.status_code == 413


def test_operator_decision_rejects_malformed_json_with_client_error():
    client = TestClient(create_app(
        repository=IncidentRepository(":memory:"),
        operator_token=OPERATOR_TOKEN,
        workflow=False,
    ))

    malformed_json = client.post(
        "/api/incidents/not-an-incident/decision",
        content=b"{",
        headers={"Authorization": f"Bearer {OPERATOR_TOKEN}", "Content-Type": "application/json"},
    )
    invalid_utf8 = client.post(
        "/api/incidents/not-an-incident/decision",
        content=b"\xff",
        headers={"Authorization": f"Bearer {OPERATOR_TOKEN}", "Content-Type": "application/json"},
    )
    utf16_json = client.post(
        "/api/incidents/not-an-incident/decision",
        content='{"decision":"reject"}'.encode("utf-16"),
        headers={"Authorization": f"Bearer {OPERATOR_TOKEN}", "Content-Type": "application/json"},
    )

    assert malformed_json.status_code == 400
    assert invalid_utf8.status_code == 400
    assert utf16_json.status_code == 400


def test_isolation_probe_report_requires_operator_auth_and_records_uid_bound_attestation():
    repository = IncidentRepository(":memory:")
    target = PodTarget(
        cluster="local", namespace="boutique", name="paymentservice-abc",
        uid="4b4063d7-83b9-4cf7-bb92-7dce02ae96fb",
    )
    incident, _ = repository.accept(FalcoAlert(
        uuid="evt-probe", source="syscall", rule="safe canary", priority="Warning",
        output_fields={"k8s.ns.name": "boutique", "k8s.pod.name": target.name, "k8s.pod.uid": str(target.uid)},
    ), target)
    bound_target = {**target.model_dump(mode="json"), "resource_version": "12"}
    digest = "a" * 64
    repository.set_evidence(incident["id"], _evidence(bound_target, digest, "worm-v1"))
    repository.set_rca(incident["id"], {
        "summary": "safe canary", "severity": "low", "confidence": 0.5,
        "findings": [], "evidence_refs": [], "uncertainty": [], "recommended_action": "isolate_pod",
    })
    repository.set_decision(incident["id"], {
        "decision": "approve", "actor": "configured-operator", "incident_id": incident["id"],
        "pod_uid": str(target.uid), "resource_version": "12", "evidence_sha256": digest,
        "action": "isolate_pod_network",
            "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=4)).isoformat(),
    })
    repository.set_containment(incident["id"], "APPLIED_UNVERIFIED")
    verification_calls = []
    class LiveKubernetesVerifier:
        async def verify_isolation_report(self, report, current_target):
            verification_calls.append(str(report.probe_id))
            if str(report.pod_uid) != current_target["uid"] or not report.checks.target_still_quarantined:
                raise ValueError("current Kubernetes state does not match the probe")

    client = TestClient(create_app(
        repository=repository, operator_token=OPERATOR_TOKEN, workflow=LiveKubernetesVerifier(),
    ))
    report = {
        "probe_id": str(uuid4()), "incident_id": incident["id"], "cluster": target.cluster,
        "namespace": target.namespace, "pod_name": target.name, "pod_uid": str(target.uid),
        "source_pod_uid": "23456789-0123-4567-89ab-cdef01234567",
        "sibling_pod_uid": "34567890-1234-4567-89ab-cdef01234567",
        "resource_version": "19", "probe_image_sha256": "dc2d74b28e4cf8984fa52af1f39bc7c3d9c73760b41a74d629f5d11b1ab28616",
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "checks": {
            "ingress_blocked": True, "egress_blocked": True,
            "source_to_sibling_reachable": True, "sibling_to_source_reachable": True,
            "service_excludes_target": True, "healthy_sibling_remains": True,
            "target_still_quarantined": True, "source_probe_removed": True,
        },
    }

    denied = client.post(f"/api/incidents/{incident['id']}/isolation-verification", json=report)
    unavailable_client = TestClient(create_app(
        repository=repository, operator_token=OPERATOR_TOKEN, workflow=False,
    ))
    unavailable = unavailable_client.post(
        f"/api/incidents/{incident['id']}/isolation-verification", json=report,
        headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
    )

    class TransientKubernetesVerifier:
        async def verify_isolation_report(self, report, current_target):
            raise ConnectionError("Kubernetes MCP is temporarily unavailable")

    transient_client = TestClient(create_app(
        repository=repository, operator_token=OPERATOR_TOKEN, workflow=TransientKubernetesVerifier(),
    ), raise_server_exceptions=False)
    transient = transient_client.post(
        f"/api/incidents/{incident['id']}/isolation-verification", json=report,
        headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
    )
    limited_client = TestClient(create_app(
        repository=repository, operator_token=OPERATOR_TOKEN, workflow=False, webhook_rate_limit=1,
    ))
    limited_once = limited_client.post(
        f"/api/incidents/{incident['id']}/isolation-verification", json=report,
        headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
    )
    limited_twice = limited_client.post(
        f"/api/incidents/{incident['id']}/isolation-verification", json=report,
        headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
    )
    wrong_uid_report = {**report, "pod_uid": "7c88b5fd-c81d-4411-8d46-108b3d73c22a"}
    wrong_uid = client.post(
        f"/api/incidents/{incident['id']}/isolation-verification", json=wrong_uid_report,
        headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
    )
    duplicate_probe_uid = client.post(
        f"/api/incidents/{incident['id']}/isolation-verification",
        json={**report, "source_pod_uid": str(target.uid)},
        headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
    )
    assert denied.status_code == 401
    assert unavailable.status_code == 503
    assert transient.status_code == 503
    assert transient.json()["detail"] == "live Kubernetes verification is temporarily unavailable"
    assert limited_once.status_code == 503 and limited_twice.status_code == 429
    assert repository.get(incident["id"])["status"] == "APPLIED_UNVERIFIED"
    assert wrong_uid.status_code == 409
    assert duplicate_probe_uid.status_code == 409
    accepted = client.post(
        f"/api/incidents/{incident['id']}/isolation-verification", json=report,
        headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
    )
    repeated = client.post(
        f"/api/incidents/{incident['id']}/isolation-verification", json=report,
        headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
    )
    stored = repository.get(incident["id"])
    assert accepted.status_code == 200
    assert accepted.json()["status"] == "ISOLATED_VERIFIED"
    assert repeated.status_code == 200 and repeated.json()["recorded"] is False
    assert verification_calls.count(report["probe_id"]) == 1
    assert stored["status"] == "ISOLATED_VERIFIED"
    assert stored["verification"]["report"]["probe_id"] == report["probe_id"]
    assert stored["verification"]["report"]["sibling_pod_uid"] == report["sibling_pod_uid"]
    assert stored["verification"]["report"]["checks"] == report["checks"]


def test_isolation_probe_report_rejects_false_checks_and_stale_results():
    client = TestClient(create_app(
        repository=IncidentRepository(":memory:"), operator_token=OPERATOR_TOKEN, workflow=False
    ))
    report = {
        "probe_id": str(uuid4()), "incident_id": str(uuid4()), "cluster": "local",
        "namespace": "boutique", "pod_name": "paymentservice-abc",
        "pod_uid": "4b4063d7-83b9-4cf7-bb92-7dce02ae96fb", "resource_version": "19",
        "source_pod_uid": "23456789-0123-4567-89ab-cdef01234567",
        "sibling_pod_uid": "34567890-1234-4567-89ab-cdef01234567",
        "probe_image_sha256": "dc2d74b28e4cf8984fa52af1f39bc7c3d9c73760b41a74d629f5d11b1ab28616", "observed_at": datetime.now(timezone.utc).isoformat(),
        "checks": {
            "ingress_blocked": False, "egress_blocked": True,
            "source_to_sibling_reachable": True, "sibling_to_source_reachable": True,
            "service_excludes_target": True, "healthy_sibling_remains": True,
            "target_still_quarantined": True, "source_probe_removed": True,
        },
    }

    response = client.post(
        f"/api/incidents/{report['incident_id']}/isolation-verification", json=report,
        headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
    )
    stale_report = {**report, "observed_at": (datetime.now(timezone.utc) - timedelta(minutes=11)).isoformat()}
    stale_report["checks"] = {**report["checks"], "ingress_blocked": True}
    stale = client.post(
        f"/api/incidents/{report['incident_id']}/isolation-verification", json=stale_report,
        headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
    )
    unpinned_image = {
        **report,
        "probe_image_sha256": "b" * 64,
        "checks": {**report["checks"], "ingress_blocked": True},
    }
    unpinned = client.post(
        f"/api/incidents/{report['incident_id']}/isolation-verification", json=unpinned_image,
        headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
    )

    assert response.status_code == 422
    assert stale.status_code == 409
    assert unpinned.status_code == 422


def test_metrics_reject_self_declared_runtime_credit_without_a_verified_proof(tmp_path):
    cbom_path = tmp_path / "cbom.json"
    cbom = _system_cbom_fixture()
    nginx = next(entry for entry in cbom["entries"] if entry["hop"] == "NGINX origin TLS")
    nginx.update(status="runtime_verified", confidence="runtime", verified=1.0)
    cbom.update(verified_score=20.0, coverage=90.0, runtime_coverage=20.0)
    cbom_path.write_text(json.dumps(cbom), encoding="utf-8")
    client = TestClient(create_app(
        repository=IncidentRepository(":memory:"), operator_token=OPERATOR_TOKEN,
        workflow=False, cbom_path=str(cbom_path),
    ))

    metrics = client.get("/metrics").text

    assert "quantumshield_cbom_available 0" in metrics
    assert "quantumshield_readiness_score 0.0" in metrics
    assert "quantumshield_readiness_runtime_coverage 0.0" in metrics


def test_metrics_accept_fixed_system_profile_without_awarding_runtime_credit(tmp_path):
    cbom_path = tmp_path / "cbom.json"
    cbom_path.write_text(json.dumps(_system_cbom_fixture()), encoding="utf-8")
    client = TestClient(create_app(
        repository=IncidentRepository(":memory:"), operator_token=OPERATOR_TOKEN,
        workflow=False, cbom_path=str(cbom_path),
    ))

    metrics = client.get("/metrics").text

    assert "quantumshield_cbom_available 1" in metrics
    assert "quantumshield_readiness_score 0.0" in metrics
    assert "quantumshield_readiness_coverage 90.0" in metrics
    assert "quantumshield_readiness_runtime_coverage 0.0" in metrics


def test_metrics_publish_all_fixed_readiness_slots_as_zero_without_trusted_proofs(tmp_path):
    cbom_path = tmp_path / "cbom.json"
    cbom_path.write_text(json.dumps(_system_cbom_fixture()), encoding="utf-8")
    client = TestClient(create_app(
        repository=IncidentRepository(":memory:"), operator_token=OPERATOR_TOKEN,
        workflow=False, cbom_path=str(cbom_path),
    ))

    lines = [
        line for line in client.get("/metrics").text.splitlines()
        if line.startswith("quantumshield_readiness_slot_verified{")
    ]

    assert set(lines) == {
        'quantumshield_readiness_slot_verified{category="infrastructure",slot="cloudflare_tunnel",weight="0.200"} 0',
        'quantumshield_readiness_slot_verified{category="infrastructure",slot="nginx_origin_tls",weight="0.200"} 0',
        'quantumshield_readiness_slot_verified{category="infrastructure",slot="istio_ambient_hbone",weight="0.400"} 0',
        'quantumshield_readiness_slot_verified{category="application",slot="checkoutservice",weight="0.025"} 0',
        'quantumshield_readiness_slot_verified{category="application",slot="frontend",weight="0.025"} 0',
        'quantumshield_readiness_slot_verified{category="application",slot="productcatalogservice",weight="0.025"} 0',
        'quantumshield_readiness_slot_verified{category="application",slot="shippingservice",weight="0.025"} 0',
        'quantumshield_readiness_slot_verified{category="dfir",slot="forensic_manifest",weight="0.100"} 0',
    }


def test_metrics_award_only_the_pinned_signed_nginx_runtime_proof(tmp_path):
    cbom_path = tmp_path / "cbom.json"
    cbom_path.write_text(json.dumps(_system_cbom_fixture()), encoding="utf-8")
    report_path, trust_path = _signed_readiness_files(tmp_path)
    client = TestClient(create_app(
        repository=IncidentRepository(":memory:"), operator_token=OPERATOR_TOKEN,
        workflow=False, cbom_path=str(cbom_path), readiness_report_path=str(report_path),
        readiness_trust_path=str(trust_path),
    ))

    metrics = client.get("/metrics").text

    assert "quantumshield_cbom_available 1" in metrics
    assert "quantumshield_readiness_score 20.0" in metrics
    assert "quantumshield_readiness_coverage 90.0" in metrics
    assert "quantumshield_readiness_runtime_coverage 20.0" in metrics
    assert 'quantumshield_readiness_slot_verified{category="infrastructure",slot="nginx_origin_tls",weight="0.200"} 1' in metrics
    assert 'quantumshield_readiness_slot_verified{category="infrastructure",slot="istio_ambient_hbone",weight="0.400"} 0' in metrics


@pytest.mark.parametrize("failure", ["subject_mismatch", "report_hash_mismatch", "expired"])
def test_metrics_keep_runtime_readiness_at_zero_when_proof_is_not_currently_trusted(tmp_path, failure):
    cbom_path = tmp_path / "cbom.json"
    cbom_path.write_text(json.dumps(_system_cbom_fixture()), encoding="utf-8")
    options = {}
    if failure == "subject_mismatch":
        options["expected_subject"] = "f" * 64
    elif failure == "report_hash_mismatch":
        options["approved_hash"] = "f" * 64
    else:
        options["observed_at"] = int(datetime.now(timezone.utc).timestamp()) - 3601
    report_path, trust_path = _signed_readiness_files(tmp_path, **options)
    client = TestClient(create_app(
        repository=IncidentRepository(":memory:"), operator_token=OPERATOR_TOKEN,
        workflow=False, cbom_path=str(cbom_path), readiness_report_path=str(report_path),
        readiness_trust_path=str(trust_path),
    ))

    metrics = client.get("/metrics").text

    assert "quantumshield_cbom_available 1" in metrics
    assert "quantumshield_readiness_score 0.0" in metrics
    assert "quantumshield_readiness_coverage 90.0" in metrics
    assert "quantumshield_readiness_runtime_coverage 0.0" in metrics


@pytest.mark.parametrize("mutation", ["scope", "weight", "duplicate_slot"])
def test_metrics_require_the_fixed_quantumshield_system_profile(tmp_path, mutation):
    cbom = _system_cbom_fixture()
    if mutation == "scope":
        cbom["scope"] = "orchestrator forensic signer"
    elif mutation == "weight":
        cbom["entries"][0]["weight"] = 0.1
        cbom["entries"][1]["weight"] = 0.3
    else:
        cbom["entries"][-1]["hop"] = "Cloudflare tunnel"
    cbom_path = tmp_path / "cbom.json"
    cbom_path.write_text(json.dumps(cbom), encoding="utf-8")
    client = TestClient(create_app(
        repository=IncidentRepository(":memory:"), operator_token=OPERATOR_TOKEN,
        workflow=False, cbom_path=str(cbom_path),
    ))

    metrics = client.get("/metrics").text

    assert "quantumshield_cbom_available 0" in metrics
    assert "quantumshield_readiness_score 0.0" in metrics


def test_metrics_reject_cbom_with_duplicate_json_fields(tmp_path):
    cbom_path = tmp_path / "cbom.json"
    cbom = _system_cbom_fixture()
    raw = json.dumps(cbom).replace('"verified_score": 0.0', '"verified_score": 100.0, "verified_score": 0.0')
    cbom_path.write_text(raw, encoding="utf-8")
    client = TestClient(create_app(
        repository=IncidentRepository(":memory:"), operator_token=OPERATOR_TOKEN,
        workflow=False, cbom_path=str(cbom_path),
    ))

    assert "quantumshield_cbom_available 0" in client.get("/metrics").text


def test_metrics_fail_closed_for_deeply_nested_cbom_json(tmp_path):
    cbom_path = tmp_path / "cbom.json"
    cbom_path.write_bytes(b"[" * 2000 + b"]" * 2000)
    client = TestClient(create_app(
        repository=IncidentRepository(":memory:"), operator_token=OPERATOR_TOKEN,
        workflow=False, cbom_path=str(cbom_path),
    ))

    metrics = client.get("/metrics").text

    assert "quantumshield_cbom_available 0" in metrics
    assert "quantumshield_readiness_score 0.0" in metrics
    assert "quantumshield_readiness_coverage 0.0" in metrics
    assert "quantumshield_readiness_runtime_coverage 0.0" in metrics


def test_metrics_fail_closed_for_cbom_with_forged_score(tmp_path):
    cbom_path = tmp_path / "cbom.json"
    cbom = _system_cbom_fixture()
    cbom["verified_score"] = 100.0
    cbom_path.write_text(json.dumps(cbom), encoding="utf-8")
    client = TestClient(create_app(
        repository=IncidentRepository(":memory:"), operator_token=OPERATOR_TOKEN,
        workflow=False, cbom_path=str(cbom_path),
    ))

    metrics = client.get("/metrics").text

    assert "quantumshield_cbom_available 0" in metrics
    assert "quantumshield_readiness_score 0.0" in metrics


def test_metrics_report_persisted_signed_forensics_count():
    repository = IncidentRepository(":memory:")
    target = PodTarget(
        cluster="local", namespace="boutique", name="paymentservice-abc",
        uid="4b4063d7-83b9-4cf7-bb92-7dce02ae96fb",
    )
    incident, _ = repository.accept(FalcoAlert(
        uuid="evt-signed-metrics", source="syscall", rule="safe canary", priority="Warning",
        output_fields={"k8s.ns.name": "boutique", "k8s.pod.name": target.name, "k8s.pod.uid": str(target.uid)},
    ), target)
    repository.set_evidence(
        incident["id"], _evidence(incident["target"], "e" * 64, "worm-v1")
    )
    client = TestClient(create_app(
        repository=repository,
        operator_token=OPERATOR_TOKEN,
        workflow=False,
    ))

    metrics = client.get("/metrics").text

    assert "# TYPE quantumshield_forensics_signed_total counter" in metrics
    assert "quantumshield_forensics_signed_total 1" in metrics


def test_metrics_do_not_read_cbom_past_the_size_limit(tmp_path):
    cbom_path = tmp_path / "cbom.json"
    cbom_path.write_bytes(b" " * 65_537)
    client = TestClient(create_app(
        repository=IncidentRepository(":memory:"), operator_token=OPERATOR_TOKEN,
        workflow=False, cbom_path=str(cbom_path),
    ))

    metrics = client.get("/metrics").text

    assert "quantumshield_cbom_available 0" in metrics
    assert "quantumshield_readiness_coverage 0.0" in metrics


@pytest.mark.parametrize("decision_kind,expected_status", [("approve", "APPROVED"), ("reject", "REJECTED")])
def test_operator_decision_without_workflow_reports_persisted_status(decision_kind, expected_status):
    repository = IncidentRepository(":memory:")
    with TestClient(create_app(
        repository=repository,
        webhook_secret=WEBHOOK_SECRET,
        operator_token=OPERATOR_TOKEN,
        workflow=False,
    )) as client:
        body = json.dumps(_payload()).encode()
        accepted = client.post("/webhook/falco", content=body, headers={"X-QuantumShield-Signature": _sig(body)})
        incident_id = accepted.json()["incident_id"]
        incident = repository.get(incident_id)
        digest = "d" * 64
        repository.set_evidence(incident_id, _evidence(incident["target"], digest))
        repository.set_rca(incident_id, {
            "summary": "safe test finding", "severity": "low", "confidence": 0.5,
            "findings": [], "evidence_refs": [], "uncertainty": [], "recommended_action": "observe",
        })
        decision = {
            "decision": decision_kind, "incident_id": incident_id,
            "pod_uid": incident["target"]["uid"], "resource_version": "12",
            "evidence_sha256": digest, "action": "isolate_pod_network",
            "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=4)).isoformat(),
        }
        headers = {"Authorization": f"Bearer {OPERATOR_TOKEN}"}
        response = client.post(f"/api/incidents/{incident_id}/decision", json=decision, headers=headers)
        retry = client.post(f"/api/incidents/{incident_id}/decision", json=decision, headers=headers)
        retry_without_expiry = {key: value for key, value in decision.items() if key != "expires_at"}
        retry_without_expiry_response = client.post(
            f"/api/incidents/{incident_id}/decision", json=retry_without_expiry, headers=headers
        )

    assert response.status_code == 200
    assert response.json()["status"] == expected_status
    assert retry.status_code == 200
    assert retry.json()["status"] == expected_status
    assert retry_without_expiry_response.status_code == 200
    assert retry_without_expiry_response.json()["status"] == expected_status
    assert repository.get(incident_id)["status"] == expected_status


def test_operator_decision_returns_503_and_preserves_saved_approval_on_transport_failure():
    repository = IncidentRepository(":memory:")

    class Workflow:
        async def process(self, incident):
            return None

        async def decide(self, incident_id, decision):
            raise TimeoutError("containment MCP request timed out")

    with TestClient(create_app(
        repository=repository,
        webhook_secret=WEBHOOK_SECRET,
        operator_token=OPERATOR_TOKEN,
        workflow=Workflow(),
    )) as client:
        body = json.dumps(_payload()).encode()
        accepted = client.post("/webhook/falco", content=body, headers={"X-QuantumShield-Signature": _sig(body)})
        incident_id = accepted.json()["incident_id"]
        incident = repository.get(incident_id)
        digest = "f" * 64
        repository.set_evidence(incident_id, _evidence(incident["target"], digest))
        repository.set_rca(incident_id, {
            "summary": "safe test finding", "severity": "low", "confidence": 0.5,
            "findings": [], "evidence_refs": [], "uncertainty": [], "recommended_action": "isolate_pod_network",
        })
        decision = {
            "decision": "approve", "incident_id": incident_id,
            "pod_uid": incident["target"]["uid"], "resource_version": "12",
            "evidence_sha256": digest, "action": "isolate_pod_network",
        }
        response = client.post(
            f"/api/incidents/{incident_id}/decision", json=decision,
            headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
        )

    saved = repository.get(incident_id)
    assert response.status_code == 503
    assert response.json()["detail"] == "workflow temporarily unavailable after recording the decision"
    assert saved["status"] == "WORKFLOW_FAILED"
    assert saved["approval"]["decision"] == "approve"
    assert saved["approval"]["evidence_sha256"] == digest


@pytest.mark.parametrize("client_expiry", [None, "2030-01-01T00:00:00Z"])
def test_webhook_starts_workflow_and_approval_resumes_it_without_claiming_unverified_isolation(client_expiry):
    repository = IncidentRepository(":memory:")

    class Workflow:
        calls = []

        async def process(self, incident):
            self.calls.append(incident["id"])

        async def decide(self, incident_id, decision):
            return "APPLIED_UNVERIFIED"

    worker = Workflow()
    with TestClient(create_app(
        repository=repository,
        webhook_secret=WEBHOOK_SECRET,
        operator_token=OPERATOR_TOKEN,
        workflow=worker,
    )) as client:
        body = json.dumps(_payload()).encode()
        accepted = client.post(
            "/webhook/falco",
            content=body,
            headers={"X-QuantumShield-Signature": _sig(body)},
        )
        incident_id = accepted.json()["incident_id"]
        assert accepted.json()["status"] == "NEW"
        assert worker.calls == [incident_id]

        incident = repository.get(incident_id)
        digest = "a" * 64
        repository.set_evidence(incident_id, _evidence(incident["target"], digest))
        repository.set_rca(incident_id, {
            "summary": "safe test finding", "severity": "low", "confidence": 0.5,
            "findings": [], "evidence_refs": [], "uncertainty": [], "recommended_action": "isolate_pod",
        })
        decision = {
            "decision": "approve", "incident_id": incident_id,
            "pod_uid": incident["target"]["uid"], "resource_version": "12", "evidence_sha256": digest,
            "action": "isolate_pod_network",
        }
        if client_expiry is not None:
            decision["expires_at"] = client_expiry
        response = client.post(f"/api/incidents/{incident_id}/decision", json=decision,
                               headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"})

        assert response.status_code == 200
        assert response.json()["status"] == "APPLIED_UNVERIFIED"
        stored = repository.get(incident_id)
        assert stored["status"] == "APPLIED_UNVERIFIED"
        expiry = datetime.fromisoformat(stored["approval"]["expires_at"])
        assert datetime.now(timezone.utc) < expiry <= datetime.now(timezone.utc) + timedelta(minutes=5)


def test_decision_reports_workflow_conflict_when_graph_does_not_accept_approval():
    repository = IncidentRepository(":memory:")

    class Workflow:
        calls = 0

        async def process(self, _incident):
            return None

        async def decide(self, _incident_id, _decision):
            self.calls += 1
            if self.calls == 1:
                raise RuntimeError("checkpoint resume failed")
            return "NOT_REQUESTED"

    worker = Workflow()
    client = TestClient(create_app(
        repository=repository,
        webhook_secret=WEBHOOK_SECRET,
        operator_token=OPERATOR_TOKEN,
        workflow=worker,
    ))
    body = json.dumps(_payload()).encode()
    accepted = client.post("/webhook/falco", content=body, headers={"X-QuantumShield-Signature": _sig(body)})
    incident_id = accepted.json()["incident_id"]
    incident = repository.get(incident_id)
    digest = "e" * 64
    repository.set_evidence(incident_id, _evidence(incident["target"], digest))
    repository.set_rca(incident_id, {
        "summary": "safe test finding", "severity": "low", "confidence": 0.5,
        "findings": [], "evidence_refs": [], "uncertainty": [], "recommended_action": "isolate_pod",
    })
    decision = {
        "decision": "approve", "incident_id": incident_id,
        "pod_uid": incident["target"]["uid"], "resource_version": "12",
        "evidence_sha256": digest, "action": "isolate_pod_network",
        "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=4)).isoformat(),
    }

    response = client.post(
        f"/api/incidents/{incident_id}/decision", json=decision,
        headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
    )
    retry = client.post(
        f"/api/incidents/{incident_id}/decision", json=decision,
        headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
    )
    retry_without_expiry = {key: value for key, value in decision.items() if key != "expires_at"}
    retry_without_expiry_response = client.post(
        f"/api/incidents/{incident_id}/decision", json=retry_without_expiry,
        headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
    )
    stored_approval = repository.get(incident_id)["approval"]

    assert response.status_code == 502
    assert retry.status_code == 502
    assert retry_without_expiry_response.status_code == 502
    assert worker.calls == 3
    assert repository.get(incident_id)["status"] == "WORKFLOW_FAILED"
    assert repository.get(incident_id)["approval"] is not None
    assert repository.get(incident_id)["approval"] == stored_approval
    response = client.get("/api/incidents", headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"})


def test_dashboard_uses_text_nodes_and_explicit_human_decision_buttons():
    client = TestClient(create_app(repository=IncidentRepository(":memory:"), workflow=False))
    response = client.get("/ui")

    assert response.status_code == 200
    assert '<html lang="vi">' in response.text
    assert "Duyệt cô lập" in response.text
    assert "Từ chối" in response.text
    assert "verification:x.verification" in response.text
    assert "release_status:x.release_status" in response.text
    assert "/release" in response.text
    assert "window.confirm" in response.text
    assert "Thử lại đúng quyết định đã lưu" in response.text
    assert "textContent" in response.text
    assert "innerHTML" not in response.text
    assert "localStorage" not in response.text


def test_dashboard_explains_event_agent_and_separates_llm_from_mcp_authority():
    client = TestClient(create_app(repository=IncidentRepository(":memory:"), workflow=False))
    response = client.get("/ui")

    assert response.status_code == 200
    assert "agent tự chạy checklist khi có cảnh báo, không phải chatbot" in response.text
    assert "giống runbook có trạng thái" in response.text
    assert "giống các đầu nối có hợp đồng giới hạn" in response.text
    assert "bấm “Tải sự cố”" in response.text
    assert "demo-qshield-agent-local.ps1 -Decision Reject" in response.text
    assert "LangGraph" in response.text
    assert "MCP" in response.text
    assert "không chọn công cụ, không thay severity và không quyết định cô lập" in response.text
    assert "operator duyệt hành động" in response.text
    assert "renderAnalysis" in response.text
    assert "rca.ai_summary" in response.text
    assert "rca.ai_findings" in response.text
    assert "rca.ai_uncertainty" in response.text
    assert "textContent='Lời giải thích từ DeepSeek (chỉ tham khảo): '+rca.ai_summary" in response.text
    assert "innerHTML" not in response.text


def test_dashboard_exposes_safe_read_only_github_ci_lookup():
    client = TestClient(create_app(repository=IncidentRepository(":memory:"), workflow=False))
    response = client.get("/ui")

    assert response.status_code == 200
    assert "Xem CI theo commit SHA" in response.text
    assert "/api/ci/" in response.text
    assert "textContent" in response.text
    assert "innerHTML" not in response.text


def test_github_ci_route_requires_operator_auth_and_full_sha_and_is_read_only():
    class Workflow:
        def __init__(self):
            self.calls = []

        async def read_commit_ci(self, commit_sha):
            self.calls.append(commit_sha)
            return {
                "status": "ok", "provenance": "github_actions_api",
                "repository": "Tuananh165-art/QuantumShield", "commit_sha": commit_sha,
                "total_count": 1,
                "runs": [{
                    "name": "QuantumShield CI", "run_id": 7, "run_number": 7, "event": "push",
                    "status": "completed", "conclusion": "success",
                    "updated_at": "2026-12-25T10:00:00Z",
                    "url": "https://github.com/Tuananh165-art/QuantumShield/actions/runs/7",
                }],
            }

    worker = Workflow()
    repository = IncidentRepository(":memory:")
    client = TestClient(create_app(
        repository=repository, operator_token=OPERATOR_TOKEN, workflow=worker,
    ))
    commit = "a" * 40

    denied = client.get(f"/api/ci/{commit}")
    bad_sha = client.get(
        f"/api/ci/{'a' * 39}", headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
    )
    result = client.get(
        f"/api/ci/{commit}", headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
    )

    assert denied.status_code == 401
    assert bad_sha.status_code == 400
    assert result.status_code == 200
    assert result.json()["runs"][0]["conclusion"] == "success"
    assert worker.calls == [commit]
    assert repository.list() == []


def test_metrics_include_only_bounded_llm_source_labels():
    client = TestClient(create_app(repository=IncidentRepository(":memory:"), workflow=False))

    response = client.get("/metrics")

    assert response.status_code == 200
    for source in ("deterministic_local", "deepseek", "local_fallback"):
        assert f'quantumshield_llm_analyses_total{{source="{source}"}}' in response.text


def test_release_requires_operator_authentication_and_records_unverified_status():
    class Workflow:
        calls = []

        async def release(self, incident_id, actor):
            self.calls.append((incident_id, actor))
            return "RELEASED_UNVERIFIED"

    worker = Workflow()
    client = TestClient(create_app(
        repository=IncidentRepository(":memory:"), operator_token=OPERATOR_TOKEN, workflow=worker,
    ))
    path = "/api/incidents/incident-1/release"

    with client:
        denied = client.post(path)
        released = client.post(path, headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"})

    assert denied.status_code == 401
    assert worker.calls == [("incident-1", "configured-operator")]
    assert released.status_code == 200
    assert released.json() == {
        "incident_id": "incident-1", "action": "release_pod_isolation", "status": "RELEASED_UNVERIFIED",
    }


def test_release_returns_unavailable_without_runtime():
    client = TestClient(create_app(
        repository=IncidentRepository(":memory:"), operator_token=OPERATOR_TOKEN, workflow=False,
    ))

    with client:
        response = client.post(
            "/api/incidents/incident-1/release", headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
        )

    assert response.status_code == 503


def test_release_returns_service_unavailable_for_retryable_transport_failure():
    class Workflow:
        async def release(self, incident_id, actor):
            raise TimeoutError("MCP request timed out")

    client = TestClient(create_app(
        repository=IncidentRepository(":memory:"), operator_token=OPERATOR_TOKEN, workflow=Workflow(),
    ))

    with client:
        response = client.post(
            "/api/incidents/incident-1/release", headers={"Authorization": f"Bearer {OPERATOR_TOKEN}"},
        )

    assert response.status_code == 503
    assert response.json()["detail"] == "release workflow is temporarily unavailable"
