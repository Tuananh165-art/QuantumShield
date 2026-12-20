import base64
import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

import pytest
from pydantic import ValidationError

from qshield.evidence import EvidenceSigner, InMemoryWormAdapter, capture_and_sign
from qshield.readiness import CBOM, ReadinessManifest, ReadinessTrust, SYSTEM_CBOM_PROFILE, readiness_metrics
from qshield.strict_json import loads_unique

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from security.image_evidence import build_evidence, build_system_cbom
from scripts.issue_readiness_report import _utc_epoch, issue_readiness_files


def _probe_report():
    observed_at = datetime.now(timezone.utc).isoformat()
    repo_root = Path(__file__).resolve().parents[3]
    def sha256(relative_path):
        return hashlib.sha256((repo_root / relative_path).read_bytes()).hexdigest()
    return {
        "schema": "quantumshield.pqc-deployment-evidence.v2",
        "scope": "local_deployment_operator_attestation",
        "status": "PASS",
        "source": "local_kubernetes_operator_probe",
        "context": "kind-quantumshield",
        "cluster_incarnation_uid": "00000000-0000-4000-8000-000000000001",
        "namespace": "pqc-edge",
        "deployment": "qshield-pqc-nginx",
        "service": "qshield-pqc-nginx",
        "pod_name": "qshield-pqc-nginx-abc123",
        "pod_uid": "00000000-0000-4000-8000-000000000002",
        "pod_ip": "10.244.0.10",
        "deployment_uid": "00000000-0000-4000-8000-000000000003",
        "deployment_generation": 1,
        "deployment_template_sha256": "a" * 64,
        "replica_set_uid": "00000000-0000-4000-8000-000000000004",
        "pod_template_hash": "abc123",
        "image_id": "containerd://sha256:" + "b" * 64,
        "image_digest": "sha256:" + "b" * 64,
        "service_uid": "00000000-0000-4000-8000-000000000005",
        "service_cluster_ip": "10.96.0.10",
        "endpoint_slice_uid": "00000000-0000-4000-8000-000000000006",
        "endpoint_pod_uid": "00000000-0000-4000-8000-000000000002",
        "runtime_deployment_verified": True,
        "operator_attestation": True,
        "handshake": {
            "schema": "quantumshield.pqc-handshake-evidence.v2",
            "scope": "loopback_handshake_unbound",
            "status": "PASS",
            "protocol": "TLSv1.3",
            "hostname": "localhost",
            "certificate_chain_verified": True,
            "certificate_sha256": "c" * 64,
            "hybrid_group": "X25519MLKEM768",
            "hybrid_output_sha256": "d" * 64,
            "classical_group": "X25519",
            "classical_only_rejected": True,
            "classical_output_sha256": "e" * 64,
            "client_image_id": None,
            "observed_at_utc": observed_at,
        },
        "probe_script_sha256": sha256("scripts/probe-pqc-handshake.ps1"),
        "deployment_wrapper_sha256": sha256("scripts/probe-pqc-deployment.ps1"),
        "workload_manifest_sha256": sha256("kustomize/components/pqc-nginx/workload.yaml"),
        "tls_client_image_id": None,
        "observed_at_utc": observed_at,
    }


def _system_cbom():
    entries = [
        {"component": "cloudflare/cloudflared", "version": None, "primitive": "QUIC post-quantum tunnel",
         "hop": "Cloudflare tunnel", "source": "config", "status": "source_reference",
         "confidence": "static", "weight": 0.20, "verified": 0.0},
        {"component": "nginx-pqc-gateway", "version": None, "primitive": "X25519MLKEM768",
         "hop": "NGINX origin TLS", "source": "config", "status": "source_reference",
         "confidence": "static", "weight": 0.20, "verified": 0.0},
        {"component": "istio-ambient", "version": None, "primitive": "PQC HBONE policy",
         "hop": "Istio Ambient HBONE", "source": "config", "status": "source_reference",
         "confidence": "static", "weight": 0.40, "verified": 0.0},
    ]
    for name in ("checkoutservice", "frontend", "productcatalogservice", "shippingservice"):
        entries.append({"component": name, "version": None, "primitive": "application crypto inventory",
                        "hop": f"Go service: {name}", "source": "source", "status": "unknown",
                        "confidence": "unknown", "weight": 0.025, "verified": 0.0})
    entries.append({"component": "cryptography", "version": "50.0.2", "primitive": "ML-DSA-65",
                     "hop": "forensic manifest", "source": "source", "status": "source_reference",
                     "confidence": "static", "weight": 0.10, "verified": 0.0})
    return {"image_sha256": "2" * 64, "scope": "quantumshield-system", "entries": entries,
            "verified_score": 0.0, "coverage": 90.0, "runtime_coverage": 0.0}


def test_cbom_accepts_ci_bound_go_image_metadata_without_runtime_credit():
    cbom = _system_cbom()
    cbom["go_image_inventory_sha256"] = "f" * 64
    for index, entry in enumerate(cbom["entries"]):
        if entry["hop"].startswith("Go service:"):
            service = entry["hop"].split(": ", maxsplit=1)[1]
            entry.update(source=f"src/{service}/go.mod", status="source_reference", confidence="static",
                         image_sha256=str(index + 1) * 64, sbom_sha256=str(index + 2) * 64)
    cbom["coverage"] = 100.0
    parsed = CBOM.model_validate(cbom)

    assert parsed.coverage == 100.0
    assert parsed.verified_score == 0.0
    assert parsed.runtime_coverage == 0.0


def test_generated_ci_system_cbom_matches_readiness_consumer_schema():
    root = Path(__file__).resolve().parents[3]
    services = ("checkoutservice", "frontend", "productcatalogservice", "shippingservice")
    repository, revision = "example/quantumshield", "b" * 40
    go_sboms = {service: b'{"bomFormat":"CycloneDX","components":[]}' for service in services}
    images = [{"service": service, "digest": {"sha256": str(index) * 64},
               "sbom": {"sha256": hashlib.sha256(go_sboms[service]).hexdigest()}}
              for index, service in enumerate(services, 1)]
    go_inventory = json.dumps({"schema": "quantumshield.go-image-inventory.v2",
                               "source": {"repository": repository, "revision": revision},
                               "images": images}).encode()
    signer_sbom = b'{"bomFormat":"CycloneDX","components":[{"name":"cryptography","version":"50.0.2"}]}'
    signer_cbom, statement = build_evidence(
        "a" * 64, signer_sbom, root / "src/ai-agent-orchestrator", repository, revision,
        go_inventory, go_sboms,
    )
    system_bytes = build_system_cbom(
        "a" * 64, root, signer_cbom, go_inventory, go_sboms, repository, revision,
    )

    parsed = CBOM.model_validate(json.loads(system_bytes))

    assert parsed.verified_score == 0.0
    assert parsed.coverage == 80.0
    assert parsed.runtime_coverage == 0.0
    assert json.loads(statement)["predicate"]["sha256"]["go-images.json"] == hashlib.sha256(go_inventory).hexdigest()


def test_cbom_rejects_go_image_metadata_on_non_go_slot():
    cbom = _system_cbom()
    cbom["entries"][0]["image_sha256"] = "f" * 64
    with pytest.raises(ValidationError):
        CBOM.model_validate(cbom)


def test_cbom_rejects_incomplete_go_inventory_binding():
    cbom = _system_cbom()
    cbom["go_image_inventory_sha256"] = "f" * 64
    for entry in cbom["entries"]:
        if entry["hop"].startswith("Go service:"):
            service = entry["hop"].split(": ", maxsplit=1)[1]
            entry.update(source=f"src/{service}/go.mod", status="source_reference", confidence="static",
                         image_sha256="a" * 64, sbom_sha256="b" * 64)
    cbom["entries"][3].pop("image_sha256")

    with pytest.raises(ValidationError):
        CBOM.model_validate(cbom)


def _cloudflare_probe_report():
    observed_at = datetime.now(timezone.utc).isoformat()
    repo_root = Path(__file__).resolve().parents[3]
    def sha256(relative_path):
        return hashlib.sha256((repo_root / relative_path).read_bytes()).hexdigest()
    manifest = (repo_root / "kustomize/components/cloudflared/cloudflared.yaml").read_text(encoding="utf-8")
    image_digest = re.search(r"cloudflare/cloudflared:[^\s@]+@(sha256:[0-9a-f]{64})", manifest).group(1)
    return {
        "schema": "quantumshield.cloudflare-pqc-deployment-evidence.v1",
        "scope": "local_deployment_operator_attestation", "status": "PASS",
        "source": "local_kubernetes_operator_probe", "context": "kind-quantumshield",
        "cluster_incarnation_uid": "00000000-0000-4000-8000-000000000001",
        "namespace": "boutique", "deployment": "cloudflared", "pod_name": "cloudflared-abc123",
        "pod_uid": "00000000-0000-4000-8000-000000000002", "pod_ip": "10.244.0.11",
        "deployment_uid": "00000000-0000-4000-8000-000000000003", "deployment_generation": 2,
        "deployment_template_sha256": "a" * 64,
        "replica_set_uid": "00000000-0000-4000-8000-000000000004", "pod_template_hash": "abc123",
        "image_id": "containerd://" + image_digest, "image_digest": image_digest,
        "image_reference_digest": image_digest,
        "command_sha256": "c" * 64, "ready_http_status": 200, "strict_post_quantum": True,
        "transport": "quic", "runtime_deployment_verified": True, "operator_attestation": True,
        "probe_script_sha256": sha256("scripts/probe-cloudflare-pqc.ps1"),
        "workload_manifest_sha256": sha256("kustomize/components/cloudflared/cloudflared.yaml"),
        "observed_at_utc": observed_at,
    }


def test_issuer_parses_powershell_utc_timestamp_precision():
    assert _utc_epoch("2026-12-12T12:34:56.1234567+00:00") > 0


def test_readiness_manifest_accepts_forensic_signer_proof_slot():
    manifest = ReadinessManifest.model_validate({
        "schema_version": "quantumshield.readiness-report.v1",
        "deployment_id": "1" * 64,
        "observed_at_epoch_s": 1,
        "signer_key_id": "2" * 24,
        "slots": {
            "forensic manifest": {
                "kind": "mldsa_forensic_signer_v1",
                "subject_sha256": "3" * 64,
                "receipt_sha256": "4" * 64,
            },
        },
    })
    assert manifest.slots["forensic manifest"].kind == "mldsa_forensic_signer_v1"
    trust = ReadinessTrust.model_validate({
        "schema_version": "quantumshield.readiness-trust.v1",
        "deployment_id": "1" * 64,
        "approved_report_sha256": "5" * 64,
        "max_age_seconds": 3600,
        "expected_subjects": {"forensic manifest": "3" * 64},
        "keyring": {"algorithm": "ML-DSA-65", "keys": {"2" * 24: "public-key"}},
    })
    assert trust.expected_subjects == {"forensic manifest": "3" * 64}
    assert SYSTEM_CBOM_PROFILE["forensic manifest"][2] == 0.10


@pytest.mark.parametrize("slot", ["Istio Ambient HBONE", "Go service: frontend"])
def test_readiness_rejects_slots_without_runtime_verifiers(slot):
    with pytest.raises(ValidationError, match="unsupported proof slot"):
        ReadinessManifest.model_validate({
            "schema_version": "quantumshield.readiness-report.v1",
            "deployment_id": "1" * 64,
            "observed_at_epoch_s": 1,
            "signer_key_id": "2" * 24,
            "slots": {
                slot: {
                    "kind": "pqc_nginx_deployment_tls_v1",
                    "subject_sha256": "3" * 64,
                    "receipt_sha256": "4" * 64,
                },
            },
        })


def test_issuer_requires_forensics_receipt_and_keyring_as_a_pair():
    with pytest.raises(ValueError, match="must be supplied together"):
        issue_readiness_files(
            Path("missing-probe.json"), Path("missing-seed.bin"),
            Path("report.json"), Path("trust.json"),
            forensics_receipt_path=Path("receipt.json"),
        )


def test_issuer_verifies_forensics_receipt_with_independent_keyring_and_grants_dfir_slot(tmp_path):
    now = datetime.now(timezone.utc)
    forensic_signer = EvidenceSigner.from_seed(b"f" * 32)
    worm = InMemoryWormAdapter()
    signed_receipt = capture_and_sign(
        target={
            "cluster": "kind-quantumshield",
            "namespace": "boutique",
            "name": "pause-forensic-canary",
            "uid": "00000000-0000-4000-8000-000000000010",
            "resource_version": "12345",
        },
        archive=b"bounded synthetic forensic archive",
        signer=forensic_signer,
        store=worm,
        retain_until=(now + timedelta(days=30)).isoformat(),
        now=now.isoformat(),
        items=[{"name": "pod.json", "source": "local_fixture", "size": 2,
                "truncated": False, "status": "collected", "sha256": "a" * 64}],
    )
    receipt_path = tmp_path / "forensics-receipt.json"
    receipt_path.write_text(json.dumps({
        "status": "EVIDENCE_VERIFIED",
        "version_id": signed_receipt.version_id,
        "archive_sha256": signed_receipt.archive_sha256,
        "object_key": signed_receipt.object_key,
        "manifest": signed_receipt.manifest,
        "signature": signed_receipt.signature,
        "provenance": signed_receipt.provenance,
    }), encoding="utf-8")
    keyring_path = tmp_path / "forensics-public-keyring.json"
    keyring_path.write_text(json.dumps({
        "algorithm": "ML-DSA-65",
        "keys": {forensic_signer.key_id: base64.b64encode(forensic_signer.public_key_bytes).decode("ascii")},
    }), encoding="utf-8")

    probe_path = tmp_path / "probe.json"
    probe_path.write_text(json.dumps(_probe_report()), encoding="utf-8")
    readiness_seed = tmp_path / "readiness-seed.bin"
    readiness_seed.write_bytes(b"r" * 32)
    report_path = tmp_path / "readiness-report.json"
    trust_path = tmp_path / "readiness-trust.json"
    cbom_path = tmp_path / "cbom.json"
    cbom_path.write_text(json.dumps(_system_cbom()), encoding="utf-8")

    issue_readiness_files(
        probe_path, readiness_seed, report_path, trust_path,
        forensics_receipt_path=receipt_path, forensics_keyring_path=keyring_path,
    )

    report = loads_unique(report_path.read_bytes())
    trust = loads_unique(trust_path.read_bytes())
    assert set(report["manifest"]["slots"]) == {"NGINX origin TLS", "forensic manifest"}
    assert "forensic manifest" in trust["expected_subjects"]
    assert readiness_metrics(cbom_path, report_path, trust_path)[1:] == (30.0, 90.0, 30.0)


def test_issuer_creates_a_pinned_signature_which_grants_only_nginx_weight(tmp_path):
    probe_path = tmp_path / "probe.json"
    probe_path.write_text(json.dumps(_probe_report()), encoding="utf-8")
    seed_path = tmp_path / "readiness-seed.bin"
    seed_path.write_bytes(b"s" * 32)
    cbom_path = tmp_path / "cbom.json"
    cbom_path.write_text(json.dumps(_system_cbom()), encoding="utf-8")
    report_path = tmp_path / "readiness-report.json"
    trust_path = tmp_path / "readiness-trust.json"

    issue_readiness_files(probe_path, seed_path, report_path, trust_path)

    report = loads_unique(report_path.read_bytes())
    trust = loads_unique(trust_path.read_bytes())
    assert report["manifest"]["slots"] == {
        "NGINX origin TLS": {
            "kind": "pqc_nginx_deployment_tls_v1",
            "subject_sha256": trust["expected_subjects"]["NGINX origin TLS"],
            "receipt_sha256": hashlib.sha256(probe_path.read_bytes()).hexdigest(),
        },
    }
    assert trust["approved_report_sha256"] == hashlib.sha256(report_path.read_bytes()).hexdigest()
    assert readiness_metrics(cbom_path, report_path, trust_path)[1:] == (20.0, 90.0, 20.0)


def test_issuer_pins_live_cloudflare_strict_pq_tunnel_and_grants_its_weight(tmp_path):
    probe_path = tmp_path / "nginx.json"
    probe_path.write_text(json.dumps(_probe_report()), encoding="utf-8")
    cloudflare_path = tmp_path / "cloudflare.json"
    cloudflare_path.write_text(json.dumps(_cloudflare_probe_report()), encoding="utf-8")
    seed_path = tmp_path / "readiness-seed.bin"
    seed_path.write_bytes(b"s" * 32)
    cbom_path = tmp_path / "cbom.json"
    cbom_path.write_text(json.dumps(_system_cbom()), encoding="utf-8")
    report_path = tmp_path / "readiness-report.json"
    trust_path = tmp_path / "readiness-trust.json"

    issue_readiness_files(probe_path, seed_path, report_path, trust_path, cloudflare_report_path=cloudflare_path)

    report = loads_unique(report_path.read_bytes())
    trust = loads_unique(trust_path.read_bytes())
    assert report["manifest"]["slots"]["Cloudflare tunnel"]["kind"] == "cloudflare_pqc_tunnel_v1"
    assert report["manifest"]["slots"]["Cloudflare tunnel"]["receipt_sha256"] == hashlib.sha256(cloudflare_path.read_bytes()).hexdigest()
    assert "Cloudflare tunnel" in trust["expected_subjects"]
    assert readiness_metrics(cbom_path, report_path, trust_path)[1:] == (40.0, 90.0, 40.0)


@pytest.mark.parametrize("field,value", [
    ("ready_http_status", 503), ("strict_post_quantum", False), ("transport", "http2"),
])
def test_issuer_rejects_cloudflare_report_without_strict_live_pq_readiness(tmp_path, field, value):
    probe_path = tmp_path / "nginx.json"
    probe_path.write_text(json.dumps(_probe_report()), encoding="utf-8")
    cloudflare = _cloudflare_probe_report()
    cloudflare[field] = value
    cloudflare_path = tmp_path / "cloudflare.json"
    cloudflare_path.write_text(json.dumps(cloudflare), encoding="utf-8")
    seed_path = tmp_path / "readiness-seed.bin"
    seed_path.write_bytes(b"s" * 32)
    with pytest.raises(ValueError, match="strict-PQ deployment"):
        issue_readiness_files(probe_path, seed_path, tmp_path / "report.json", tmp_path / "trust.json",
                              cloudflare_report_path=cloudflare_path)


def test_issuer_rejects_cloudflare_proof_from_another_cluster_incarnation(tmp_path):
    probe_path = tmp_path / "nginx.json"
    probe_path.write_text(json.dumps(_probe_report()), encoding="utf-8")
    cloudflare = _cloudflare_probe_report()
    cloudflare["cluster_incarnation_uid"] = "00000000-0000-4000-8000-000000000099"
    cloudflare_path = tmp_path / "cloudflare.json"
    cloudflare_path.write_text(json.dumps(cloudflare), encoding="utf-8")
    seed_path = tmp_path / "readiness-seed.bin"
    seed_path.write_bytes(b"s" * 32)
    with pytest.raises(ValueError, match="same cluster incarnation"):
        issue_readiness_files(probe_path, seed_path, tmp_path / "report.json", tmp_path / "trust.json",
                              cloudflare_report_path=cloudflare_path)


def test_issuer_rejects_cloudflare_image_reference_outside_reviewed_manifest_pin(tmp_path):
    probe_path = tmp_path / "nginx.json"
    probe_path.write_text(json.dumps(_probe_report()), encoding="utf-8")
    cloudflare = _cloudflare_probe_report()
    cloudflare["image_reference_digest"] = "sha256:" + "f" * 64
    cloudflare_path = tmp_path / "cloudflare.json"
    cloudflare_path.write_text(json.dumps(cloudflare), encoding="utf-8")
    seed_path = tmp_path / "readiness-seed.bin"
    seed_path.write_bytes(b"s" * 32)
    with pytest.raises(ValueError, match="reference digest"):
        issue_readiness_files(probe_path, seed_path, tmp_path / "report.json", tmp_path / "trust.json",
                              cloudflare_report_path=cloudflare_path)


def test_issuer_pins_cached_container_tls_client_identity(tmp_path):
    seed_path = tmp_path / "readiness-seed.bin"
    seed_path.write_bytes(b"s" * 32)
    trust_subjects = []
    for suffix, client_image_id in (("host", None), ("container", "sha256:" + "f" * 64)):
        probe = _probe_report()
        probe["tls_client_image_id"] = client_image_id
        probe["handshake"]["client_image_id"] = client_image_id
        probe_path = tmp_path / f"probe-{suffix}.json"
        probe_path.write_text(json.dumps(probe), encoding="utf-8")
        report_path = tmp_path / f"readiness-{suffix}.json"
        trust_path = tmp_path / f"trust-{suffix}.json"
        issue_readiness_files(probe_path, seed_path, report_path, trust_path)
        trust_subjects.append(loads_unique(trust_path.read_bytes())["expected_subjects"]["NGINX origin TLS"])
    assert trust_subjects[0] != trust_subjects[1]


def test_issuer_rejects_unpinned_container_tls_client_identity(tmp_path):
    probe = _probe_report()
    probe["tls_client_image_id"] = "quantumshield/pqc-nginx:latest"
    probe["handshake"]["client_image_id"] = probe["tls_client_image_id"]
    probe_path = tmp_path / "probe.json"
    probe_path.write_text(json.dumps(probe), encoding="utf-8")
    seed_path = tmp_path / "readiness-seed.bin"
    seed_path.write_bytes(b"s" * 32)
    with pytest.raises(ValueError, match="expected stable NGINX deployment"):
        issue_readiness_files(probe_path, seed_path, tmp_path / "report.json", tmp_path / "trust.json")


def test_mismatched_subject_in_one_slot_fails_closed_for_the_signed_report(tmp_path):
    probe_path = tmp_path / "probe.json"
    probe_path.write_text(json.dumps(_probe_report()), encoding="utf-8")
    seed = b"s" * 32
    seed_path = tmp_path / "readiness-seed.bin"
    seed_path.write_bytes(seed)
    report_path = tmp_path / "readiness-report.json"
    trust_path = tmp_path / "readiness-trust.json"
    cbom_path = tmp_path / "cbom.json"
    cbom_path.write_text(json.dumps(_system_cbom()), encoding="utf-8")

    issue_readiness_files(probe_path, seed_path, report_path, trust_path)

    report = loads_unique(report_path.read_bytes())
    trust = loads_unique(trust_path.read_bytes())
    forensics_subject = "3" * 64
    report["manifest"]["slots"]["forensic manifest"] = {
        "kind": "mldsa_forensic_signer_v1",
        "subject_sha256": forensics_subject,
        "receipt_sha256": "4" * 64,
    }
    signer = EvidenceSigner.from_seed(seed)
    report["signature"] = signer.sign(report["manifest"])
    report_bytes = (json.dumps(report, sort_keys=True, separators=(",", ":")) + "\n").encode()
    trust["approved_report_sha256"] = hashlib.sha256(report_bytes).hexdigest()
    trust["expected_subjects"]["forensic manifest"] = forensics_subject
    report_path.write_bytes(report_bytes)
    trust_path.write_text(json.dumps(trust), encoding="utf-8")

    assert readiness_metrics(cbom_path, report_path, trust_path)[1:] == (30.0, 90.0, 30.0)

    trust["expected_subjects"]["forensic manifest"] = "5" * 64
    trust_path.write_text(json.dumps(trust), encoding="utf-8")
    assert readiness_metrics(cbom_path, report_path, trust_path)[1:] == (0.0, 90.0, 0.0)


def test_issuer_rejects_a_probe_without_classical_negative_handshake(tmp_path):
    report = _probe_report()
    report["handshake"]["classical_only_rejected"] = False
    probe_path = tmp_path / "probe.json"
    probe_path.write_text(json.dumps(report), encoding="utf-8")
    seed_path = tmp_path / "readiness-seed.bin"
    seed_path.write_bytes(b"s" * 32)

    with pytest.raises(ValueError, match="handshake evidence"):
        issue_readiness_files(probe_path, seed_path, tmp_path / "report.json", tmp_path / "trust.json")


def test_issuer_rejects_old_handshake_even_when_wrapper_timestamp_is_fresh(tmp_path):
    report = _probe_report()
    old_handshake = datetime.now(timezone.utc) - timedelta(days=365)
    report["handshake"]["observed_at_utc"] = old_handshake.isoformat()
    probe_path = tmp_path / "probe.json"
    probe_path.write_text(json.dumps(report), encoding="utf-8")
    seed_path = tmp_path / "readiness-seed.bin"
    seed_path.write_bytes(b"s" * 32)

    with pytest.raises(ValueError, match="handshake evidence is stale"):
        issue_readiness_files(probe_path, seed_path, tmp_path / "report.json", tmp_path / "trust.json")


@pytest.mark.parametrize("field,value", [
    ("pod_name", None),
    ("pod_ip", "not-an-ip"),
    ("deployment_generation", None),
    ("replica_set_uid", None),
    ("service_cluster_ip", None),
])
def test_issuer_rejects_incomplete_deployment_identity(tmp_path, field, value):
    report = _probe_report()
    report[field] = value
    probe_path = tmp_path / "probe.json"
    probe_path.write_text(json.dumps(report), encoding="utf-8")
    seed_path = tmp_path / "readiness-seed.bin"
    seed_path.write_bytes(b"s" * 32)

    with pytest.raises(ValueError, match="stable NGINX deployment"):
        issue_readiness_files(probe_path, seed_path, tmp_path / "report.json", tmp_path / "trust.json")


def test_signed_readiness_manifest_is_not_reusable_for_another_deployment(tmp_path):
    probe_path = tmp_path / "probe.json"
    probe_path.write_text(json.dumps(_probe_report()), encoding="utf-8")
    seed_path = tmp_path / "readiness-seed.bin"
    seed_path.write_bytes(b"s" * 32)
    report_path = tmp_path / "readiness-report.json"
    trust_path = tmp_path / "readiness-trust.json"
    cbom_path = tmp_path / "cbom.json"
    cbom_path.write_text(json.dumps(_system_cbom()), encoding="utf-8")
    issue_readiness_files(probe_path, seed_path, report_path, trust_path)
    trust = loads_unique(trust_path.read_bytes())
    trust["deployment_id"] = "4" * 64
    trust_path.write_text(json.dumps(trust), encoding="utf-8")

    assert readiness_metrics(cbom_path, report_path, trust_path)[1:] == (0.0, 90.0, 0.0)
