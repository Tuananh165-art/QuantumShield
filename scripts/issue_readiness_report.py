"""Sign an explicitly reviewed local NGINX deployment probe for readiness ingestion."""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src/ai-agent-orchestrator"))

from qshield.evidence import (  # noqa: E402
    EvidenceSigner, canonical_json, is_verified_receipt_for_target,
    load_evidence_public_keyring, verify_evidence_with_keyring,
)
from qshield.contracts import PodTarget  # noqa: E402
from qshield.strict_json import loads_unique  # noqa: E402

MAX_REPORT_BYTES = 65_536
MAX_SEED_BYTES = 32
MAX_AGE_SECONDS = 3_600
MAX_HANDSHAKE_AGE_SECONDS = 300
MAX_FORENSICS_RECEIPT_BYTES = 65_536
HEX_256 = re.compile(r"^[0-9a-f]{64}$")
IMAGE_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
IMAGE_ID = re.compile(r"^sha256:[0-9a-f]{64}$")
KUBERNETES_UID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


def _is_ipv4(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return ipaddress.ip_address(value).version == 4
    except ValueError:
        return False


def _utc_epoch(value: object) -> int:
    if not isinstance(value, str):
        raise ValueError("probe report timestamp is missing")
    match = re.fullmatch(
        r"(?P<whole>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})"
        r"(?:\.(?P<fraction>\d{1,7}))?(?:Z|\+00:00)",
        value,
    )
    if not match:
        raise ValueError("probe report timestamp must use UTC")
    fraction = match.group("fraction")
    normalized = match.group("whole")
    if fraction:
        normalized += "." + fraction[:6].ljust(6, "0")
    try:
        parsed = datetime.fromisoformat(normalized + "+00:00")
    except ValueError as exc:
        raise ValueError("probe report timestamp is invalid") from exc
    return int(parsed.timestamp())


def _read_report(path: Path) -> tuple[bytes, dict[str, object]]:
    if path.is_symlink() or not path.is_file():
        raise ValueError("probe report must be a regular non-symlink file")
    with path.open("rb") as source:
        raw = source.read(MAX_REPORT_BYTES + 1)
    if not raw or len(raw) > MAX_REPORT_BYTES:
        raise ValueError("probe report is empty or exceeds the size limit")
    report = loads_unique(raw)
    if not isinstance(report, dict):
        raise ValueError("probe report must be an object")
    expected_fields = {
        "schema", "scope", "status", "source", "context", "cluster_incarnation_uid", "namespace", "deployment", "service",
        "pod_name", "pod_uid", "pod_ip", "deployment_uid", "deployment_generation",
        "deployment_template_sha256", "replica_set_uid", "pod_template_hash", "image_id", "image_digest",
        "service_uid", "service_cluster_ip", "endpoint_slice_uid", "endpoint_pod_uid",
        "runtime_deployment_verified", "operator_attestation", "handshake", "probe_script_sha256",
        "deployment_wrapper_sha256", "workload_manifest_sha256", "tls_client_image_id", "observed_at_utc",
    }
    if set(report) != expected_fields:
        raise ValueError("probe report fields do not match the deployment evidence contract")
    if (
        report["schema"] != "quantumshield.pqc-deployment-evidence.v2"
        or report["scope"] != "local_deployment_operator_attestation"
        or report["status"] != "PASS"
        or report["source"] != "local_kubernetes_operator_probe"
        or report["runtime_deployment_verified"] is not True
        or report["operator_attestation"] is not True
        or report["context"] != "kind-quantumshield"
        or not isinstance(report["cluster_incarnation_uid"], str)
        or not KUBERNETES_UID.fullmatch(report["cluster_incarnation_uid"])
        or report["namespace"] != "pqc-edge"
        or report["deployment"] != "qshield-pqc-nginx"
        or report["service"] != "qshield-pqc-nginx"
        or not isinstance(report["pod_name"], str) or not report["pod_name"] or len(report["pod_name"]) > 253
        or not isinstance(report["pod_uid"], str) or not KUBERNETES_UID.fullmatch(report["pod_uid"])
        or not _is_ipv4(report["pod_ip"])
        or report["endpoint_pod_uid"] != report["pod_uid"]
        or not isinstance(report["deployment_uid"], str) or not KUBERNETES_UID.fullmatch(report["deployment_uid"])
        or not isinstance(report["deployment_generation"], int)
        or isinstance(report["deployment_generation"], bool) or report["deployment_generation"] < 1
        or not isinstance(report["replica_set_uid"], str) or not KUBERNETES_UID.fullmatch(report["replica_set_uid"])
        or not isinstance(report["pod_template_hash"], str) or not report["pod_template_hash"]
        or not isinstance(report["service_uid"], str) or not KUBERNETES_UID.fullmatch(report["service_uid"])
        or not _is_ipv4(report["service_cluster_ip"])
        or not isinstance(report["endpoint_slice_uid"], str)
        or not KUBERNETES_UID.fullmatch(report["endpoint_slice_uid"])
        or not isinstance(report["deployment_template_sha256"], str)
        or not HEX_256.fullmatch(report["deployment_template_sha256"])
        or not isinstance(report["image_digest"], str) or not IMAGE_DIGEST.fullmatch(report["image_digest"])
        or not isinstance(report["image_id"], str) or not report["image_id"].endswith(report["image_digest"])
        or (report["tls_client_image_id"] is not None and
            (not isinstance(report["tls_client_image_id"], str) or not IMAGE_ID.fullmatch(report["tls_client_image_id"])))
    ):
        raise ValueError("probe report does not attest the expected stable NGINX deployment")
    handshake = report["handshake"]
    expected_handshake_fields = {
        "schema", "scope", "status", "protocol", "hostname", "certificate_chain_verified",
        "certificate_sha256", "hybrid_group", "hybrid_output_sha256", "classical_group",
        "classical_only_rejected", "classical_output_sha256", "client_image_id", "observed_at_utc",
    }
    if not isinstance(handshake, dict) or set(handshake) != expected_handshake_fields or (
        handshake.get("schema") != "quantumshield.pqc-handshake-evidence.v2"
        or handshake.get("scope") != "loopback_handshake_unbound"
        or handshake.get("status") != "PASS"
        or handshake.get("protocol") != "TLSv1.3"
        or handshake.get("hostname") != "localhost"
        or handshake.get("certificate_chain_verified") is not True
        or handshake.get("hybrid_group") != "X25519MLKEM768"
        or handshake.get("classical_group") != "X25519"
        or handshake.get("classical_only_rejected") is not True
        or handshake.get("client_image_id") != report["tls_client_image_id"]
        or any(not isinstance(handshake.get(field), str) or not HEX_256.fullmatch(handshake[field])
               for field in ("certificate_sha256", "hybrid_output_sha256", "classical_output_sha256"))
    ):
        raise ValueError("probe report lacks verified hybrid and classical-negative handshake evidence")
    source_files = {
        "probe_script_sha256": ROOT / "scripts/probe-pqc-handshake.ps1",
        "deployment_wrapper_sha256": ROOT / "scripts/probe-pqc-deployment.ps1",
        "workload_manifest_sha256": ROOT / "kustomize/components/pqc-nginx/workload.yaml",
    }
    for field, path in source_files.items():
        if not isinstance(report[field], str) or not HEX_256.fullmatch(report[field]):
            raise ValueError("probe report source digest is invalid")
        if path.is_symlink() or not path.is_file():
            raise ValueError("readiness source file is missing or redirected")
        source_hash = hashlib.sha256(path.read_bytes()).hexdigest()
        if report[field] != source_hash:
            raise ValueError("probe report source digest does not match the reviewed repository")
    observed = _utc_epoch(report["observed_at_utc"])
    handshake_observed = _utc_epoch(handshake["observed_at_utc"])
    now = int(datetime.now(timezone.utc).timestamp())
    if observed > now or now - observed > MAX_AGE_SECONDS:
        raise ValueError("probe report is not current")
    if handshake_observed > observed or observed - handshake_observed > MAX_HANDSHAKE_AGE_SECONDS:
        raise ValueError("handshake evidence is stale or outside the deployment probe window")
    return raw, report


def _read_cloudflare_report(path: Path) -> tuple[bytes, str, dict[str, object]]:
    if path.is_symlink() or not path.is_file():
        raise ValueError("Cloudflare probe report must be a regular non-symlink file")
    with path.open("rb") as source:
        raw = source.read(MAX_REPORT_BYTES + 1)
    if not raw or len(raw) > MAX_REPORT_BYTES:
        raise ValueError("Cloudflare probe report is empty or exceeds the size limit")
    report = loads_unique(raw)
    fields = {
        "schema", "scope", "status", "source", "context", "cluster_incarnation_uid", "namespace",
        "deployment", "pod_name", "pod_uid", "pod_ip", "deployment_uid", "deployment_generation",
        "deployment_template_sha256", "replica_set_uid", "pod_template_hash", "image_id", "image_digest",
        "image_reference_digest",
        "command_sha256", "ready_http_status", "strict_post_quantum", "transport",
        "runtime_deployment_verified", "operator_attestation", "probe_script_sha256",
        "workload_manifest_sha256", "observed_at_utc",
    }
    if not isinstance(report, dict) or set(report) != fields or (
        report.get("schema") != "quantumshield.cloudflare-pqc-deployment-evidence.v1"
        or report.get("scope") != "local_deployment_operator_attestation"
        or report.get("status") != "PASS"
        or report.get("source") != "local_kubernetes_operator_probe"
        or report.get("context") != "kind-quantumshield"
        or report.get("namespace") != "boutique"
        or report.get("deployment") != "cloudflared"
        or report.get("ready_http_status") != 200
        or report.get("strict_post_quantum") is not True
        or report.get("transport") != "quic"
        or report.get("runtime_deployment_verified") is not True
        or report.get("operator_attestation") is not True
        or not isinstance(report.get("cluster_incarnation_uid"), str)
        or not KUBERNETES_UID.fullmatch(report["cluster_incarnation_uid"])
        or not isinstance(report.get("pod_uid"), str) or not KUBERNETES_UID.fullmatch(report["pod_uid"])
        or not isinstance(report.get("deployment_uid"), str) or not KUBERNETES_UID.fullmatch(report["deployment_uid"])
        or not isinstance(report.get("replica_set_uid"), str) or not KUBERNETES_UID.fullmatch(report["replica_set_uid"])
        or not isinstance(report.get("pod_name"), str) or not report["pod_name"] or len(report["pod_name"]) > 253
        or not isinstance(report.get("pod_template_hash"), str) or not report["pod_template_hash"]
        or not _is_ipv4(report.get("pod_ip"))
        or not isinstance(report.get("deployment_generation"), int)
        or isinstance(report.get("deployment_generation"), bool) or report["deployment_generation"] < 1
        or not isinstance(report.get("image_digest"), str) or not IMAGE_DIGEST.fullmatch(report["image_digest"])
        or not isinstance(report.get("image_reference_digest"), str)
        or not IMAGE_DIGEST.fullmatch(report["image_reference_digest"])
        or not isinstance(report.get("image_id"), str) or not report["image_id"].endswith(report["image_digest"])
        or any(not isinstance(report.get(field), str) or not HEX_256.fullmatch(report[field])
               for field in ("deployment_template_sha256", "command_sha256", "probe_script_sha256",
                             "workload_manifest_sha256"))
    ):
        raise ValueError("Cloudflare probe report does not attest the expected strict-PQ deployment")
    for field, source_path in {
        "probe_script_sha256": ROOT / "scripts/probe-cloudflare-pqc.ps1",
        "workload_manifest_sha256": ROOT / "kustomize/components/cloudflared/cloudflared.yaml",
    }.items():
        if source_path.is_symlink() or not source_path.is_file():
            raise ValueError("Cloudflare readiness source file is missing or redirected")
        if report[field] != hashlib.sha256(source_path.read_bytes()).hexdigest():
            raise ValueError("Cloudflare probe source digest does not match the reviewed repository")
    cloudflare_manifest = (ROOT / "kustomize/components/cloudflared/cloudflared.yaml").read_text(encoding="utf-8")
    image_pin = re.search(r"(?m)^\s+image:\s+(cloudflare/cloudflared:[^\s@]+@(sha256:[0-9a-f]{64}))\s*$", cloudflare_manifest)
    if image_pin is None or image_pin.group(2) != report["image_reference_digest"]:
        raise ValueError("Cloudflare image reference digest does not match the reviewed manifest pin")
    observed = _utc_epoch(report["observed_at_utc"])
    now = int(datetime.now(timezone.utc).timestamp())
    if observed > now or now - observed > MAX_AGE_SECONDS:
        raise ValueError("Cloudflare probe report is not current")
    subject = hashlib.sha256(canonical_json({
        "cluster_incarnation_uid": report["cluster_incarnation_uid"],
        "deployment_uid": report["deployment_uid"],
        "deployment_template_sha256": report["deployment_template_sha256"],
        "pod_uid": report["pod_uid"],
        "image_sha256": report["image_digest"].removeprefix("sha256:"),
        "image_reference_sha256": report["image_reference_digest"].removeprefix("sha256:"),
        "command_sha256": report["command_sha256"],
        "strict_post_quantum": True,
        "transport": "quic",
    })).hexdigest()
    return raw, subject, report


def _read_seed(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ValueError("readiness seed must be a regular non-symlink file")
    metadata = path.stat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_size != MAX_SEED_BYTES:
        raise ValueError("readiness seed file must contain exactly 32 bytes")
    seed = path.read_bytes()
    if len(seed) != MAX_SEED_BYTES:
        raise ValueError("readiness seed file must contain exactly 32 bytes")
    return seed


def _read_forensics_proof(receipt_path: Path, keyring_path: Path) -> tuple[bytes, str]:
    for path in (receipt_path, keyring_path):
        if path.is_symlink() or not path.is_file():
            raise ValueError("forensics receipt and keyring must be regular non-symlink files")
    with receipt_path.open("rb") as source:
        receipt_raw = source.read(MAX_FORENSICS_RECEIPT_BYTES + 1)
    if not receipt_raw or len(receipt_raw) > MAX_FORENSICS_RECEIPT_BYTES:
        raise ValueError("forensics receipt is empty or exceeds the size limit")
    receipt = loads_unique(receipt_raw)
    if not isinstance(receipt, dict) or not isinstance(receipt.get("manifest"), dict):
        raise ValueError("forensics receipt must contain a signed manifest")
    manifest = receipt["manifest"]
    target = manifest.get("target")
    try:
        validated_target = PodTarget.model_validate(target).model_dump(mode="json")
    except (TypeError, ValueError) as exc:
        raise ValueError("forensics receipt target is invalid") from exc
    if not is_verified_receipt_for_target(receipt, validated_target):
        raise ValueError("forensics receipt bindings or signature envelope are invalid")
    if receipt.get("provenance") != "local_mock":
        raise ValueError("forensic signer readiness accepts only the declared local capture adapter")
    with keyring_path.open("rb") as source:
        keyring_raw = source.read(MAX_REPORT_BYTES + 1)
    if not keyring_raw or len(keyring_raw) > MAX_REPORT_BYTES:
        raise ValueError("forensics public keyring is empty or exceeds the size limit")
    keyring = loads_unique(keyring_raw)
    public_keys = load_evidence_public_keyring(canonical_json(keyring))
    verify_evidence_with_keyring(manifest, receipt["signature"], public_keys)
    captured_at = _utc_epoch(manifest.get("captured_at"))
    now = int(datetime.now(timezone.utc).timestamp())
    if captured_at > now or now - captured_at > MAX_AGE_SECONDS:
        raise ValueError("forensics receipt is not current")
    subject = hashlib.sha256(canonical_json({
        "signer_key_id": receipt["signature"]["key_id"],
        "public_key_sha256": hashlib.sha256(public_keys[receipt["signature"]["key_id"]]).hexdigest(),
        "provenance": "local_mock",
    })).hexdigest()
    return receipt_raw, subject


def _write_new(path: Path, data: bytes) -> None:
    if not path.parent.is_dir() or path.exists() or path.is_symlink():
        raise ValueError("output parents must exist and output files must not already exist")
    descriptor, temporary_name = tempfile.mkstemp(prefix=".readiness-", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError as exc:
            raise FileExistsError("refusing to overwrite readiness output") from exc
    finally:
        temporary.unlink(missing_ok=True)


def issue_readiness_files(
    probe_report_path: Path,
    readiness_seed_path: Path,
    report_output: Path,
    trust_output: Path,
    forensics_receipt_path: Path | None = None,
    forensics_keyring_path: Path | None = None,
    cloudflare_report_path: Path | None = None,
) -> None:
    if report_output.resolve() == trust_output.resolve():
        raise ValueError("report and trust outputs must be different files")
    if (forensics_receipt_path is None) != (forensics_keyring_path is None):
        raise ValueError("forensics receipt and public keyring must be supplied together")
    probe_bytes, probe = _read_report(probe_report_path)
    cloudflare_proof = _read_cloudflare_report(cloudflare_report_path) if cloudflare_report_path else None
    if cloudflare_proof is not None and cloudflare_proof[2]["cluster_incarnation_uid"] != probe["cluster_incarnation_uid"]:
        raise ValueError("Cloudflare and NGINX probes must attest the same cluster incarnation")
    forensics_proof = None
    if forensics_receipt_path is not None and forensics_keyring_path is not None:
        forensics_proof = _read_forensics_proof(forensics_receipt_path, forensics_keyring_path)
    signer = EvidenceSigner.from_seed(_read_seed(readiness_seed_path))
    image_digest = probe["image_digest"].removeprefix("sha256:")
    deployment_id = hashlib.sha256(canonical_json({
        "cluster_incarnation_uid": probe["cluster_incarnation_uid"],
        "image_sha256": image_digest,
        "deployment_template_sha256": probe["deployment_template_sha256"],
        "tls_client_image_id": probe["tls_client_image_id"],
    })).hexdigest()
    subject = hashlib.sha256(canonical_json({
        "image_sha256": image_digest,
        "deployment_template_sha256": probe["deployment_template_sha256"],
        "tls_client_image_id": probe["tls_client_image_id"],
    })).hexdigest()
    slots = {
        "NGINX origin TLS": {
            "kind": "pqc_nginx_deployment_tls_v1",
            "subject_sha256": subject,
            "receipt_sha256": hashlib.sha256(probe_bytes).hexdigest(),
        },
    }
    expected_subjects = {"NGINX origin TLS": subject}
    if forensics_proof is not None:
        forensics_bytes, forensics_subject = forensics_proof
        slots["forensic manifest"] = {
            "kind": "mldsa_forensic_signer_v1",
            "subject_sha256": forensics_subject,
            "receipt_sha256": hashlib.sha256(forensics_bytes).hexdigest(),
        }
        expected_subjects["forensic manifest"] = forensics_subject
    if cloudflare_proof is not None:
        cloudflare_bytes, cloudflare_subject, _cloudflare_report = cloudflare_proof
        slots["Cloudflare tunnel"] = {
            "kind": "cloudflare_pqc_tunnel_v1",
            "subject_sha256": cloudflare_subject,
            "receipt_sha256": hashlib.sha256(cloudflare_bytes).hexdigest(),
        }
        expected_subjects["Cloudflare tunnel"] = cloudflare_subject
    manifest = {
        "schema_version": "quantumshield.readiness-report.v1",
        "deployment_id": deployment_id,
        "observed_at_epoch_s": _utc_epoch(probe["observed_at_utc"]),
        "signer_key_id": signer.key_id,
        "slots": slots,
    }
    report = {"manifest": manifest, "signature": signer.sign(manifest)}
    report_bytes = (json.dumps(report, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    trust = {
        "schema_version": "quantumshield.readiness-trust.v1",
        "deployment_id": deployment_id,
        "approved_report_sha256": hashlib.sha256(report_bytes).hexdigest(),
        "max_age_seconds": MAX_AGE_SECONDS,
        "expected_subjects": expected_subjects,
        "keyring": {
            "algorithm": "ML-DSA-65",
            "keys": {signer.key_id: base64.b64encode(signer.public_key_bytes).decode("ascii")},
        },
    }
    trust_bytes = (json.dumps(trust, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    if report_output.exists() or report_output.is_symlink() or trust_output.exists() or trust_output.is_symlink():
        raise FileExistsError("refusing to overwrite readiness output")
    _write_new(report_output, report_bytes)
    _write_new(trust_output, trust_bytes)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe-report", required=True, type=Path)
    parser.add_argument("--readiness-seed-file", required=True, type=Path)
    parser.add_argument("--report-output", required=True, type=Path)
    parser.add_argument("--trust-output", required=True, type=Path)
    parser.add_argument("--forensics-receipt", type=Path)
    parser.add_argument("--forensics-public-keyring", type=Path)
    parser.add_argument("--cloudflare-probe-report", type=Path)
    parser.add_argument("--confirm-probe-reviewed", action="store_true")
    args = parser.parse_args()
    if not args.confirm_probe_reviewed:
        parser.error("review the live operator probe and pass --confirm-probe-reviewed before signing")
    issue_readiness_files(
        args.probe_report, args.readiness_seed_file, args.report_output, args.trust_output,
        args.forensics_receipt, args.forensics_public_keyring, args.cloudflare_probe_report,
    )
    print("Signed readiness report and independent trust pin created; review and protect trust configuration before ingestion.")


if __name__ == "__main__":
    main()
