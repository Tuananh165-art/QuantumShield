from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA = "quantumshield.release-attestation.v1"
SIGNATURE_SCHEMA = "quantumshield.release-signature.v1"
KMS_ALGORITHM = "ML_DSA_SHAKE_256"
KMS_RAW_MESSAGE_LIMIT = 4096
MAX_RELEASE_MANIFEST_BYTES = 64 * 1024
MAX_SBOM_BYTES = 32 * 1024 * 1024
SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
IMAGE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9/_-]{0,127}$")


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("JSON contains duplicate fields")
        result[key] = value
    return result


def read_json(path: Path, limit: int = 8 * 1024 * 1024) -> Any:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Input must be a regular, non-symlink file: {path.name}")
    raw = path.read_bytes()
    if len(raw) > limit:
        raise ValueError(f"Input exceeds the {limit}-byte limit: {path.name}")
    try:
        return json.loads(raw, object_pairs_hook=_reject_duplicate_keys, parse_constant=lambda _value: (_ for _ in ()).throw(ValueError("non-finite JSON number")))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Input is not valid JSON: {path.name}") from exc


def _require_commit(value: Any, label: str) -> str:
    if not isinstance(value, str) or not COMMIT_RE.fullmatch(value):
        raise ValueError(f"{label} must be a full 40-character lowercase Git commit")
    return value


def _sha256(value: Any, label: str, prefix: bool = False) -> str:
    expected = SHA256_RE if prefix else re.compile(r"^[0-9a-f]{64}$")
    if not isinstance(value, str) or not expected.fullmatch(value):
        raise ValueError(f"{label} must be a lowercase SHA-256 digest")
    return value


def validate_manifest(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {
        "schema", "source_commit", "gitops_commit", "region", "project_id", "release_tag", "created_at_utc", "images", "pqc_probe",
    }:
        raise ValueError("release manifest fields do not match the v1 contract")
    if value["schema"] != SCHEMA:
        raise ValueError("unsupported release manifest schema")
    source_commit = _require_commit(value["source_commit"], "source_commit")
    _require_commit(value["gitops_commit"], "gitops_commit")
    if not isinstance(value["region"], str) or not re.fullmatch(r"[a-z]{2}-[a-z]+-\d", value["region"]):
        raise ValueError("release Region is invalid")
    if not isinstance(value["project_id"], str) or not re.fullmatch(r"\d{12}", value["project_id"]):
        raise ValueError("AWS project ID is invalid")
    if not isinstance(value["release_tag"], str) or not re.fullmatch(r"qs-\d{14}-[0-9a-f]{7,12}-[0-9a-f]{8}", value["release_tag"]):
        raise ValueError("release tag is invalid")
    tag_commit = re.fullmatch(r"qs-\d{14}-([0-9a-f]{7,12})-[0-9a-f]{8}", value["release_tag"]).group(1)
    if not source_commit.startswith(tag_commit):
        raise ValueError("release tag source prefix does not match source_commit")
    if not isinstance(value["created_at_utc"], str) or not value["created_at_utc"].endswith("Z"):
        raise ValueError("created_at_utc must be an explicit UTC timestamp")
    images = value["images"]
    if not isinstance(images, dict) or not 1 <= len(images) <= 64:
        raise ValueError("release must contain between 1 and 64 image entries")
    for name, record in images.items():
        if not isinstance(name, str) or not IMAGE_NAME_RE.fullmatch(name) or not isinstance(record, list) or len(record) != 2:
            raise ValueError("image record must be [image_digest, sbom_sha256]")
        _sha256(record[0], f"{name} image digest", prefix=True)
        _sha256(record[1], f"{name} SBOM hash")
    probe = value["pqc_probe"]
    if not isinstance(probe, dict) or set(probe) != {
        "schema", "scope", "status", "hybrid_group", "certificate_chain_verified", "classical_only_rejected",
        "certificate_sha256", "gateway_image_digest", "gitops_commit", "observed_at_utc",
    }:
        raise ValueError("PQC probe does not match the release-attestation contract")
    if (
        probe["schema"] != "quantumshield.pqc-eks-runtime-evidence.v1"
        or probe["scope"] not in {
            "aws_eks_runtime_operator_probe",
            "aws_eks_candidate_image_probe",
        }
        or probe["status"] != "PASS"
        or probe["hybrid_group"] != "X25519MLKEM768"
        or probe["certificate_chain_verified"] is not True
        or probe["classical_only_rejected"] is not True
        or not isinstance(probe["observed_at_utc"], str)
        or not probe["observed_at_utc"].endswith("Z")
    ):
        raise ValueError("release requires a passing, runtime-bound EKS PQC probe")
    _sha256(probe["certificate_sha256"], "PQC certificate hash")
    _sha256(probe["gateway_image_digest"], "PQC gateway image digest", prefix=True)
    _require_commit(probe["gitops_commit"], "pqc_probe.gitops_commit")
    if len(canonical_json(value)) > MAX_RELEASE_MANIFEST_BYTES:
        raise ValueError("release manifest exceeds the 64 KiB attestation safety limit")
    return value


def _sbom_filename(name: str) -> str:
    return name.replace("/", "__") + ".cdx.json"


def _read_sbom(sbom_dir: Path, name: str, expected_hash: str | None = None) -> bytes:
    if sbom_dir.is_symlink() or not sbom_dir.is_dir():
        raise ValueError("SBOM directory must be an existing, non-symlink directory")
    path = sbom_dir / _sbom_filename(name)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_SBOM_BYTES:
        raise ValueError(f"SBOM must be a bounded, regular file for {name}")
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if expected_hash is not None and digest != _sha256(expected_hash, f"{name} SBOM hash"):
        raise ValueError(f"SBOM bytes do not match signed hash: {name}")
    try:
        sbom = json.loads(raw, object_pairs_hook=_reject_duplicate_keys, parse_constant=lambda _value: (_ for _ in ()).throw(ValueError("non-finite JSON number")))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"SBOM is not valid JSON for {name}") from exc
    if not isinstance(sbom, dict) or sbom.get("bomFormat") != "CycloneDX" or not isinstance(sbom.get("components", []), list):
        raise ValueError(f"SBOM is not a CycloneDX document: {name}")
    return raw


def verify_sbom_files(manifest: dict[str, Any], sbom_dir: Path) -> int:
    """Check every delivered CycloneDX file against its signed manifest hash."""
    validate_manifest(manifest)
    if sbom_dir.is_symlink() or not sbom_dir.is_dir():
        raise ValueError("SBOM directory must be an existing, non-symlink directory")
    expected_names = {_sbom_filename(name) for name in manifest["images"]}
    actual_names = {path.name for path in sbom_dir.iterdir()}
    if actual_names != expected_names:
        raise ValueError("SBOM directory inventory does not exactly match the signed image inventory")
    for name, record in manifest["images"].items():
        _read_sbom(sbom_dir, name, record[1])
    return len(expected_names)


def build_manifest(publisher: Any, sbom_dir: Path, probe: Any, gitops_commit: str) -> dict[str, Any]:
    if not isinstance(publisher, dict) or not isinstance(publisher.get("images"), dict):
        raise ValueError("publisher report is missing image digests")
    if publisher.get("sourceTreeClean") is not True:
        raise ValueError("publisher report does not prove the images were built from a clean source commit; republish from a clean checkout")
    if not isinstance(publisher.get("sboms"), dict):
        raise ValueError("publisher report is missing generated SBOM hashes; rerun publisher with -GenerateSboms")
    if not isinstance(probe, dict) or probe.get("schema") != "quantumshield.pqc-eks-runtime-evidence.v1":
        raise ValueError("PQC input must be produced by probe-pqc-eks-runtime.ps1")
    if probe.get("aws_project_id") != publisher.get("account") or probe.get("region") != publisher.get("region"):
        raise ValueError("publisher and EKS PQC probe project/Region do not match")
    _require_commit(probe.get("gitops_commit"), "runtime probe GitOps commit")

    image_names = set(publisher["images"])
    sbom_names = set(publisher["sboms"])
    if image_names != sbom_names:
        raise ValueError("publisher image and SBOM inventories differ")
    images: dict[str, list[str]] = {}
    for name in sorted(image_names):
        image_ref = publisher["images"][name]
        digest = publisher["sboms"][name].get("sha256") if isinstance(publisher["sboms"][name], dict) else None
        filename = publisher["sboms"][name].get("file") if isinstance(publisher["sboms"][name], dict) else None
        if not isinstance(image_ref, str) or "@" not in image_ref:
            raise ValueError(f"publisher image is not digest-pinned: {name}")
        image_digest = image_ref.rsplit("@", 1)[1]
        _sha256(image_digest, f"{name} image digest", prefix=True)
        if filename != _sbom_filename(name):
            raise ValueError(f"SBOM filename is invalid for {name}")
        if not isinstance(digest, str):
            raise ValueError(f"SBOM hash is missing for {name}")
        _read_sbom(sbom_dir, name, digest)
        images[name] = [image_digest, digest]

    handshake = probe.get("handshake")
    if not isinstance(handshake, dict):
        raise ValueError("EKS PQC probe is missing handshake details")
    pqc_image_ref = publisher["images"].get("pqc-nginx")
    if not isinstance(pqc_image_ref, str) or pqc_image_ref.rsplit("@", 1)[-1] != probe.get("gateway_image_digest"):
        raise ValueError("runtime PQC probe gateway digest is not the release's pqc-nginx image digest")
    manifest = {
        "schema": SCHEMA,
        "source_commit": _require_commit(publisher.get("sourceCommit"), "publisher sourceCommit"),
        "gitops_commit": _require_commit(gitops_commit, "gitops_commit"),
        "region": publisher.get("region"),
        "project_id": publisher.get("account"),
        "release_tag": publisher.get("tag"),
        "created_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "images": images,
        "pqc_probe": {
            "schema": probe["schema"],
            "scope": probe.get("scope"),
            "status": probe.get("status"),
            "hybrid_group": handshake.get("hybrid_group"),
            "certificate_chain_verified": handshake.get("certificate_chain_verified"),
            "classical_only_rejected": handshake.get("classical_only_rejected"),
            "certificate_sha256": handshake.get("certificate_sha256"),
            "gateway_image_digest": probe.get("gateway_image_digest"),
            "gitops_commit": probe.get("gitops_commit"),
            "observed_at_utc": probe.get("observed_at_utc"),
        },
    }
    return validate_manifest(manifest)


def verify_manifest_inputs(manifest: dict[str, Any], publisher: Any, sbom_dir: Path, probe: Any) -> bool:
    """Require the signing request to match the original report, SBOMs, probe, and GitOps commit."""
    validate_manifest(manifest)
    expected = build_manifest(publisher, sbom_dir, probe, manifest["gitops_commit"])
    expected["created_at_utc"] = manifest["created_at_utc"]
    if canonical_json(expected) != canonical_json(manifest):
        raise ValueError("release manifest does not match the supplied publisher report, SBOMs, PQC probe, and GitOps commit")
    return True


def _load_public_der(raw: bytes):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import mldsa

    key = serialization.load_der_public_key(raw)
    if not isinstance(key, mldsa.MLDSA65PublicKey):
        raise ValueError("pinned KMS public key is not ML-DSA-65")
    return key


def _kms_message(payload: bytes, public_der: bytes) -> tuple[bytes, str]:
    """Select AWS KMS RAW or FIPS 204 external mu without truncating the release."""
    if len(payload) <= KMS_RAW_MESSAGE_LIMIT:
        return payload, "RAW"
    from cryptography.hazmat.primitives import serialization

    public_key = _load_public_der(public_der)
    raw_public_key = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    tr = hashlib.shake_256(raw_public_key).digest(64)
    # Pure ML-DSA with an empty context: domain byte and context length are both zero.
    external_mu = hashlib.shake_256(tr + b"\x00\x00" + payload).digest(64)
    return external_mu, "EXTERNAL_MU"


def sign_with_kms(manifest: dict[str, Any], key_arn: str, region: str) -> tuple[dict[str, str], bytes]:
    payload = canonical_json(validate_manifest(manifest))
    key_match = re.fullmatch(r"arn:aws:kms:([a-z]{2}-[a-z]+-\d):(\d{12}):key/[0-9a-f-]+", key_arn or "")
    if not key_match or key_match.group(1) != region or key_match.group(2) != manifest["project_id"]:
        raise ValueError("signing key must be a key ARN in the selected Region")
    import boto3

    kms = boto3.client("kms", region_name=region)
    metadata = kms.describe_key(KeyId=key_arn)["KeyMetadata"]
    if metadata.get("Arn") != key_arn or metadata.get("KeySpec") != "ML_DSA_65" or metadata.get("KeyUsage") != "SIGN_VERIFY" or metadata.get("Enabled") is not True:
        raise ValueError("KMS key must be an enabled ML_DSA_65 SIGN_VERIFY key in the selected Region")
    public_response = kms.get_public_key(KeyId=key_arn)
    if (
        public_response.get("KeyId") != key_arn
        or public_response.get("KeySpec") != "ML_DSA_65"
        or public_response.get("KeyUsage") != "SIGN_VERIFY"
        or KMS_ALGORITHM not in public_response.get("SigningAlgorithms", [])
    ):
        raise ValueError("KMS did not return an ML-DSA-65 public key and signing algorithm")
    public_der = bytes(public_response["PublicKey"])
    _load_public_der(public_der)
    kms_message, message_type = _kms_message(payload, public_der)
    signature = kms.sign(
        KeyId=key_arn,
        Message=kms_message,
        MessageType=message_type,
        SigningAlgorithm=KMS_ALGORITHM,
    )
    # The AWS KMS Sign response contains KeyId, Signature, and
    # SigningAlgorithm; MessageType is a request parameter and is not echoed.
    if (
        signature.get("KeyId") != key_arn
        or signature.get("SigningAlgorithm") != KMS_ALGORITHM
        or len(bytes(signature.get("Signature", b""))) != 3309
    ):
        raise ValueError("KMS signature response does not match the requested key/algorithm")
    envelope = {
        "schema": SIGNATURE_SCHEMA,
        "algorithm": "ML-DSA-65",
        "signing_algorithm": KMS_ALGORITHM,
        "message_type": message_type,
        "kms_key_arn": key_arn,
        "public_key_der_sha256": hashlib.sha256(public_der).hexdigest(),
        "manifest_sha256": hashlib.sha256(payload).hexdigest(),
        "signature_base64": base64.b64encode(bytes(signature["Signature"])).decode("ascii"),
    }
    return envelope, public_der


def _validated_signature_payload(
    manifest: dict[str, Any], envelope: Any, expected_key_arn: str
) -> tuple[bytes, bytes]:
    validate_manifest(manifest)
    if not isinstance(envelope, dict) or set(envelope) != {
        "schema", "algorithm", "signing_algorithm", "message_type", "kms_key_arn", "public_key_der_sha256", "manifest_sha256", "signature_base64",
    }:
        raise ValueError("signature envelope fields do not match the v1 contract")
    if envelope["schema"] != SIGNATURE_SCHEMA or envelope["algorithm"] != "ML-DSA-65" or envelope["signing_algorithm"] != KMS_ALGORITHM:
        raise ValueError("signature envelope does not identify ML-DSA-65")
    if envelope["message_type"] not in {"RAW", "EXTERNAL_MU"}:
        raise ValueError("signature envelope has an unsupported KMS message type")
    key_arn = envelope["kms_key_arn"]
    if not isinstance(key_arn, str) or key_arn != expected_key_arn:
        raise ValueError("signature key ARN is not the expected trusted KMS key")
    payload = canonical_json(manifest)
    if hashlib.sha256(payload).hexdigest() != _sha256(envelope["manifest_sha256"], "manifest fingerprint"):
        raise ValueError("signed manifest bytes do not match signature envelope")
    signature = base64.b64decode(envelope["signature_base64"], validate=True)
    if len(signature) != 3309:
        raise ValueError("ML-DSA-65 signature has an invalid length")
    _sha256(envelope["public_key_der_sha256"], "public key fingerprint")
    return payload, signature


def verify_signature(
    manifest: dict[str, Any],
    envelope: Any,
    public_der: bytes,
    expected_key_arn: str,
    expected_public_key_sha256: str,
) -> bool:
    """Offline verification; the public-key fingerprint must come from a trusted pin."""
    from cryptography.exceptions import InvalidSignature

    payload, signature = _validated_signature_payload(manifest, envelope, expected_key_arn)
    expected_message_type = "RAW" if len(payload) <= KMS_RAW_MESSAGE_LIMIT else "EXTERNAL_MU"
    if envelope["message_type"] != expected_message_type:
        raise ValueError("signature envelope message type does not match the signed manifest length")
    pinned_sha256 = _sha256(expected_public_key_sha256, "trusted public key fingerprint")
    if hashlib.sha256(public_der).hexdigest() != pinned_sha256:
        raise ValueError("public key does not match the independently trusted fingerprint")
    if hashlib.sha256(public_der).hexdigest() != envelope["public_key_der_sha256"]:
        raise ValueError("public key fingerprint differs from signature envelope")
    try:
        _load_public_der(public_der).verify(signature, payload)
    except (InvalidSignature, TypeError, ValueError) as exc:
        raise ValueError("ML-DSA signature verification failed") from exc
    return True


def verify_with_kms(manifest: dict[str, Any], envelope: Any, expected_key_arn: str, region: str) -> bool:
    """Verify online against the explicitly pinned KMS key ARN."""
    key_match = re.fullmatch(r"arn:aws:kms:([a-z]{2}-[a-z]+-\d):(\d{12}):key/[0-9a-f-]+", expected_key_arn or "")
    if not key_match or key_match.group(1) != region or key_match.group(2) != manifest.get("project_id"):
        raise ValueError("trusted verification key must belong to the signed project and selected Region")
    payload, signature = _validated_signature_payload(manifest, envelope, expected_key_arn)
    import boto3

    kms = boto3.client("kms", region_name=region)
    metadata = kms.describe_key(KeyId=expected_key_arn).get("KeyMetadata", {})
    if (
        metadata.get("Arn") != expected_key_arn
        or metadata.get("KeySpec") != "ML_DSA_65"
        or metadata.get("KeyUsage") != "SIGN_VERIFY"
        or metadata.get("Enabled") is not True
    ):
        raise ValueError("trusted KMS verification key must be enabled ML_DSA_65 SIGN_VERIFY")
    public_response = kms.get_public_key(KeyId=expected_key_arn)
    if (
        public_response.get("KeyId") != expected_key_arn
        or public_response.get("KeySpec") != "ML_DSA_65"
        or public_response.get("KeyUsage") != "SIGN_VERIFY"
        or KMS_ALGORITHM not in public_response.get("SigningAlgorithms", [])
    ):
        raise ValueError("trusted KMS key is not an ML-DSA-65 key supporting the expected algorithm")
    public_der = bytes(public_response["PublicKey"])
    if hashlib.sha256(public_der).hexdigest() != envelope["public_key_der_sha256"]:
        raise ValueError("KMS public key fingerprint does not match the signed signature envelope")
    kms_message, message_type = _kms_message(payload, public_der)
    if envelope["message_type"] != message_type:
        raise ValueError("signature envelope message type does not match AWS KMS verification input")
    response = kms.verify(
        KeyId=expected_key_arn,
        Message=kms_message,
        MessageType=message_type,
        Signature=signature,
        SigningAlgorithm=KMS_ALGORITHM,
    )
    if (
        response.get("KeyId") != expected_key_arn
        or response.get("SignatureValid") is not True
        or response.get("SigningAlgorithm") != KMS_ALGORITHM
    ):
        raise ValueError("AWS KMS did not verify the ML-DSA signature with the trusted key")
    return True


def write_new(path: Path, raw: bytes) -> None:
    if path.exists() or path.is_symlink():
        raise ValueError(f"Refusing to overwrite output: {path.name}")
    if not path.parent.is_dir() or path.parent.is_symlink():
        raise ValueError("output parent must be an existing, non-symlink directory")
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()


def _write_json(path: Path, value: Any) -> None:
    write_new(path, canonical_json(value) + b"\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build, KMS-sign, and offline-verify QuantumShield release attestations")
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build")
    build.add_argument("--publisher-report", type=Path, required=True)
    build.add_argument("--sbom-dir", type=Path, required=True)
    build.add_argument("--pqc-probe", type=Path, required=True)
    build.add_argument("--gitops-commit", required=True)
    build.add_argument("--output", type=Path, required=True)
    sign = sub.add_parser("sign")
    sign.add_argument("--manifest", type=Path, required=True)
    sign.add_argument("--publisher-report", type=Path, required=True)
    sign.add_argument("--sbom-dir", type=Path, required=True)
    sign.add_argument("--pqc-probe", type=Path, required=True)
    sign.add_argument("--key-arn", required=True)
    sign.add_argument("--region", required=True)
    sign.add_argument("--signature-output", type=Path, required=True)
    sign.add_argument("--public-key-output", type=Path, required=True)
    verify = sub.add_parser("verify")
    verify.add_argument("--manifest", type=Path, required=True)
    verify.add_argument("--signature", type=Path, required=True)
    verification_mode = verify.add_mutually_exclusive_group(required=True)
    verification_mode.add_argument("--kms-verify", action="store_true")
    verification_mode.add_argument("--public-key", type=Path)
    verify.add_argument("--expected-key-arn", required=True)
    verify.add_argument("--expected-public-key-sha256")
    verify.add_argument("--expected-gitops-commit")
    verify.add_argument("--expected-region")
    verify.add_argument("--expected-project-id")
    verify.add_argument("--sbom-dir", type=Path)
    export = sub.add_parser("export-public-key")
    export.add_argument("--key-arn", required=True)
    export.add_argument("--region", required=True)
    export.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)

    try:
        if args.command == "build":
            manifest = build_manifest(read_json(args.publisher_report), args.sbom_dir, read_json(args.pqc_probe), args.gitops_commit)
            _write_json(args.output, manifest)
            print(f"Built ML-DSA release manifest ({len(canonical_json(manifest))} bytes): {args.output}")
        elif args.command == "sign":
            manifest = read_json(args.manifest)
            verify_manifest_inputs(
                manifest,
                read_json(args.publisher_report),
                args.sbom_dir,
                read_json(args.pqc_probe),
            )
            envelope, public_der = sign_with_kms(manifest, args.key_arn, args.region)
            _write_json(args.signature_output, envelope)
            try:
                write_new(args.public_key_output, public_der)
            except Exception:
                args.signature_output.unlink(missing_ok=True)
                raise
            print("KMS returned an ML-DSA-65 signature; private key material was not exported.")
        elif args.command == "verify":
            manifest = read_json(args.manifest)
            envelope = read_json(args.signature, 64 * 1024)
            if args.expected_gitops_commit and manifest.get("gitops_commit") != args.expected_gitops_commit:
                raise ValueError("signed GitOps commit does not match expected revision")
            if args.expected_region and manifest.get("region") != args.expected_region:
                raise ValueError("signed manifest Region does not match selected Region")
            if args.expected_project_id and manifest.get("project_id") != args.expected_project_id:
                raise ValueError("signed manifest project does not match expected project")
            sbom_count = verify_sbom_files(manifest, args.sbom_dir) if args.sbom_dir else None
            if args.kms_verify:
                if not args.expected_region:
                    raise ValueError("--kms-verify requires --expected-region")
                verify_with_kms(manifest, envelope, args.expected_key_arn, args.expected_region)
            else:
                if not args.expected_public_key_sha256:
                    raise ValueError("offline verification requires an independently pinned --expected-public-key-sha256")
                verify_signature(
                    manifest,
                    envelope,
                    args.public_key.read_bytes(),
                    args.expected_key_arn,
                    args.expected_public_key_sha256,
                )
            sbom_summary = f"; {sbom_count} SBOM files match their signed hashes" if sbom_count is not None else ""
            print(f"PASS: ML-DSA-65 signature verifies for GitOps commit {manifest['gitops_commit']} and {len(manifest['images'])} image/SBOM entries{sbom_summary}.")
        else:
            import boto3

            if not args.key_arn.startswith(f"arn:aws:kms:{args.region}:"):
                raise ValueError("key ARN must use the selected Region")
            kms = boto3.client("kms", region_name=args.region)
            metadata = kms.describe_key(KeyId=args.key_arn)["KeyMetadata"]
            response = kms.get_public_key(KeyId=args.key_arn)
            if metadata.get("KeySpec") != "ML_DSA_65" or metadata.get("KeyUsage") != "SIGN_VERIFY" or response.get("KeySpec") != "ML_DSA_65":
                raise ValueError("requested KMS key is not ML_DSA_65 SIGN_VERIFY")
            public_der = bytes(response["PublicKey"])
            _load_public_der(public_der)
            write_new(args.output, public_der)
            print(f"Exported public verification key DER SHA-256 {hashlib.sha256(public_der).hexdigest()}.")
        return 0
    except Exception as exc:
        print(f"release-attestation: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
