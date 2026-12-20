from __future__ import annotations

import hashlib
import math
import time
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from .evidence import canonical_json, load_evidence_public_keyring, verify_evidence_with_keyring
from .strict_json import loads_unique

MAX_CBOM_BYTES = 65_536
MAX_READINESS_BYTES = 65_536
MAX_READINESS_AGE_SECONDS = 3_600
SYSTEM_CBOM_SCOPE = "quantumshield-system"
SYSTEM_CBOM_PROFILE = {
    "Cloudflare tunnel": ("cloudflare/cloudflared", "QUIC post-quantum tunnel", 0.20),
    "NGINX origin TLS": ("nginx-pqc-gateway", "X25519MLKEM768", 0.20),
    "Istio Ambient HBONE": ("istio-ambient", "PQC HBONE policy", 0.40),
    "Go service: checkoutservice": ("checkoutservice", "application crypto inventory", 0.025),
    "Go service: frontend": ("frontend", "application crypto inventory", 0.025),
    "Go service: productcatalogservice": ("productcatalogservice", "application crypto inventory", 0.025),
    "Go service: shippingservice": ("shippingservice", "application crypto inventory", 0.025),
    "forensic manifest": ("cryptography", "ML-DSA-65", 0.10),
}
SUPPORTED_READINESS_PROOFS = {
    "Cloudflare tunnel": "cloudflare_pqc_tunnel_v1",
    "NGINX origin TLS": "pqc_nginx_deployment_tls_v1",
    "forensic manifest": "mldsa_forensic_signer_v1",
}
READINESS_METRIC_SLOTS = {
    "cloudflare_tunnel": ("Cloudflare tunnel", "infrastructure"),
    "nginx_origin_tls": ("NGINX origin TLS", "infrastructure"),
    "istio_ambient_hbone": ("Istio Ambient HBONE", "infrastructure"),
    "checkoutservice": ("Go service: checkoutservice", "application"),
    "frontend": ("Go service: frontend", "application"),
    "productcatalogservice": ("Go service: productcatalogservice", "application"),
    "shippingservice": ("Go service: shippingservice", "application"),
    "forensic_manifest": ("forensic manifest", "dfir"),
}


class CBOMEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    component: str = Field(min_length=1, max_length=256)
    version: str | None = Field(max_length=128)
    primitive: str = Field(min_length=1, max_length=128)
    hop: str = Field(min_length=1, max_length=128)
    source: str = Field(min_length=1, max_length=256)
    status: Literal["source_reference", "runtime_verified", "unknown"]
    confidence: Literal["static", "runtime", "unknown"]
    weight: float = Field(gt=0, le=1)
    verified: float = Field(ge=0, le=1)
    image_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    sbom_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def validate_evidence_state(self):
        if self.status == "unknown" and (self.confidence != "unknown" or self.verified != 0):
            raise ValueError("Unknown CBOM entries cannot claim confidence or verification")
        if self.status == "source_reference" and (self.confidence != "static" or self.verified != 0):
            raise ValueError("Static source references cannot claim verification")
        if self.status == "runtime_verified":
            raise ValueError("Runtime CBOM credit requires a trusted proof verifier")
        if self.image_sha256 is not None or self.sbom_sha256 is not None:
            service = self.hop.removeprefix("Go service: ")
            if service not in {"checkoutservice", "frontend", "productcatalogservice", "shippingservice"} \
                    or self.hop != f"Go service: {service}" or self.component != service \
                    or self.source != f"src/{service}/go.mod" \
                    or self.image_sha256 is None or self.sbom_sha256 is None \
                    or self.status != "source_reference" or self.confidence != "static" or self.verified != 0:
                raise ValueError("Go image metadata is only valid as a bound static service reference")
        return self


class CBOM(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    image_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    scope: str = Field(min_length=1, max_length=256)
    entries: list[CBOMEntry] = Field(min_length=1, max_length=64)
    verified_score: float = Field(ge=0, le=100)
    coverage: float = Field(ge=0, le=100)
    runtime_coverage: float = Field(ge=0, le=100)
    go_image_inventory_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def validate_go_image_inventory_binding(self):
        go_entries = [entry for entry in self.entries if entry.image_sha256 is not None]
        if self.go_image_inventory_sha256 is None and go_entries:
            raise ValueError("Go image references require an inventory hash")
        if self.go_image_inventory_sha256 is not None:
            expected = {f"Go service: {name}" for name in
                        ("checkoutservice", "frontend", "productcatalogservice", "shippingservice")}
            if {entry.hop for entry in go_entries} != expected:
                raise ValueError("Go image inventory must bind all fixed Go service slots")
        return self


class ReadinessSlotProof(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    kind: Literal["cloudflare_pqc_tunnel_v1", "pqc_nginx_deployment_tls_v1", "mldsa_forensic_signer_v1"]
    subject_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    receipt_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class ReadinessManifest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    schema_version: Literal["quantumshield.readiness-report.v1"]
    deployment_id: str = Field(pattern=r"^[0-9a-f]{64}$")
    observed_at_epoch_s: int = Field(gt=0)
    signer_key_id: str = Field(pattern=r"^[0-9a-f]{24}$")
    slots: dict[str, ReadinessSlotProof] = Field(min_length=1, max_length=8)

    @model_validator(mode="after")
    def validate_supported_slots(self):
        if not set(self.slots).issubset(SUPPORTED_READINESS_PROOFS):
            raise ValueError("readiness report contains an unsupported proof slot")
        return self


class ReadinessSignature(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    algorithm: Literal["ML-DSA-65"]
    key_id: str = Field(pattern=r"^[0-9a-f]{24}$")
    manifest_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    signature_base64: str = Field(min_length=4, max_length=16_384)


class ReadinessReport(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    manifest: ReadinessManifest
    signature: ReadinessSignature


class ReadinessPublicKeyring(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    algorithm: Literal["ML-DSA-65"]
    keys: dict[str, str] = Field(min_length=1, max_length=32)


class ReadinessTrust(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    schema_version: Literal["quantumshield.readiness-trust.v1"]
    deployment_id: str = Field(pattern=r"^[0-9a-f]{64}$")
    approved_report_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    max_age_seconds: int = Field(ge=1, le=MAX_READINESS_AGE_SECONDS)
    expected_subjects: dict[str, str] = Field(min_length=1, max_length=8)
    keyring: ReadinessPublicKeyring

    @model_validator(mode="after")
    def validate_supported_subjects(self):
        if not set(self.expected_subjects).issubset(SUPPORTED_READINESS_PROOFS):
            raise ValueError("readiness trust contains an unsupported proof slot")
        if any(not _is_sha256(value) for value in self.expected_subjects.values()):
            raise ValueError("readiness expected subject digest is invalid")
        return self


def _is_sha256(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(char in "0123456789abcdef" for char in value)


def validate_system_cbom_profile(cbom: CBOM) -> None:
    if cbom.scope != SYSTEM_CBOM_SCOPE or len(cbom.entries) != len(SYSTEM_CBOM_PROFILE):
        raise ValueError("CBOM does not match the fixed QuantumShield system profile")
    observed = {}
    for entry in cbom.entries:
        expected = SYSTEM_CBOM_PROFILE.get(entry.hop)
        if expected is None or entry.hop in observed:
            raise ValueError("CBOM contains an unknown or duplicate system profile slot")
        component, primitive, weight = expected
        if (entry.component != component or entry.primitive != primitive
                or not math.isclose(entry.weight, weight, abs_tol=0.000001)):
            raise ValueError("CBOM system profile component or weight does not match")
        observed[entry.hop] = True
    if set(observed) != set(SYSTEM_CBOM_PROFILE):
        raise ValueError("CBOM is missing a fixed QuantumShield system profile slot")


def _read_bounded(path: str | Path, limit: int) -> bytes:
    with Path(path).open("rb") as source:
        raw = source.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("readiness input exceeds size limit")
    return raw


def _verified_readiness_slots(
    report_path: str | Path | None,
    trust_path: str | Path | None,
    *,
    now_epoch_s: int | None = None,
) -> set[str]:
    if report_path is None or trust_path is None:
        return set()
    try:
        report_raw = _read_bounded(report_path, MAX_READINESS_BYTES)
        trust_raw = _read_bounded(trust_path, MAX_READINESS_BYTES)
        report_obj = loads_unique(report_raw)
        trust = ReadinessTrust.model_validate(loads_unique(trust_raw))
        report = ReadinessReport.model_validate(report_obj)
        manifest = report_obj["manifest"]
        envelope = report.signature.model_dump(mode="json")
        if hashlib.sha256(report_raw).hexdigest() != trust.approved_report_sha256:
            return set()
        if report.manifest.deployment_id != trust.deployment_id:
            return set()
        now = int(time.time()) if now_epoch_s is None else now_epoch_s
        age = now - report.manifest.observed_at_epoch_s
        if age < 0 or age > trust.max_age_seconds:
            return set()
        if set(report.manifest.slots) - set(trust.expected_subjects):
            return set()
        for slot, proof in report.manifest.slots.items():
            if proof.kind != SUPPORTED_READINESS_PROOFS[slot]:
                return set()
            if proof.subject_sha256 != trust.expected_subjects[slot]:
                return set()
        public_keys = load_evidence_public_keyring(canonical_json(trust.keyring.model_dump(mode="json")))
        verify_evidence_with_keyring(manifest, envelope, public_keys)
        return set(report.manifest.slots)
    except (OSError, KeyError, TypeError, RuntimeError, ValidationError, ValueError):
        return set()


def readiness_snapshot(
    path: str | Path | None,
    report_path: str | Path | None = None,
    trust_path: str | Path | None = None,
    *,
    now_epoch_s: int | None = None,
) -> tuple[tuple[int, float, float, float], dict[str, int]]:
    slot_metrics = {metric_slot: 0 for metric_slot in READINESS_METRIC_SLOTS}
    if path is None:
        return (0, 0.0, 0.0, 0.0), slot_metrics
    try:
        with Path(path).open("rb") as cbom_file:
            raw = cbom_file.read(MAX_CBOM_BYTES + 1)
        if len(raw) > MAX_CBOM_BYTES:
            return (0, 0.0, 0.0, 0.0), slot_metrics
        cbom = CBOM.model_validate(loads_unique(raw))
        validate_system_cbom_profile(cbom)
    except (OSError, ValidationError, ValueError):
        return (0, 0.0, 0.0, 0.0), slot_metrics

    total_weight = sum(entry.weight for entry in cbom.entries)
    if not math.isclose(total_weight, 1.0, abs_tol=0.000001):
        return (0, 0.0, 0.0, 0.0), slot_metrics
    score = 100 * sum(entry.weight * entry.verified for entry in cbom.entries) / total_weight
    coverage = 100 * sum(entry.weight for entry in cbom.entries if entry.status != "unknown") / total_weight
    reported = (cbom.verified_score, cbom.coverage, cbom.runtime_coverage)
    calculated = (score, coverage, 0.0)
    if any(not math.isclose(actual, expected, abs_tol=0.01) for actual, expected in zip(reported, calculated)):
        return (0, 0.0, 0.0, 0.0), slot_metrics
    verified_slots = _verified_readiness_slots(report_path, trust_path, now_epoch_s=now_epoch_s)
    for metric_slot, (cbom_slot, _) in READINESS_METRIC_SLOTS.items():
        slot_metrics[metric_slot] = int(cbom_slot in verified_slots)
    proof_score = 100 * sum(SYSTEM_CBOM_PROFILE[slot][2] for slot in verified_slots)
    runtime_coverage = proof_score
    metrics = (1, round(score + proof_score, 2), round(coverage, 2), round(float(runtime_coverage), 2))
    return metrics, slot_metrics


def readiness_metrics(
    path: str | Path | None,
    report_path: str | Path | None = None,
    trust_path: str | Path | None = None,
    *,
    now_epoch_s: int | None = None,
) -> tuple[int, float, float, float]:
    return readiness_snapshot(path, report_path, trust_path, now_epoch_s=now_epoch_s)[0]
