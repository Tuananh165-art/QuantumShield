from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator


class PodTarget(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    cluster: str = Field(min_length=1, max_length=64)
    namespace: Literal["boutique"]
    name: str = Field(pattern=r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$", max_length=253)
    uid: UUID
    resource_version: str | None = Field(default=None, max_length=128)


class FalcoAlert(BaseModel):
    """Allow-listed subset of the Falcosidekick webhook event."""

    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)

    uuid: str = Field(min_length=1, max_length=128)
    source: str = Field(pattern=r"^[a-z0-9_-]{1,64}$")
    provenance: Literal["falco", "synthetic_replay", "local_canary"] = "falco"
    rule: str = Field(min_length=1, max_length=512)
    priority: Literal["Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Informational", "Debug"]
    output: str = Field(default="", max_length=16_384)
    output_fields: dict[str, str | int | float | bool | None] = Field(default_factory=dict)

    @field_validator("output_fields")
    @classmethod
    def bound_output_fields(cls, value: dict[str, str | int | float | bool | None]):
        if len(value) > 128 or any(len(key) > 128 for key in value):
            raise ValueError("Falco output_fields exceed the allowed size")
        if any(isinstance(item, str) and len(item) > 4_096 for item in value.values()):
            raise ValueError("Falco output field value exceeds the allowed size")
        return value

    @property
    def actionable(self) -> bool:
        return self.priority in {"Emergency", "Alert", "Critical", "Error", "Warning"}

    def pod_target(self, *, cluster: str) -> PodTarget:
        fields = self.output_fields
        namespace = fields.get("k8s.ns.name")
        name = fields.get("k8s.pod.name")
        uid = fields.get("k8s.pod.uid")
        if not all(isinstance(value, str) for value in (namespace, name, uid)):
            raise ValueError("Falco event is missing a valid pod target")
        return PodTarget.model_validate(
            {"cluster": cluster, "namespace": namespace, "name": name, "uid": uid}
        )

    @classmethod
    def from_falco_payload(
        cls,
        payload: dict[str, object],
        *,
        provenance: Literal["falco", "synthetic_replay", "local_canary"] = "falco",
    ) -> FalcoAlert:
        """Normalize Falcosidekick's engine `source` without treating it as provenance."""
        normalized = dict(payload)
        normalized["source"] = payload.get("source", "unknown")
        normalized["provenance"] = provenance
        return cls.model_validate(normalized)


class RCAReport(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    summary: str = Field(min_length=1, max_length=2_000)
    severity: Literal["low", "medium", "high", "critical"]
    confidence: float = Field(ge=0.0, le=1.0)
    findings: list[str] = Field(max_length=20)
    evidence_refs: list[str] = Field(max_length=20)
    uncertainty: list[str] = Field(max_length=20)
    recommended_action: Literal["observe", "isolate_pod"]
    analysis_source: Literal["deterministic_local", "deepseek", "local_fallback"] = "deterministic_local"
    analysis_model: str | None = Field(default=None, max_length=64)
    ai_summary: str | None = Field(default=None, max_length=1_000)
    ai_findings: list[str] = Field(default_factory=list, max_length=8)
    ai_uncertainty: list[str] = Field(default_factory=list, max_length=5)


class ApprovalDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    decision: Literal["approve", "reject"]
    actor: str = Field(min_length=1, max_length=128)
    incident_id: str = Field(min_length=1, max_length=64)
    pod_uid: UUID
    resource_version: str = Field(min_length=1, max_length=128)
    evidence_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    action: Literal["isolate_pod_network"]
    expires_at: str = Field(min_length=20, max_length=40)

    @field_validator("expires_at")
    @classmethod
    def require_short_lived_expiry(cls, value: str) -> str:
        try:
            expiry = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("approval expiry must be an ISO-8601 timestamp") from exc
        now = datetime.now(timezone.utc)
        if expiry.tzinfo is None or expiry <= now:
            raise ValueError("approval expired or missing timezone")
        if expiry > now + timedelta(minutes=5):
            raise ValueError("approval expiry cannot exceed five minutes")
        return value


class IsolationProbeChecks(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ingress_blocked: Literal[True]
    egress_blocked: Literal[True]
    source_to_sibling_reachable: Literal[True]
    sibling_to_source_reachable: Literal[True]
    service_excludes_target: Literal[True]
    healthy_sibling_remains: Literal[True]
    target_still_quarantined: Literal[True]
    source_probe_removed: Literal[True]


class IsolationProbeReport(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    probe_id: UUID
    incident_id: UUID
    cluster: str = Field(min_length=1, max_length=64)
    namespace: Literal["boutique"]
    pod_name: str = Field(pattern=r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$", max_length=253)
    pod_uid: UUID
    source_pod_uid: UUID
    sibling_pod_uid: UUID
    resource_version: str = Field(min_length=1, max_length=128)
    probe_image_sha256: Literal["dc2d74b28e4cf8984fa52af1f39bc7c3d9c73760b41a74d629f5d11b1ab28616"]
    observed_at: datetime
    checks: IsolationProbeChecks
