from __future__ import annotations

import inspect
from datetime import datetime, timezone
from typing import Any, Callable, TypedDict
from uuid import UUID

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import RetryPolicy, interrupt

from .contracts import ApprovalDecision, PodTarget, RCAReport
from .evidence import is_verified_receipt_for_target


class AgentState(TypedDict, total=False):
    incident_id: str
    event: dict[str, Any]
    target: dict[str, Any]
    evidence: dict[str, Any]
    evidence_status: str
    rca: dict[str, Any]
    approval: dict[str, Any]
    approval_status: str
    containment_status: str
    remediation: dict[str, Any]
    remediation_status: str
    errors: list[str]


_EVENT_FIELDS = {"source", "provenance", "priority", "output_sha256"}
_TRANSPORT_MODULES = {"httpx", "httpx2", "httpcore", "httpcore2"}
_TRANSPORT_ERRORS = {
    "ConnectError", "ConnectTimeout", "ReadTimeout", "WriteTimeout", "PoolTimeout", "RemoteProtocolError",
}


def checkpoint_event(event: dict[str, Any]) -> dict[str, Any]:
    return {key: event[key] for key in _EVENT_FIELDS if key in event}


def _retryable_transport_error(error: Exception) -> bool:
    if isinstance(error, BaseExceptionGroup):
        return any(_retryable_transport_error(item) for item in error.exceptions if isinstance(item, Exception))
    if isinstance(error, (TimeoutError, ConnectionError)):
        return True
    error_type = type(error)
    return error_type.__module__.split(".", maxsplit=1)[0] in _TRANSPORT_MODULES and error_type.__name__ in _TRANSPORT_ERRORS


def build_incident_graph(
    *,
    checkpointer: BaseCheckpointSaver,
    collect_evidence: Callable[..., Any],
    investigate: Callable[..., Any],
    contain: Callable[..., Any],
    verify_containment: Callable[..., Any],
    preview_remediation: Callable[..., Any] | None = None,
):
    async def triage(state: AgentState) -> dict[str, Any]:
        incident_id = str(UUID(state["incident_id"]))
        target = PodTarget.model_validate(state["target"])
        event = checkpoint_event(state.get("event", {}))
        return {
            "incident_id": incident_id,
            "target": target.model_dump(mode="json"),
            "event": event,
            "evidence_status": "PENDING",
            "approval_status": "NOT_REQUESTED",
            "containment_status": "NOT_REQUESTED",
            "errors": [],
        }

    async def forensics(state: AgentState) -> dict[str, Any]:
        try:
            evidence = await _call(collect_evidence, state["target"])
            if not _verified_evidence(evidence, state["target"]):
                return {"evidence": {}, "evidence_status": "EVIDENCE_FAILED", "errors": ["evidence verification failed"]}
            return {
                "evidence": evidence,
                "target": evidence["manifest"]["target"],
                "evidence_status": "EVIDENCE_VERIFIED",
            }
        except Exception as exc:
            if _retryable_transport_error(exc):
                raise
            return {"evidence": {}, "evidence_status": "EVIDENCE_FAILED", "errors": ["forensics collection failed"]}

    async def investigation(state: AgentState) -> dict[str, Any]:
        try:
            report = await _call(investigate, state["event"], _evidence_for_rca(state["evidence"]))
            validated = RCAReport.model_validate(report)
            return {"rca": validated.model_dump(mode="json"), "approval_status": "PENDING"}
        except Exception as exc:
            if _retryable_transport_error(exc):
                raise
            return {"rca": {}, "errors": [*state.get("errors", []), "investigation failed"]}

    async def approval(state: AgentState) -> dict[str, Any]:
        evidence = state["evidence"]
        requested = interrupt(
            {
                "incident_id": state["incident_id"],
                "target": state["target"],
                "evidence_sha256": evidence["archive_sha256"],
                "resource_version": state["target"]["resource_version"],
                "action": "isolate_pod_network",
                "rca": state["rca"],
            }
        )
        try:
            decision = ApprovalDecision.model_validate(requested)
            expiry = datetime.fromisoformat(decision.expires_at.replace("Z", "+00:00"))
            if expiry.tzinfo is None or expiry.astimezone(timezone.utc) <= datetime.now(timezone.utc):
                raise ValueError("approval expired")
            if (
                decision.incident_id != state["incident_id"]
                or str(decision.pod_uid) != state["target"]["uid"]
                or decision.resource_version != state["target"]["resource_version"]
                or decision.evidence_sha256 != evidence["archive_sha256"]
            ):
                raise ValueError("approval binding mismatch")
            status = "APPROVED" if decision.decision == "approve" else "REJECTED"
            return {"approval": decision.model_dump(mode="json"), "approval_status": status}
        except Exception:
            return {"approval": {}, "approval_status": "INVALID", "errors": [*state.get("errors", []), "approval invalid"]}

    async def containment(state: AgentState) -> dict[str, Any]:
        try:
            status = await _call(contain, state["target"], state["approval"], state["evidence"])
            if status != "APPLIED_UNVERIFIED":
                return {"containment_status": "FAILED", "errors": [*state.get("errors", []), "containment was not applied"]}
            return {"containment_status": "APPLIED_UNVERIFIED"}
        except Exception as exc:
            if _retryable_transport_error(exc):
                raise
            return {"containment_status": "FAILED", "errors": [*state.get("errors", []), "containment failed"]}

    async def verification(state: AgentState) -> dict[str, Any]:
        try:
            status = await _call(verify_containment, state["target"])
        except Exception:
            status = "APPLIED_UNVERIFIED"
        if status != "ISOLATED_VERIFIED":
            return {"containment_status": "APPLIED_UNVERIFIED"}
        return {"containment_status": "ISOLATED_VERIFIED"}

    async def remediation(state: AgentState) -> dict[str, Any]:
        if preview_remediation is None:
            return {"remediation_status": "SKIPPED"}
        try:
            preview = await _call(preview_remediation, state["incident_id"])
            title = preview.get("title") if isinstance(preview, dict) else None
            if (
                not isinstance(preview, dict)
                or preview.get("status") != "PREVIEW"
                or preview.get("provenance") != "local_mock"
                or preview.get("branch") != f"remediation/{state['incident_id']}"
                or not isinstance(title, str)
                or not 1 <= len(title) <= 200
            ):
                raise ValueError("invalid remediation preview")
            return {
                "remediation": {
                    "status": "PREVIEW",
                    "provenance": "local_mock",
                    "branch": f"remediation/{state['incident_id']}",
                    "title": title,
                },
                "remediation_status": "PREVIEW",
            }
        except Exception:
            return {
                "remediation": {},
                "remediation_status": "FAILED",
                "errors": [*state.get("errors", []), "remediation preview failed"],
            }

    def after_forensics(state: AgentState) -> str:
        return "investigation" if state.get("evidence_status") == "EVIDENCE_VERIFIED" else END

    def after_investigation(state: AgentState) -> str:
        return "approval" if state.get("rca") else END

    def after_approval(state: AgentState) -> str:
        return "containment" if state.get("approval_status") == "APPROVED" else END

    def after_containment(state: AgentState) -> str:
        return "verification" if state.get("containment_status") == "APPLIED_UNVERIFIED" else END

    builder = StateGraph(AgentState)
    builder.add_node("triage", triage)
    builder.add_node("forensics", forensics)
    builder.add_node(
        "investigation",
        investigation,
        retry_policy=RetryPolicy(
            max_attempts=3,
            initial_interval=0.1,
            backoff_factor=2.0,
            max_interval=0.5,
            jitter=False,
            retry_on=_retryable_transport_error,
        ),
    )
    builder.add_node("approval", approval)
    builder.add_node("containment", containment)
    builder.add_node("verification", verification)
    builder.add_node("remediation", remediation)
    builder.add_edge(START, "triage")
    builder.add_edge("triage", "forensics")
    builder.add_conditional_edges("forensics", after_forensics)
    builder.add_conditional_edges("investigation", after_investigation)
    builder.add_conditional_edges("approval", after_approval)
    builder.add_conditional_edges("containment", after_containment)
    builder.add_edge("verification", "remediation")
    builder.add_edge("remediation", END)
    return builder.compile(checkpointer=checkpointer)


def _verified_evidence(value: Any, target: dict[str, Any]) -> bool:
    return is_verified_receipt_for_target(value, target)


def _evidence_for_rca(value: dict[str, Any]) -> dict[str, Any]:
    manifest = value["manifest"]
    return {
        "status": value["status"],
        "archive_sha256": value["archive_sha256"],
        "version_id": value["version_id"],
        "manifest": manifest,
    }


async def _call(function: Callable[..., Any], *args: Any) -> Any:
    result = function(*args)
    return await result if inspect.isawaitable(result) else result
