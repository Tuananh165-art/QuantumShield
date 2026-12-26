from __future__ import annotations

import asyncio
import hmac
import os
import re
from contextlib import AsyncExitStack
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx2
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from .contracts import ApprovalDecision, IsolationProbeReport, PodTarget
from .llm import (
    DEEPSEEK_MODEL,
    DeepSeekRCAProvider,
    LLMSettings,
    SafeIncidentContext,
    record_analysis_source,
)
from .mcp.approval import ReleaseDecision, load_approval_key, sign_approval
from .mcp.transport import require_credential_distinct_from_key
from .repository import IncidentRepository, secure_sqlite_file_permissions
from .telemetry import mark_tool_error, tool_tracer

MCP_SERVICES = ("k8s-mcp", "forensics-mcp", "github-mcp", "containment-mcp", "trivy-mcp")


def load_mcp_tokens(*, approval_key: bytes | None = None) -> dict[str, str]:
    tokens = {}
    for service in MCP_SERVICES:
        env_name = f"QS_{service.upper().replace('-', '_')}_TOKEN"
        token = os.getenv(env_name, "")
        if len(token) < 64 or len(token) % 2 or not re.fullmatch(r"[0-9a-fA-F]+", token):
            raise RuntimeError(f"MCP bearer token is missing or invalid for {service}")
        if approval_key is not None:
            require_credential_distinct_from_key(token, approval_key, f"MCP bearer token for {service}")
        tokens[service] = token

    values = list(tokens.values())
    if len(set(values)) != len(values):
        raise RuntimeError("MCP bearer tokens must be unique per service")
    for name in ("QS_OPERATOR_TOKEN", "QS_FALCO_WEBHOOK_SECRET", "QS_FALCO_FORWARDER_TOKEN"):
        credential = os.getenv(name, "")
        if credential and approval_key is not None:
            require_credential_distinct_from_key(credential, approval_key, name)
        if credential and any(hmac.compare_digest(token, credential) for token in values):
            raise RuntimeError(f"MCP bearer tokens must differ from {name}")
    return tokens


class IncidentWorkflow:
    """Local LangGraph runtime; every external capability is reached through its scoped MCP server."""

    def __init__(
        self,
        repository: IncidentRepository,
        *,
        llm_settings: LLMSettings | None = None,
        llm_provider: DeepSeekRCAProvider | None = None,
    ):
        self.repository = repository
        self._decision_lock = asyncio.Lock()
        self._stack = AsyncExitStack()
        self.graph = None
        self._mcp_tokens = None
        self._llm_settings = llm_settings or LLMSettings.from_env()
        self._llm_provider = llm_provider or DeepSeekRCAProvider(
            self._llm_settings.api_key,
            self._llm_settings.model,
        )

    async def __aenter__(self):
        approval_key = load_approval_key(Path(os.getenv("QS_APPROVAL_HMAC_FILE", "/var/run/qshield/approval-hmac")))
        self._mcp_tokens = load_mcp_tokens(approval_key=approval_key)
        from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver

        checkpoint_path = os.getenv("QS_CHECKPOINT_PATH", "/var/lib/qshield/checkpoints.sqlite")
        secure_sqlite_file_permissions(checkpoint_path)
        saver = await self._stack.enter_async_context(
            AsyncSqliteSaver.from_conn_string(checkpoint_path)
        )
        secure_sqlite_file_permissions(checkpoint_path)
        from .graph import build_incident_graph

        self.graph = build_incident_graph(
            checkpointer=saver,
            collect_evidence=self.collect_evidence,
            investigate=self.investigate,
            contain=self.contain,
            verify_containment=self.verify_containment,
            preview_remediation=self.preview_remediation,
        )
        return self

    async def __aexit__(self, *exc):
        return await self._stack.__aexit__(*exc)

    async def process(self, incident: dict[str, Any]) -> dict[str, Any]:
        config = self._config(incident["id"])
        snapshot = await self.graph.aget_state(config)
        state = snapshot.values if snapshot else {}
        if state and state.get("incident_id") != incident["id"]:
            raise RuntimeError("LangGraph checkpoint does not match the incident")
        if state and state.get("incident_id") == incident["id"]:
            if snapshot.next and not any(
                getattr(task, "interrupts", ()) for task in getattr(snapshot, "tasks", ())
            ):
                result = await self.graph.ainvoke(None, config)
            else:
                result = state
        else:
            from .graph import checkpoint_event

            result = await self.graph.ainvoke(
                {
                    "incident_id": incident["id"],
                    "event": checkpoint_event(incident["event"]),
                    "target": incident["target"],
                },
                config,
            )
        if result.get("evidence_status") == "EVIDENCE_VERIFIED":
            self.repository.set_evidence_result(incident["id"], result["evidence"], result.get("rca") or None)
        else:
            self.repository.set_workflow_failure(incident["id"], "EVIDENCE_FAILED")
        return result

    async def decide(self, incident_id: str, decision: dict[str, Any]) -> str:
        async with self._decision_lock:
            return await self._decide(incident_id, decision)

    async def release(self, incident_id: str, actor: str) -> str:
        async with self._decision_lock:
            incident = self.repository.get(incident_id)
            if not incident:
                raise KeyError("incident not found")
            if incident["status"] == "RELEASED_UNVERIFIED":
                return "RELEASED_UNVERIFIED"
            if incident["status"] != "ISOLATED_VERIFIED":
                raise ValueError("release requires verified isolation")
            evidence_sha256 = (incident.get("evidence") or {}).get("archive_sha256")
            if not isinstance(evidence_sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", evidence_sha256):
                raise ValueError("verified incident has no valid evidence digest")

            target = PodTarget.model_validate(incident["target"]).model_copy(update={"resource_version": None})
            inspected = await self._tool("k8s-mcp", 8000, "inspect_pod", {"target": target.model_dump(mode="json")})
            observed = inspected.get("target")
            if (inspected.get("provenance") != "kubernetes_api" or not isinstance(observed, dict)
                    or any(observed.get(key) != str(getattr(target, key)) for key in ("cluster", "namespace", "name", "uid"))
                    or not isinstance(observed.get("resource_version"), str)
                    or not observed["resource_version"]):
                raise ValueError("live Pod does not match the incident target")

            pending = incident.get("release_approval")
            if inspected.get("network_state") == "active":
                if incident.get("release_status") == "PENDING" and isinstance(pending, dict):
                    try:
                        decision = ReleaseDecision.model_validate(pending)
                        expiry = datetime.fromisoformat(decision.expires_at.replace("Z", "+00:00"))
                    except (TypeError, ValueError):
                        decision = None
                        expiry = None
                    if (decision is not None and expiry is not None and expiry.tzinfo is not None
                            and expiry.astimezone(timezone.utc) > datetime.now(timezone.utc)
                            and decision.actor == actor and decision.decision == "approve"
                            and decision.incident_id == incident_id and decision.pod_uid == target.uid
                            and decision.evidence_sha256 == evidence_sha256
                            and decision.action == "release_pod_isolation"):
                        self.repository.complete_release(incident_id, decision.model_dump(mode="json"))
                        return "RELEASED_UNVERIFIED"
                raise ValueError("live Pod is not quarantined")
            if inspected.get("network_state") != "quarantined":
                raise ValueError("live Pod is not quarantined")
            decision = None
            if incident.get("release_status") == "PENDING" and isinstance(pending, dict):
                try:
                    candidate = ReleaseDecision.model_validate(pending)
                    expiry = datetime.fromisoformat(candidate.expires_at.replace("Z", "+00:00"))
                    if (candidate.actor == actor and candidate.resource_version == observed["resource_version"]
                            and expiry.tzinfo is not None and expiry.astimezone(timezone.utc) > datetime.now(timezone.utc)):
                        decision = candidate
                except (ValueError, TypeError):
                    pass
            if decision is None:
                decision = ReleaseDecision(
                    decision="approve",
                    actor=actor,
                    incident_id=incident_id,
                    pod_uid=target.uid,
                    resource_version=observed["resource_version"],
                    evidence_sha256=evidence_sha256,
                    action="release_pod_isolation",
                    expires_at=(datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(),
                )
                self.repository.set_release_decision(incident_id, decision.model_dump(mode="json"))

            live_target = PodTarget.model_validate(observed)
            key_path = Path(os.getenv("QS_APPROVAL_HMAC_FILE", "/var/run/qshield/approval-hmac"))
            signature = sign_approval(load_approval_key(key_path), live_target, decision, decision.evidence_sha256)
            result = await self._tool("containment-mcp", 8003, "release_pod_isolation", {
                "target": live_target.model_dump(mode="json"),
                "approval": decision.model_dump(mode="json"),
                "evidence_sha256": decision.evidence_sha256,
                "approval_hmac": signature,
            })
            result_target = result.get("target")
            expected_target = live_target.model_dump(mode="json")
            if (result.get("status") != "RELEASED_UNVERIFIED" or result.get("network_state") != "active"
                    or not isinstance(result_target, dict)
                    or any(result_target.get(key) != expected_target[key] for key in (
                        "cluster", "namespace", "name", "uid", "resource_version",
                    ))):
                raise RuntimeError("containment MCP did not confirm the exact Pod release")
            self.repository.complete_release(incident_id, decision.model_dump(mode="json"))
            return "RELEASED_UNVERIFIED"

    async def _decide(self, incident_id: str, decision: dict[str, Any]) -> str:
        from langgraph.types import Command

        incident = self.repository.get(incident_id)
        if incident and incident["status"] == "ISOLATED_VERIFIED":
            return "ISOLATED_VERIFIED"
        config = self._config(incident_id)
        snapshot = await self.graph.aget_state(config)
        if not snapshot.next:
            if (incident and incident["status"] == "REJECTED"
                    and incident["approval"] == decision):
                return "REJECTED"
            if (snapshot.values.get("approval_status") == "REJECTED"
                    and snapshot.values.get("approval") == decision):
                return "REJECTED"
            status = snapshot.values.get("containment_status")
            if status in {"APPLIED_UNVERIFIED", "ISOLATED_VERIFIED", "FAILED"}:
                remediation_status = snapshot.values.get("remediation_status")
                if remediation_status in {"PREVIEW", "FAILED"}:
                    self.repository.set_remediation(
                        incident_id, remediation_status, snapshot.values.get("remediation", {})
                    )
                return status
            raise RuntimeError("approval checkpoint is missing or no longer resumable")
        pending_interrupt = any(
            getattr(task, "interrupts", ()) for task in getattr(snapshot, "tasks", ())
        )
        result = await self.graph.ainvoke(Command(resume=decision) if pending_interrupt else None, config)
        if result.get("remediation_status") in {"PREVIEW", "FAILED"}:
            self.repository.set_remediation(incident_id, result["remediation_status"], result.get("remediation", {}))
        if result.get("approval_status") == "REJECTED":
            return "REJECTED"
        return result.get("containment_status", "NOT_REQUESTED")

    async def collect_evidence(self, target: dict[str, Any]) -> dict[str, Any]:
        pod_target = PodTarget.model_validate(target)
        receipt = await self._tool("forensics-mcp", 8001, "capture_and_sign_pod_forensics", {"target": pod_target.model_dump(mode="json")})
        provenance = receipt.get("provenance")
        if not isinstance(provenance, str) or provenance not in (
            "local_mock", "aws_s3_object_lock", "minio_object_lock",
        ):
            raise ValueError("forensics MCP returned an unsupported store provenance")
        verified = await self._tool("forensics-mcp", 8001, "verify_forensic_evidence", {"receipt": receipt})
        if (
            verified.get("status") != "EVIDENCE_VERIFIED"
            or verified.get("target") != receipt.get("manifest", {}).get("target")
            or verified.get("archive_sha256") != receipt.get("archive_sha256")
            or verified.get("version_id") != receipt.get("version_id")
            or verified.get("provenance") != provenance
        ):
            raise ValueError("forensics MCP verification did not bind the captured target and store provenance")
        return {**receipt, "status": "EVIDENCE_VERIFIED"}

    async def investigate(self, event: dict[str, Any], evidence: dict[str, Any]) -> dict[str, Any]:
        # Local mock LLM adapter: only exact-UID metadata and digest-bound scan counts enter the RCA.
        manifest = evidence.get("manifest")
        if not isinstance(manifest, dict):
            raise ValueError("signed evidence manifest is unavailable for investigation")
        target = PodTarget.model_validate(manifest["target"])
        target_data = target.model_dump(mode="json")
        evidence_items = manifest.get("items")
        captured_pods = [
            item for item in evidence_items
            if isinstance(item, dict) and item.get("name") == "pod"
        ] if isinstance(evidence_items, list) else []
        if (len(captured_pods) != 1 or captured_pods[0].get("truncated") is not False
                or not isinstance(captured_pods[0].get("sha256"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", captured_pods[0]["sha256"])):
            raise ValueError("signed evidence must contain one complete Pod snapshot descriptor")
        inspected = await self._tool(
            "k8s-mcp", 8000, "inspect_pod",
            {"target": target.model_copy(update={"resource_version": None}).model_dump(mode="json")},
        )
        observed = inspected.get("target")
        if (inspected.get("provenance") != "kubernetes_api" or not isinstance(observed, dict)
                or any(observed.get(key) != target_data.get(key) for key in ("cluster", "namespace", "name", "uid"))):
            raise ValueError("k8s MCP inspection did not bind to the evidence Pod UID")
        captured_resource_version = target_data.get("resource_version")
        if (not isinstance(captured_resource_version, str) or not captured_resource_version
                or observed.get("resource_version") != captured_resource_version):
            raise ValueError("k8s MCP resourceVersion does not match signed evidence")
        items = inspected.get("items")
        pod_items = [item for item in items if isinstance(item, dict) and item.get("name") == "pod"] if isinstance(items, list) else []
        if len(pod_items) != 1 or pod_items[0].get("truncated") is not False:
            raise ValueError("k8s MCP inspection omitted one or more Pod containers")
        if pod_items[0].get("sha256") != captured_pods[0]["sha256"]:
            raise ValueError("live Pod snapshot does not match signed evidence")
        images = inspected.get("images")
        if not isinstance(images, list) or not 1 <= len(images) <= 8:
            raise ValueError("k8s MCP returned no bounded container image digests")
        manifest_items = manifest.get("items", [])
        findings = [f"Evidence contains {len(manifest_items)} bounded collection item(s)."]
        scan_refs = []
        scanned = set()
        aggregated_counts = {"UNKNOWN": 0, "LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
        severity = "medium"
        for image in images:
            digest = image.get("digest") if isinstance(image, dict) else None
            if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
                raise ValueError("container image digest is unavailable for exact Trivy lookup")
            if digest in scanned:
                continue
            scanned.add(digest)
            scan = await self._tool("trivy-mcp", 8004, "read_image_scan", {"image_digest": digest})
            counts = scan.get("vulnerabilities_by_severity")
            report_hash = scan.get("source_report_sha256")
            scan_image_digest = scan.get("scan_image_digest", digest)
            severities = {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
            if (scan.get("provenance") != "local_report" or scan.get("image_digest") != digest
                    or not isinstance(scan_image_digest, str)
                    or not re.fullmatch(r"sha256:[0-9a-f]{64}", scan_image_digest)
                    or not isinstance(report_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", report_hash)
                    or not isinstance(counts, dict)
                    or any(key not in severities or not isinstance(value, int) or isinstance(value, bool) or value < 0
                           for key, value in counts.items())):
                raise ValueError("Trivy report did not match the exact image digest")
            scan_refs.extend((digest, report_hash))
            for level, count in counts.items():
                aggregated_counts[level] += count
            if scan_image_digest != digest:
                scan_refs.append(scan_image_digest)
            if counts.get("CRITICAL", 0):
                severity = "critical"
            elif counts.get("HIGH", 0) and severity != "critical":
                severity = "high"
            findings.append(f"Trivy scanned {scan_image_digest} (runtime image ID {digest}): " + ", ".join(
                f"{level}={counts[level]}" for level in sorted(counts)
            ))
        report: dict[str, Any] = {
            "summary": "Local review of the validated event against signed Pod evidence and exact image scans.",
            "severity": severity,
            "confidence": 0.5,
            "findings": findings,
            "evidence_refs": [evidence["version_id"], *scan_refs],
            "uncertainty": ["Local mock investigator; no external LLM or live threat intelligence was used."],
            "recommended_action": "isolate_pod",
            "analysis_source": "deterministic_local",
            "analysis_model": None,
            "ai_summary": None,
            "ai_findings": [],
            "ai_uncertainty": [],
        }
        if self._llm_settings.mode == "deepseek" and event.get("provenance") == "synthetic_replay":
            if not self._llm_settings.allow_synthetic_incidents:
                report["uncertainty"] = ["DeepSeek is gated off; deterministic local assessment was retained."]
            elif not self._llm_settings.api_key:
                report["analysis_source"] = "local_fallback"
                report["uncertainty"] = ["DeepSeek was not configured; deterministic local assessment was retained."]
            else:
                context = SafeIncidentContext(
                    captured_item_count=min(max(len(manifest_items), 1), 20),
                    image_scan_count=min(len(scanned), 8),
                    deterministic_severity=severity,
                    vulnerability_counts={level: min(count, 1_000_000) for level, count in aggregated_counts.items()},
                )
                try:
                    narrative = await self._llm_provider.analyze(context)
                    report.update({
                        "analysis_source": "deepseek",
                        "analysis_model": DEEPSEEK_MODEL,
                        "ai_summary": narrative.summary,
                        "ai_findings": narrative.findings,
                        "ai_uncertainty": narrative.uncertainty,
                        "uncertainty": [
                            "AI narrative is advisory; severity and recommended action remain locally computed.",
                        ],
                    })
                except Exception:
                    report["analysis_source"] = "local_fallback"
                    report["uncertainty"] = ["DeepSeek was unavailable or returned invalid data; deterministic local assessment was retained."]
        elif self._llm_settings.mode == "deepseek":
            report["uncertainty"] = ["DeepSeek analysis is restricted to explicitly enabled synthetic replay incidents."]

        record_analysis_source(report["analysis_source"])
        return report

    async def contain(self, target: dict[str, Any], decision: dict[str, Any], evidence: dict[str, Any]) -> str:
        pod_target = PodTarget.model_validate(target)
        approval = ApprovalDecision.model_validate(decision)
        key_path = Path(os.getenv("QS_APPROVAL_HMAC_FILE", "/var/run/qshield/approval-hmac"))
        signature = sign_approval(load_approval_key(key_path), pod_target, approval, evidence["archive_sha256"])
        result = await self._tool("containment-mcp", 8003, "isolate_pod_network", {
            "target": pod_target.model_dump(mode="json"),
            "approval": approval.model_dump(mode="json"),
            "evidence_sha256": evidence["archive_sha256"],
            "approval_hmac": signature,
        })
        if result.get("status") == "APPLY_OUTCOME_UNKNOWN":
            raise ConnectionError("containment patch outcome is unknown")
        return str(result.get("status", "FAILED"))

    async def verify_containment(self, target: dict[str, Any]) -> str:
        # A label patch alone is not proof that the CNI enforced isolation.
        return "APPLIED_UNVERIFIED"

    async def verify_isolation_report(self, report: IsolationProbeReport, target: dict[str, Any]) -> None:
        report = IsolationProbeReport.model_validate(report)
        pod_target = PodTarget.model_validate(target).model_copy(update={"resource_version": None})
        if (report.cluster != pod_target.cluster or report.namespace != pod_target.namespace
                or report.pod_name != pod_target.name or report.pod_uid != pod_target.uid
                or report.sibling_pod_uid == report.pod_uid
                or report.source_pod_uid in {report.pod_uid, report.sibling_pod_uid}):
            raise ValueError("probe report does not bind to distinct incident Pods")
        result = await self._tool("k8s-mcp", 8000, "verify_isolation_target", {
            "target": pod_target.model_dump(mode="json"),
            "sibling_pod_uid": str(report.sibling_pod_uid),
        })
        if (result.get("provenance") != "kubernetes_api"
                or result.get("target_uid") != str(pod_target.uid)
                or result.get("target_network_state") != "quarantined"
                or result.get("service_excludes_target") is not True
                or result.get("sibling_uid") != str(report.sibling_pod_uid)
                or result.get("sibling_active") is not True
                or not isinstance(result.get("target_resource_version"), str)
                or result.get("target_resource_version") != report.resource_version):
            raise ValueError("Kubernetes state does not confirm current quarantine and Service selection")

    async def preview_remediation(self, incident_id: str) -> dict[str, Any]:
        return await self._tool("github-mcp", 8002, "preview_remediation_pr", {"incident_id": incident_id})

    async def read_commit_ci(self, commit_sha: str) -> dict[str, Any]:
        return await self._tool("github-mcp", 8002, "read_commit_ci_runs", {"commit_sha": commit_sha})

    async def _tool(self, service: str, port: int, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        with tool_tracer().start_as_current_span(
            "mcp.tool", record_exception=False, set_status_on_exception=False,
        ) as span:
            span.set_attribute("mcp.server", service)
            span.set_attribute("mcp.tool", name)
            try:
                token = (self._mcp_tokens or load_mcp_tokens())[service]
                async with httpx2.AsyncClient(
                    headers={"Authorization": f"Bearer {token}"},
                    timeout=httpx2.Timeout(30.0, read=300.0),
                ) as http_client:
                    async with streamable_http_client(
                        f"http://{service}.security-ops.svc:{port}/mcp", http_client=http_client,
                    ) as (read, write):
                        async with ClientSession(read, write) as session:
                            await session.initialize()
                            result = await session.call_tool(name, arguments)
                if result.is_error or not isinstance(result.structured_content, dict):
                    raise RuntimeError(f"{service} returned an invalid MCP result")
                if result.structured_content.get("status") == "RETRYABLE_TRANSPORT_ERROR":
                    raise ConnectionError(f"{service} reported a transient provider failure")
                return result.structured_content
            except Exception:
                mark_tool_error(span)
                raise

    @staticmethod
    def _config(incident_id: str) -> dict[str, Any]:
        return {"configurable": {"thread_id": incident_id}}
