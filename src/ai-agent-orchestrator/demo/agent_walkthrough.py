"""Safe, local-only walkthrough of the QuantumShield event-driven agent.

The LangGraph and investigation path are real. Every infrastructure MCP call is
simulated in memory so this module cannot inspect or change Kubernetes/AWS.
"""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import hmac
import inspect
import os
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from uuid import uuid4

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command

from qshield.contracts import ApprovalDecision, PodTarget
from qshield.evidence import (
    EvidenceSigner,
    InMemoryWormAdapter,
    canonical_json,
    capture_and_sign,
    verify_evidence_with_keyring,
)
from qshield.graph import build_incident_graph
from qshield.llm import DeepSeekRCAProvider, LLMSettings
from qshield.mcp.approval import sign_approval
from qshield.runtime import IncidentWorkflow


@dataclass(frozen=True)
class DemoOutcome:
    """State at the approval gate and the final simulated workflow state."""

    paused_state: dict[str, Any]
    final_state: dict[str, Any]
    tool_calls: tuple[tuple[str, str], ...]
    operator_resumed_graph: bool


class _SimulatedMcpTools:
    """MCP-shaped local fixtures. No network, AWS, or Kubernetes calls occur."""

    def __init__(self) -> None:
        self.target_model = PodTarget(
            cluster="quantumshield-local-demo",
            namespace="boutique",
            name="paymentservice-demo",
            uid=uuid4(),
            resource_version="demo-resource-version-1",
        )
        self.target = self.target_model.model_dump(mode="json")
        self.signer = EvidenceSigner.generate()
        self.store = InMemoryWormAdapter()
        self.approval_key = os.urandom(32)
        self.calls: list[tuple[str, str]] = []
        image_digest = "sha256:" + "b" * 64
        pod_snapshot = {
            "target": self.target,
            "phase": "Running",
            "network_state": "active",
            "containers": [{
                "name": "server",
                "image": "example.invalid/paymentservice:demo",
                "image_id": f"containerd://{image_digest}",
            }],
        }
        self.image_digest = image_digest
        encoded_pod = canonical_json(pod_snapshot)
        self.pod_item = {
            "name": "pod",
            "source": "local_fixture",
            "status": "collected",
            "size": len(encoded_pod),
            "truncated": False,
            "sha256": hashlib.sha256(encoded_pod).hexdigest(),
        }
        self.pod_snapshot = pod_snapshot

    def _capture_evidence(self, target: dict[str, Any]) -> dict[str, Any]:
        if any(target.get(key) != self.target.get(key) for key in ("cluster", "namespace", "name", "uid")):
            raise ValueError("demo fixture target mismatch")
        now = datetime.now(timezone.utc)
        archive = gzip.compress(canonical_json({"pod": self.pod_snapshot, "events": [], "logs": {}}), mtime=0)
        receipt = capture_and_sign(
            target=self.target,
            archive=archive,
            signer=self.signer,
            store=self.store,
            retain_until=(now + timedelta(days=1)).isoformat(),
            now=now.isoformat(),
            items=[self.pod_item],
        )
        return {"status": "EVIDENCE_VERIFIED", **asdict(receipt)}

    def _verify_evidence(self, receipt: dict[str, Any]) -> dict[str, Any]:
        manifest = receipt["manifest"]
        signature = receipt["signature"]
        verify_evidence_with_keyring(
            manifest,
            signature,
            {self.signer.key_id: self.signer.public_key_bytes},
        )
        stored = self.store.read(receipt["object_key"], receipt["version_id"])
        digest = hashlib.sha256(stored).hexdigest()
        if digest != receipt["archive_sha256"] or not self.store.verify_retention(
            receipt["object_key"],
            receipt["version_id"],
            retain_until=manifest["retention_until"],
            now=datetime.now(timezone.utc).isoformat(),
        ):
            raise ValueError("demo evidence store verification failed")
        return {
            "status": "EVIDENCE_VERIFIED",
            "target": manifest["target"],
            "archive_sha256": digest,
            "version_id": receipt["version_id"],
            "provenance": "local_mock",
        }

    async def call(self, service: str, _port: int, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        self.calls.append((service, name))
        if (service, name) == ("forensics-mcp", "capture_and_sign_pod_forensics"):
            return self._capture_evidence(arguments["target"])
        if (service, name) == ("forensics-mcp", "verify_forensic_evidence"):
            return self._verify_evidence(arguments["receipt"])
        if (service, name) == ("k8s-mcp", "inspect_pod"):
            if any(arguments["target"].get(key) != self.target.get(key) for key in ("cluster", "namespace", "name", "uid")):
                raise ValueError("demo fixture target mismatch")
            return {
                "provenance": "kubernetes_api",
                "target": self.target,
                "items": [self.pod_item],
                "images": [{"container": "server", "digest": self.image_digest}],
            }
        if (service, name) == ("trivy-mcp", "read_image_scan"):
            if arguments.get("image_digest") != self.image_digest:
                raise ValueError("demo fixture image digest mismatch")
            return {
                "provenance": "local_report",
                "image_digest": self.image_digest,
                "source_report_sha256": "d" * 64,
                "vulnerabilities_by_severity": {"HIGH": 2, "CRITICAL": 1},
            }
        if (service, name) == ("containment-mcp", "isolate_pod_network"):
            decision = ApprovalDecision.model_validate(arguments["approval"])
            target = PodTarget.model_validate(arguments["target"])
            expected = sign_approval(
                self.approval_key,
                target,
                decision,
                arguments["evidence_sha256"],
            )
            supplied = arguments.get("approval_hmac", "")
            if not isinstance(supplied, str) or not hmac.compare_digest(expected, supplied):
                raise ValueError("demo containment approval signature mismatch")
            return {
                "status": "APPLIED_UNVERIFIED",
                "network_state": "quarantined",
                "target": self.target,
            }
        if (service, name) == ("github-mcp", "preview_remediation_pr"):
            incident_id = str(arguments["incident_id"])
            return {
                "status": "PREVIEW",
                "provenance": "local_mock",
                "branch": f"remediation/{incident_id}",
                "title": "Review simulated QuantumShield remediation",
            }
        raise AssertionError(f"unexpected simulated MCP call: {service}/{name}")

    async def contain(
        self,
        target: dict[str, Any],
        approval: dict[str, Any],
        evidence: dict[str, Any],
    ) -> str:
        signature = sign_approval(
            self.approval_key,
            target,
            approval,
            evidence["archive_sha256"],
        )
        result = await self.call(
            "containment-mcp",
            8003,
            "isolate_pod_network",
            {
                "target": target,
                "approval": approval,
                "evidence_sha256": evidence["archive_sha256"],
                "approval_hmac": signature,
            },
        )
        return str(result["status"])


async def run_local_demo(
    *,
    settings: LLMSettings | None = None,
    provider: Any | None = None,
    operator_decision: Callable[[dict[str, Any]], str | Any] | None = None,
) -> DemoOutcome:
    """Run the real LangGraph/runtime investigation with in-memory MCP fixtures."""
    selected_settings = settings or LLMSettings()
    if selected_settings.mode == "deepseek" and not selected_settings.allow_synthetic_incidents:
        raise ValueError("DeepSeek local demo requires the explicit synthetic-incident opt-in")
    selected_provider = provider
    if selected_settings.mode == "deepseek" and selected_provider is None:
        selected_provider = DeepSeekRCAProvider(selected_settings.api_key, selected_settings.model)

    tools = _SimulatedMcpTools()
    workflow = IncidentWorkflow(
        repository=None,
        llm_settings=selected_settings,
        llm_provider=selected_provider,
    )
    workflow._tool = tools.call
    async def verify_containment(_target: dict[str, Any]) -> str:
        # A local fixture cannot attest CNI enforcement or live Kubernetes state.
        return "APPLIED_UNVERIFIED"

    async def preview_remediation(incident_id: str) -> dict[str, Any]:
        return await tools.call(
            "github-mcp", 8002, "preview_remediation_pr", {"incident_id": incident_id}
        )

    graph = build_incident_graph(
        checkpointer=InMemorySaver(),
        collect_evidence=workflow.collect_evidence,
        investigate=workflow.investigate,
        contain=tools.contain,
        verify_containment=verify_containment,
        preview_remediation=preview_remediation,
    )
    incident_id = str(uuid4())
    config = {"configurable": {"thread_id": incident_id}}
    paused = await graph.ainvoke(
        {
            "incident_id": incident_id,
            "event": {
                "source": "local_demo",
                "provenance": "synthetic_replay",
                "priority": "Critical",
                "rule": "synthetic-demo-alert",
                "output": "synthetic-only demo event",
            },
            "target": tools.target,
        },
        config,
    )
    if paused.get("approval_status") != "PENDING" or paused.get("containment_status") != "NOT_REQUESTED":
        raise RuntimeError("local demo did not stop at the operator approval gate")
    if any(service == "containment-mcp" for service, _ in tools.calls):
        raise RuntimeError("local demo reached containment before operator approval")

    if operator_decision is None:
        return DemoOutcome(paused, paused, tuple(tools.calls), False)

    decision_value = operator_decision(paused)
    if inspect.isawaitable(decision_value):
        decision_value = await decision_value
    decision = str(decision_value).strip().lower()
    if decision not in {"approve", "reject"}:
        raise ValueError("operator decision must be approve or reject")
    approval = {
        "decision": decision,
        "actor": "local-demo-operator",
        "incident_id": incident_id,
        "pod_uid": tools.target["uid"],
        "resource_version": tools.target["resource_version"],
        "evidence_sha256": paused["evidence"]["archive_sha256"],
        "action": "isolate_pod_network",
        "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=2)).isoformat(),
    }
    completed = await graph.ainvoke(Command(resume=approval), config)
    return DemoOutcome(paused, completed, tuple(tools.calls), True)


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    use_deepseek = os.getenv("QS_AGENT_DEMO_USE_DEEPSEEK", "false").strip().lower() == "true"
    settings = LLMSettings.from_env() if use_deepseek else LLMSettings()
    if use_deepseek and (settings.mode != "deepseek" or not settings.api_key):
        raise SystemExit("DeepSeek mode/key is unavailable; no demo was run.")

    print("Minh họa AI Agent QuantumShield trên máy local")
    print("LangGraph/runtime: code thật | MCP forensics/Kubernetes/Trivy/containment/GitHub: giả lập trong bộ nhớ")
    print("Không gửi yêu cầu tới AWS/Kubernetes. Evidence demo dùng ML-DSA-65 và kho lưu trữ trong bộ nhớ.")
    if use_deepseek:
        print("DeepSeek: bật cho một request advisory chỉ chứa dữ liệu tổng hợp; nhà cung cấp có thể tính phí.")
    else:
        print("DeepSeek: tắt; dùng phân tích deterministic local, không gửi request tới model.")

    def ask_operator(state: dict[str, Any]) -> str:
        rca = state["rca"]
        print("\nLangGraph đã dừng tại cổng duyệt: đã điều tra, chưa gọi containment MCP.")
        print(f"Quyết định local: mức độ={rca['severity']}, hành động đề xuất={rca['recommended_action']}.")
        print(f"Nguồn phân tích: {rca['analysis_source']}.")
        if rca.get("ai_summary"):
            print(f"DeepSeek chỉ giải thích tham khảo: {rca['ai_summary']}")
        print("Các MCP đã gọi: forensics capture/verify, Kubernetes inspect, Trivy scan (đều giả lập).")
        configured_decision = os.getenv("QS_AGENT_DEMO_DECISION", "").strip().lower()
        if configured_decision in {"approve", "reject"}:
            print(f"Dùng quyết định operator chỉ cho demo: {configured_decision.upper()}.")
            return configured_decision
        answer = input("Chỉ trong demo giả lập, nhập APPROVE hoặc REJECT: ").strip().lower()
        return "approve" if answer == "approve" else "reject"

    outcome = asyncio.run(run_local_demo(settings=settings, operator_decision=ask_operator))
    result = outcome.final_state
    print(f"Quyết định operator: {result.get('approval_status')}.")
    print(f"Kết quả containment giả lập: {result.get('containment_status')}.")
    print(f"Remediation preview: {result.get('remediation_status')} (local_mock; không tạo GitHub PR).")
    print("Các tool đã gọi:")
    for service, name in outcome.tool_calls:
        print(f"  - {service}/{name} [GIẢ LẬP]")
    print("Demo này không chứng minh Kubernetes/AWS thật, WORM retention thật hoặc CNI đã cô lập mạng.")


if __name__ == "__main__":
    main()
