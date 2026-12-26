import pytest


@pytest.mark.asyncio
async def test_local_demo_runs_langgraph_and_simulates_mcp_only_after_approval():
    from qshield.llm import DeepSeekNarrative, LLMSettings
    from demo.agent_walkthrough import run_local_demo

    class FixtureProvider:
        def __init__(self):
            self.contexts = []

        async def analyze(self, context):
            self.contexts.append(context)
            return DeepSeekNarrative(
                summary="Synthetic aggregate contains elevated findings.",
                findings=["One critical and two high findings were counted."],
                uncertainty=["This aggregate does not establish exploitability."],
            )

    provider = FixtureProvider()
    approval_gate_seen = []

    def operator_decision(state):
        approval_gate_seen.append(state)
        assert state["approval_status"] == "PENDING"
        assert state["containment_status"] == "NOT_REQUESTED"
        assert state["rca"]["analysis_source"] == "deepseek"
        return "approve"

    # The callback sees the graph checkpoint before any simulated action.
    outcome = await run_local_demo(
        settings=LLMSettings(mode="deepseek", allow_synthetic_incidents=True, api_key="fixture-only-key"),
        provider=provider,
        operator_decision=operator_decision,
    )

    assert len(approval_gate_seen) == 1
    assert len(provider.contexts) == 1
    assert outcome.paused_state["rca"]["severity"] == "critical"
    assert outcome.final_state["approval_status"] == "APPROVED"
    assert outcome.final_state["containment_status"] == "APPLIED_UNVERIFIED"
    assert outcome.final_state["remediation"]["provenance"] == "local_mock"
    assert outcome.operator_resumed_graph is True
    assert outcome.tool_calls == (
        ("forensics-mcp", "capture_and_sign_pod_forensics"),
        ("forensics-mcp", "verify_forensic_evidence"),
        ("k8s-mcp", "inspect_pod"),
        ("trivy-mcp", "read_image_scan"),
        ("containment-mcp", "isolate_pod_network"),
        ("github-mcp", "preview_remediation_pr"),
    )


@pytest.mark.asyncio
async def test_local_demo_rejection_never_calls_simulated_containment():
    from demo.agent_walkthrough import run_local_demo

    outcome = await run_local_demo(operator_decision=lambda _state: "reject")

    assert outcome.final_state["approval_status"] == "REJECTED"
    assert outcome.final_state["containment_status"] == "NOT_REQUESTED"
    assert not any(service == "containment-mcp" for service, _ in outcome.tool_calls)
    assert not any(service == "github-mcp" for service, _ in outcome.tool_calls)
