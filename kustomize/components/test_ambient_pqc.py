from pathlib import Path
import subprocess

import yaml


ROOT = Path(__file__).resolve().parents[2]
COMPONENT = ROOT / "kustomize/components/istio-ambient-pqc"


def test_ambient_pqc_is_opt_in_and_restricted_to_the_pqc_edge():
    rendered = subprocess.check_output(
        ["kubectl", "kustomize", str(ROOT / "kustomize/overlays/ambient-pqc-nginx")], text=True
    )
    resources = [item for item in yaml.safe_load_all(rendered) if item]
    namespace = next(item for item in resources if item.get("kind") == "Namespace" and item["metadata"]["name"] == "pqc-edge")
    assert namespace["metadata"]["labels"]["istio.io/dataplane-mode"] == "ambient"
    security_ops = next(item for item in resources if item.get("kind") == "Namespace" and item["metadata"]["name"] == "security-ops")
    assert security_ops.get("metadata", {}).get("labels", {}).get("istio.io/dataplane-mode") != "ambient"
    orchestrator = next(
        item for item in resources
        if item.get("kind") == "Deployment" and item["metadata"]["name"] == "ai-agent-orchestrator"
    )
    assert orchestrator["metadata"]["namespace"] == "security-ops"
    assert orchestrator["spec"]["template"]["spec"]["serviceAccountName"] == "ai-agent-orchestrator"
    services = ("k8s-mcp", "forensics-mcp", "github-mcp", "containment-mcp", "trivy-mcp")
    deployments = [item for item in resources if item.get("kind") == "Deployment"
                   and item["metadata"].get("namespace") == "security-ops"]
    env = {item["name"]: item for item in orchestrator["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert {service: env[f"QS_{service.upper().replace('-', '_')}_TOKEN"]["valueFrom"]["secretKeyRef"]
            for service in services} == {
        service: {"name": "qshield-mcp-auth", "key": service} for service in services
    }
    for service in services:
        deployment = next(item for item in deployments if item["metadata"]["name"] == service)
        token = next(item for item in deployment["spec"]["template"]["spec"]["containers"][0]["env"]
                     if item["name"] == "QS_MCP_TOKEN")
        assert token["valueFrom"]["secretKeyRef"] == {"name": "qshield-mcp-auth", "key": service}
    assert orchestrator["spec"]["template"]["metadata"]["labels"]["istio.io/dataplane-mode"] == "ambient"
    assert all(
        item["spec"]["template"].get("metadata", {}).get("labels", {}).get("istio.io/dataplane-mode") != "ambient"
        for item in resources
        if item.get("kind") == "Deployment" and item["metadata"]["namespace"] == "security-ops"
        and item["metadata"]["name"] != "ai-agent-orchestrator"
    )
    assert not any(
        item.get("kind") == "Namespace" and item["metadata"]["name"] == "boutique"
        and item.get("metadata", {}).get("labels", {}).get("istio.io/dataplane-mode") == "ambient"
        for item in resources
    )
    peer = next(item for item in resources if item.get("kind") == "PeerAuthentication")
    assert peer["spec"]["mtls"]["mode"] == "STRICT"
    authz = next(item for item in resources if item.get("kind") == "AuthorizationPolicy")
    assert authz["spec"]["rules"][0]["from"][0]["source"]["principals"] == [
        "cluster.local/ns/security-ops/sa/ai-agent-orchestrator"
    ]
    egress = next(
        item for item in resources
        if item.get("kind") == "NetworkPolicy" and item["metadata"]["name"] == "orchestrator-to-pqc-edge"
    )
    assert egress["spec"]["egress"][0]["ports"] == [{"protocol": "TCP", "port": 8443}]
    assert egress["spec"]["podSelector"]["matchLabels"]["app"] == "ai-agent-orchestrator"
    assert egress["spec"]["egress"][0]["to"][0]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"] == "pqc-edge"
    nginx = next(item for item in resources if item.get("kind") == "Deployment" and item["metadata"]["name"] == "qshield-pqc-nginx")
    container = nginx["spec"]["template"]["spec"]["containers"][0]
    for probe_name in ("startupProbe", "readinessProbe", "livenessProbe"):
        assert container[probe_name]["httpGet"] == {
            "path": "/healthz",
            "port": "https",
            "scheme": "HTTPS",
        }
    assert yaml.safe_load((COMPONENT / "istiod-values.yaml").read_text())["env"]["COMPLIANCE_POLICY"] == "pqc"
    assert yaml.safe_load((COMPONENT / "ztunnel-values.yaml").read_text())["env"]["COMPLIANCE_POLICY"] == "pqc"
    guide = (COMPONENT / "README.md").read_text(encoding="utf-8")
    assert "experimental" in guide
    assert "X25519MLKEM768" in guide and "without classical fallback" in guide
    assert "P-256" in guide and "does not yet support ML-DSA" in guide
    assert "not post-quantum identity signatures" in guide


if __name__ == "__main__":
    test_ambient_pqc_is_opt_in_and_restricted_to_the_pqc_edge()
