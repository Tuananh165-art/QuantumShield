from pathlib import Path
import subprocess

import yaml


ROOT = Path(__file__).resolve().parents[2]


def test_pqc_nginx_overlay_is_strict_and_has_no_embedded_private_key():
    rendered = subprocess.check_output(
        ["kubectl", "kustomize", str(ROOT / "kustomize/overlays/pqc-nginx")], text=True
    )
    resources = [item for item in yaml.safe_load_all(rendered) if item]
    services = ("k8s-mcp", "forensics-mcp", "github-mcp", "containment-mcp", "trivy-mcp")
    deployments = [item for item in resources if item.get("kind") == "Deployment"
                   and item["metadata"].get("namespace") == "security-ops"]
    orchestrator = next(item for item in deployments if item["metadata"]["name"] == "ai-agent-orchestrator")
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
    deployment = next(
        item for item in resources
        if item.get("kind") == "Deployment" and item["metadata"]["name"] == "qshield-pqc-nginx"
    )
    service = next(
        item for item in resources
        if item.get("kind") == "Service" and item["metadata"]["name"] == "qshield-pqc-nginx"
    )
    configmap = next(
        item for item in resources
        if item.get("kind") == "ConfigMap" and item["metadata"]["name"] == "qshield-pqc-nginx"
    )
    container = deployment["spec"]["template"]["spec"]["containers"][0]
    assert container["ports"][0]["containerPort"] == 8443
    pod_spec = deployment["spec"]["template"]["spec"]
    assert pod_spec["securityContext"]["runAsNonRoot"] is True
    assert pod_spec["securityContext"]["fsGroup"] == 101
    assert next(v for v in pod_spec["volumes"] if v["name"] == "tls")["secret"]["secretName"] == "qshield-pqc-tls"
    assert service["spec"]["type"] == "ClusterIP"
    assert service["spec"]["ports"][0]["port"] == 8443

    config = (ROOT / "kustomize/components/pqc-nginx/nginx.conf").read_text()
    dockerfile = (ROOT / "kustomize/components/pqc-nginx/Dockerfile").read_text()
    assert "ssl_protocols TLSv1.3;" in config
    assert "ssl_ecdh_curve X25519MLKEM768;" in config
    assert config.count("ssl_ecdh_curve") == 1
    assert "BEGIN PRIVATE KEY" not in config
    assert configmap["data"]["nginx.conf"] == config
    assert "@sha256:" in dockerfile
    assert "apk add --no-cache openssl" in dockerfile
    assert "openssl list -tls1_3 -tls-groups" in dockerfile
    assert "grep -E '(^|:)X25519MLKEM768(:|$)'" in dockerfile


if __name__ == "__main__":
    test_pqc_nginx_overlay_is_strict_and_has_no_embedded_private_key()
