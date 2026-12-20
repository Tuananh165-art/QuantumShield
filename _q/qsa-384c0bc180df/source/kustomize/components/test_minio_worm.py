from pathlib import Path
import subprocess

import yaml


root = Path(__file__).resolve().parents[2]


def test_minio_worm_is_opt_in_scoped_and_uses_tls_secrets():
    component = yaml.safe_load((root / "kustomize/components/minio-worm/kustomization.yaml").read_text(encoding="utf-8"))
    overlay = yaml.safe_load((root / "kustomize/overlays/onprem-minio/kustomization.yaml").read_text(encoding="utf-8"))
    default_overlay = yaml.safe_load((root / "kustomize/overlays/kustomization.yaml").read_text(encoding="utf-8"))
    policies = list(yaml.safe_load_all((root / "kustomize/components/minio-worm/network-policy.yaml").read_text(encoding="utf-8")))
    server = (root / "kustomize/overlays/security-ops/security-ops.yaml").read_text(encoding="utf-8")
    patch = component["patches"][0]["patch"]
    assert overlay["components"] == ["../../components/minio-worm"]
    assert overlay["resources"] == ["../local-base"]
    subprocess.check_output(["kubectl", "kustomize", str(root / "kustomize/overlays/onprem-minio")])
    assert "../../components/minio-worm" not in default_overlay.get("components", [])
    assert "QS_WORM_MODE, value: minio" in patch
    assert "https://minio.security-ops.svc.cluster.local:9000" in patch
    assert "qshield-minio-auth" in patch and "qshield-minio-ca" in patch
    assert "QS_WORM_MODE, value: memory" in server
    egress_policy, ingress_policy = policies
    assert egress_policy["spec"]["podSelector"]["matchLabels"] == {
        "app": "forensics-mcp", "quantumshield.io/network-state": "active",
    }
    rules = egress_policy["spec"]["egress"]
    assert rules[1]["to"] == [{"podSelector": {"matchLabels": {
        "app": "minio", "quantumshield.io/network-state": "active",
    }}}]
    assert rules[1]["ports"] == [{"port": 9000, "protocol": "TCP"}]
    assert len(rules) == 2
    assert rules[0]["to"] == [{
        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
        "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
    }]
    assert rules[0]["ports"] == [{"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}]
    assert ingress_policy["spec"]["podSelector"]["matchLabels"]["app"] == "minio"
    assert ingress_policy["spec"]["policyTypes"] == ["Ingress"]
    assert ingress_policy["spec"]["ingress"][0]["from"] == [{"podSelector": {"matchLabels": {
        "app": "forensics-mcp", "quantumshield.io/network-state": "active",
    }}}]
    assert ingress_policy["spec"]["ingress"][0]["ports"] == [{"port": 9000, "protocol": "TCP"}]


if __name__ == "__main__":
    test_minio_worm_is_opt_in_scoped_and_uses_tls_secrets()
