from pathlib import Path
import subprocess

import yaml


def test_cloudflared_is_opt_in_pq_only_and_network_scoped():
    root = Path(__file__).parent
    overlay = yaml.safe_load((root / "kustomization.yaml").read_text(encoding="utf-8"))
    assert "../onprem" in overlay["resources"]
    assert overlay["components"] == ["../../components/cloudflared"]
    subprocess.check_output(["kubectl", "kustomize", str(root)])

    manifest = root.parents[1] / "components" / "cloudflared" / "cloudflared.yaml"
    docs = list(yaml.safe_load_all(manifest.read_text(encoding="utf-8")))
    objects = {(doc["kind"], doc["metadata"]["name"]): doc for doc in docs}
    assert {doc["metadata"]["namespace"] for doc in docs} == {"boutique"}

    account = objects["ServiceAccount", "cloudflared"]
    assert account["automountServiceAccountToken"] is False
    deployment = objects["Deployment", "cloudflared"]["spec"]
    pod = deployment["template"]
    container, = pod["spec"]["containers"]
    assert deployment["replicas"] == 1
    assert pod["metadata"]["labels"] == {
        "app": "cloudflared", "quantumshield.io/network-state": "active",
    }
    assert container["image"].endswith(
        "@sha256:9279d09c5f587cdbab2ae8caceb5ea6a9b887e003973d8af2056177e51ff5640"
    )
    assert container["command"][-2:] == ["run", "--post-quantum"]
    assert container["command"][container["command"].index("--protocol") + 1] == "quic"
    assert container["env"] == [{
        "name": "TUNNEL_TOKEN",
        "valueFrom": {"secretKeyRef": {"name": "cloudflare-tunnel-token", "key": "token"}},
    }]
    assert container["readinessProbe"]["httpGet"] == {"path": "/ready", "port": "metrics"}
    assert pod["spec"]["automountServiceAccountToken"] is False
    assert pod["spec"]["securityContext"]["runAsNonRoot"] is True
    assert container["securityContext"]["readOnlyRootFilesystem"] is True

    frontend_ingress = objects["NetworkPolicy", "allow-cloudflared-to-frontend"]["spec"]
    assert frontend_ingress["policyTypes"] == ["Ingress"]
    assert frontend_ingress["ingress"] == [{
        "from": [{"podSelector": {"matchLabels": {
            "app": "cloudflared", "quantumshield.io/network-state": "active",
        }}}],
        "ports": [{"port": 8080, "protocol": "TCP"}],
    }]

    egress = objects["NetworkPolicy", "cloudflared-egress"]["spec"]
    assert egress["podSelector"]["matchLabels"]["app"] == "cloudflared"
    assert egress["policyTypes"] == ["Egress"]
    assert egress["egress"][0]["ports"] == [
        {"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"},
    ]
    tunnel_rule = egress["egress"][1]
    cidrs = {peer["ipBlock"]["cidr"] for peer in tunnel_rule["to"]}
    assert len(cidrs) == 40
    assert not cidrs.intersection({"0.0.0.0/0", "::/0"})
    assert tunnel_rule["ports"] == [{"port": 7844, "protocol": "UDP"}]


if __name__ == "__main__":
    test_cloudflared_is_opt_in_pq_only_and_network_scoped()
