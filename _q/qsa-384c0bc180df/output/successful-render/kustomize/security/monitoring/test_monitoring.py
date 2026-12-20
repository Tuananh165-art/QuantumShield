import json
from pathlib import Path

import yaml


def test_lightweight_private_prometheus_and_grafana_monitoring_contract():
    root = Path(__file__).resolve().parent
    resources = [
        item
        for path in root.glob("*.yaml")
        for item in yaml.safe_load_all(path.read_text(encoding="utf-8"))
        if item and item.get("kind") != "Kustomization"
    ]
    by_name = {(item["kind"], item["metadata"]["name"]): item for item in resources}

    namespace = by_name[("Namespace", "monitoring")]
    assert namespace["metadata"]["name"] == "monitoring"
    prometheus_config = by_name[("ConfigMap", "quantumshield-prometheus-config")]["data"]["prometheus.yml"]
    prometheus = yaml.safe_load(prometheus_config)
    assert prometheus["scrape_configs"][0]["static_configs"][0]["targets"] == [
        "ai-agent-orchestrator.security-ops.svc.cluster.local:8080"
    ]
    keep_metrics = prometheus["scrape_configs"][0]["metric_relabel_configs"][0]
    assert keep_metrics["action"] == "keep"
    assert "forensics_signed_total" in keep_metrics["regex"]
    assert "readiness_slot_verified" in keep_metrics["regex"]
    keep_labels = prometheus["scrape_configs"][0]["metric_relabel_configs"][1]
    assert keep_labels["action"] == "labelkeep"
    assert "slot" in keep_labels["regex"]
    assert "category" in keep_labels["regex"]
    assert "weight" in keep_labels["regex"]

    deployments = {
        name: by_name[("Deployment", name)]
        for name in ("prometheus", "grafana")
    }
    for deployment in deployments.values():
        pod_spec = deployment["spec"]["template"]["spec"]
        assert pod_spec["automountServiceAccountToken"] is False
        assert pod_spec["securityContext"]["runAsNonRoot"] is True
        container = pod_spec["containers"][0]
        assert "@sha256:" in container["image"]
        assert container["securityContext"]["readOnlyRootFilesystem"] is True
    grafana_image = deployments["grafana"]["spec"]["template"]["spec"]["containers"][0]["image"]
    assert grafana_image == (
        "grafana/grafana:13.4.0@sha256:0dcf4655bb133fe9f477dadc16c89b28d3da234b4598221ea693c391ac0d68b2"
    )
    publisher = (root.parents[2] / "scripts" / "publish-aws-ecr-images.ps1").read_text(encoding="utf-8")
    assert grafana_image in publisher
    assert deployments["prometheus"]["spec"]["template"]["spec"]["containers"][0]["resources"]["limits"]["memory"] == "256Mi"
    assert deployments["grafana"]["spec"]["template"]["spec"]["containers"][0]["env"]
    grafana_env = deployments["grafana"]["spec"]["template"]["spec"]["containers"][0]["env"]
    password_env = next(item for item in grafana_env if item["name"] == "GF_SECURITY_ADMIN_PASSWORD")
    assert password_env["valueFrom"]["secretKeyRef"] == {
        "name": "quantumshield-grafana-auth",
        "key": "admin-password",
    }
    grafana_mounts = {
        item["subPath"]: item["mountPath"]
        for item in deployments["grafana"]["spec"]["template"]["spec"]["containers"][0]["volumeMounts"]
        if item.get("subPath")
    }
    assert grafana_mounts == {
        "datasource.yaml": "/etc/grafana/provisioning/datasources/datasource.yaml",
        "dashboard-provider.yaml": "/etc/grafana/provisioning/dashboards/dashboard-provider.yaml",
    }
    grafana_container = deployments["grafana"]["spec"]["template"]["spec"]["containers"][0]
    startup_probe = grafana_container["startupProbe"]
    assert startup_probe["httpGet"] == {"path": "/api/health", "port": "http"}
    assert startup_probe["periodSeconds"] * startup_probe["failureThreshold"] >= 180
    assert grafana_container["resources"]["requests"]["memory"] == "256Mi"
    assert grafana_container["resources"]["limits"]["memory"] == "512Mi"

    grafana_service = by_name[("Service", "grafana")]
    assert grafana_service["spec"].get("type", "ClusterIP") == "ClusterIP"
    provisioning = by_name[("ConfigMap", "quantumshield-grafana-provisioning")]["data"]
    dashboard = json.loads(provisioning["quantumshield-dashboard.json"])
    assert dashboard["uid"] == "quantumshield-readiness"
    assert {panel["title"] for panel in dashboard["panels"]} >= {
        "Quantum Readiness Score (signed measurement)",
        "CBOM evidence coverage",
        "Latest trusted runtime coverage",
        "Runtime proof by fixed slot",
        "Forensics evidence signatures",
        "Incidents",
        "Pods isolated",
    }
    slot_panel = next(panel for panel in dashboard["panels"] if panel["title"] == "Runtime proof by fixed slot")
    assert slot_panel["type"] == "table"
    assert slot_panel["targets"][0]["expr"] == "quantumshield_readiness_slot_verified"

    policies = {
        item["metadata"]["name"]: item["spec"]
        for item in resources
        if item["kind"] == "NetworkPolicy"
    }
    assert policies["default-deny"]["policyTypes"] == ["Ingress", "Egress"]
    assert policies["prometheus-egress"]["egress"]
    assert policies["grafana-egress"]["egress"]
    digest_policy = (root.parent / "kyverno" / "require-image-digest.yaml").read_text(encoding="utf-8")
    assert "monitoring" in digest_policy
    secret_generator = (root.parents[2] / "scripts" / "new-qshield-local-secrets.ps1").read_text(encoding="utf-8")
    assert "grafana-admin-password" in secret_generator


if __name__ == "__main__":
    test_lightweight_private_prometheus_and_grafana_monitoring_contract()
