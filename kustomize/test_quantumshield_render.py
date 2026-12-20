import subprocess
from pathlib import Path

import yaml


def test_aggregate_keeps_application_security_and_monitoring_namespaces_separate():
    root = Path(__file__).resolve().parent
    rendered = subprocess.check_output(["kubectl", "kustomize", str(root)])
    resources = list(yaml.safe_load_all(rendered))
    namespaced = [
        resource
        for resource in resources
        if resource and resource.get("kind") != "Namespace" and resource.get("metadata", {}).get("namespace")
    ]

    assert any(resource["kind"] == "Namespace" and resource["metadata"]["name"] == "boutique" for resource in resources)
    assert any(resource["kind"] == "Namespace" and resource["metadata"]["name"] == "security-ops" for resource in resources)
    assert {resource["metadata"]["namespace"] for resource in namespaced} == {"boutique", "security-ops", "monitoring"}
    local_pv = next(resource for resource in resources if resource["kind"] == "PersistentVolume" and resource["metadata"]["name"] == "qshield-kind")
    local_pvc = next(resource for resource in resources if resource["kind"] == "PersistentVolumeClaim" and resource["metadata"]["name"] == "orchestrator-data")
    assert local_pv["spec"]["storageClassName"] == local_pvc["spec"]["storageClassName"] == "qshield-kind"
    assert local_pv["spec"]["nodeAffinity"]["required"]["nodeSelectorTerms"][0]["matchExpressions"][0]["values"] == ["quantumshield-worker"]

    roles = {resource["metadata"]["name"]: resource for resource in resources if resource["kind"] == "Role"}
    containment = roles["qshield-containment"]["rules"]
    assert containment == [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "patch"]}]
    assert all("secrets" not in rule["resources"] for role in roles.values() for rule in role["rules"])


def test_demo_canary_resources_are_individually_marked_for_safe_reset():
    root = Path(__file__).resolve().parent.parent
    resources = [r for r in yaml.safe_load_all((root / "kustomize/security/falco/canary.yaml").read_text()) if r]
    assert {(r["kind"], r["metadata"]["name"]) for r in resources} == {
        ("ConfigMap", "quantumshield-canary-marker"),
        ("Pod", "quantumshield-canary"),
    }
    for resource in resources:
        assert resource["metadata"]["namespace"] == "boutique"
        assert resource["metadata"]["labels"]["app"] == "quantumshield-canary"
        assert resource["metadata"]["annotations"]["quantumshield.io/demo"] == "true"
    marker = next(r for r in resources if r["kind"] == "ConfigMap")
    assert marker["immutable"] is True
    assert marker["data"]["marker"] == "public QuantumShield test marker"


def test_onprem_application_overlay_keeps_its_boutique_namespace():
    root = Path(__file__).resolve().parent
    rendered = subprocess.check_output(["kubectl", "kustomize", str(root / "overlays/onprem")], text=True)
    resources = [item for item in yaml.safe_load_all(rendered) if item]
    deployments = [item for item in resources if item.get("kind") == "Deployment"]
    assert deployments and all(item["metadata"]["namespace"] == "boutique" for item in deployments)


if __name__ == "__main__":
    test_aggregate_keeps_application_security_and_monitoring_namespaces_separate()
    test_demo_canary_resources_are_individually_marked_for_safe_reset()
    test_onprem_application_overlay_keeps_its_boutique_namespace()
