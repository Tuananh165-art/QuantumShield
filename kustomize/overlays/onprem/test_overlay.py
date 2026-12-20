import subprocess
from pathlib import Path

import yaml


def test_boutique_routes():
    overlay = Path(__file__).resolve().parent
    rendered = subprocess.check_output(["kubectl", "kustomize", str(overlay)])
    resources = list(yaml.safe_load_all(rendered))
    state = "quantumshield.io/network-state"

    def specs(kind):
        return {r["metadata"]["name"]: r["spec"] for r in resources
                if r["kind"] == kind and r["metadata"].get("namespace") == "boutique"}

    deployments, services = specs("Deployment"), specs("Service")
    boutique_apps = {"frontend", "cartservice", "checkoutservice", "currencyservice", "emailservice",
                     "paymentservice", "productcatalogservice", "recommendationservice", "redis-cart", "shippingservice"}
    assert boutique_apps <= deployments.keys()
    assert deployments["paymentservice"]["replicas"] == 2
    payment = deployments["paymentservice"]["template"]["spec"]
    honey_volume, = [volume for volume in payment["volumes"] if volume["name"] == "honey-secret"]
    assert honey_volume["secret"] == {"secretName": "paymentservice-honey-secret", "defaultMode": 292}
    payment_container = next(container for container in payment["containers"] if container["name"] == "server")
    honey_mount, = [mount for mount in payment_container["volumeMounts"] if mount["name"] == "honey-secret"]
    assert honey_mount == {
        "name": "honey-secret", "mountPath": "/usr/src/app/.env.backup",
        "subPath": ".env.backup", "readOnly": True,
    }
    honey_secret, = [resource for resource in resources
                     if resource["kind"] == "Secret" and resource["metadata"]["name"] == "paymentservice-honey-secret"]
    assert not any(resource["kind"] == "ConfigMap" and resource["metadata"]["name"] == "paymentservice-honey-secret"
                   for resource in resources)
    assert honey_secret["immutable"] is True
    assert honey_secret["type"] == "Opaque"
    assert honey_secret["stringData"] == {".env.backup": "QUANTUMSHIELD_HONEY_SECRET=SIMULATED_NOT_A_CREDENTIAL"}
    frontend = deployments["frontend"]["template"]["spec"]["containers"][0]
    assert frontend["image"] == "quantumshield/frontend:local-v1"
    local_services = (
        "cartservice", "checkoutservice", "currencyservice", "emailservice", "frontend",
        "paymentservice", "productcatalogservice", "recommendationservice", "shippingservice",
    )
    for name in local_services:
        container, = deployments[name]["template"]["spec"]["containers"]
        assert container["image"] == f"quantumshield/{name}:local-v1"
        assert container["imagePullPolicy"] == "Never"
    assert all(
        "docker.pkg.dev" not in container["image"]
        for deployment in deployments.values()
        for container in deployment["template"]["spec"]["containers"]
    )
    local_image_script = overlay.parents[2] / "scripts" / "build-local-images.ps1"
    image_builder = local_image_script.read_text(encoding="utf-8")
    assert all(f"Name = '{name}'" in image_builder for name in (*local_services, "ai-agent-orchestrator"))
    root = overlay.parents[2]
    expected_contexts = {
        "cartservice": ("src/cartservice/src/Dockerfile", "src/cartservice/src"),
        "checkoutservice": ("src/checkoutservice/Dockerfile", "src/checkoutservice"),
        "currencyservice": ("src/currencyservice/Dockerfile", "src/currencyservice"),
        "emailservice": ("src/emailservice/Dockerfile", "src/emailservice"),
        "frontend": ("src/frontend/Dockerfile", "src/frontend"),
        "paymentservice": ("src/paymentservice/Dockerfile", "src/paymentservice"),
        "productcatalogservice": ("src/productcatalogservice/Dockerfile", "src/productcatalogservice"),
        "recommendationservice": ("src/recommendationservice/Dockerfile", "src/recommendationservice"),
        "shippingservice": ("src/shippingservice/Dockerfile", "src/shippingservice"),
        "ai-agent-orchestrator": ("src/ai-agent-orchestrator/Dockerfile", "src/ai-agent-orchestrator"),
    }
    for name, (dockerfile, context) in expected_contexts.items():
        assert (root / dockerfile).is_file() and (root / context).is_dir()
        assert f"Name = '{name}'; Dockerfile = '{dockerfile}'; Context = '{context}'" in image_builder
    assert "kind-quantumshield" in image_builder and "KindCommand.Source load docker-image @imageArguments" in image_builder
    input_check = image_builder.index("Test-Path -LiteralPath $dockerfile")
    preflight_failure = image_builder.find("Build inputs are missing (")
    assert preflight_failure >= 0, "Missing build inputs must fail before any local image is built."
    image_list = image_builder.index("$images = [System.Collections.Generic.List[string]]::new()")
    docker_build = image_builder.index("& $DockerCommand.Source build --pull=false")
    assert input_check < preflight_failure < image_list < docker_build
    assert "DockerCommand.Source build --pull=false --platform linux/amd64" in image_builder
    base_preflight = image_builder.index("Assert-QsLocalBaseImagesCached $root $services $docker")
    build_invocation = image_builder.index("Invoke-QsBuildAndLoadLocalImages $root $services $docker $kind")
    assert input_check < base_preflight < build_invocation
    assert "Pinned base images are not cached" in image_builder
    assert "docker push" not in image_builder
    flags = {var["name"]: var.get("value") for var in frontend["env"]}
    assert flags["ENABLE_ADSERVICE"] == "false" and "AD_SERVICE_ADDR" not in flags
    assert flags["SECURE_COOKIES"] == "false"
    for name in ("adservice", "loadgenerator", "frontend-external"):
        assert all(r["metadata"]["name"] != name for r in resources)
    for name in boutique_apps:
        deployment = deployments[name]
        assert deployment["selector"] == {"matchLabels": {"app": name}}
        assert deployment["template"]["metadata"]["labels"][state] == "active"
        assert services[name]["selector"] == {"app": name, state: "active"}

    ingress, egress = set(), set()
    callers = {"frontend", "checkoutservice", "recommendationservice", "cartservice"}
    policies = specs("NetworkPolicy")
    deny = policies.pop("default-deny")
    assert deny["podSelector"] == {} and set(deny["policyTypes"]) == {"Ingress", "Egress"}
    assert not deny.get("ingress") and not deny.get("egress")
    dns = policies["allow-service-dns"]
    assert dns["podSelector"] == {"matchLabels": {state: "active"}}
    assert len(dns["egress"]) == 1 and "namespaceSelector" in dns["egress"][0]["to"][0]
    for policy in policies.values():
        subject = policy["podSelector"]["matchLabels"]
        assert subject[state] == "active"
        for direction, peer_key, edges in [("ingress", "from", ingress), ("egress", "to", egress)]:
            for rule in policy.get(direction, []):
                assert rule["ports"] and rule[peer_key]
                for peer in rule[peer_key]:
                    selector = peer["podSelector"]
                    if "namespaceSelector" in peer:
                        namespace = peer["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"]
                        if namespace == "kube-system":
                            assert selector["matchLabels"] == {"k8s-app": "kube-dns"}
                            assert selector["matchExpressions"] == [{"key": state, "operator": "NotIn", "values": ["quarantined"]}]
                            assert {(p["port"], p["protocol"]) for p in rule["ports"]} == {(53, "TCP"), (53, "UDP")}
                            continue
                        assert namespace == "security-ops"
                        assert selector["matchLabels"] == {"app": "qshield-packet-probe", state: "active"}
                        if direction == "ingress":
                            assert {(p["port"], p["protocol"]) for p in rule["ports"]} == {(50051, "TCP")}
                            edges.add(("qshield-packet-probe", "paymentservice", 50051))
                        else:
                            assert {(p["port"], p["protocol"]) for p in rule["ports"]} == {(15005, "TCP")}
                            edges.add(("paymentservice", "qshield-packet-probe", 15005))
                        continue
                    assert selector["matchLabels"][state] == "active"
                    for port in rule["ports"]:
                        assert port["protocol"] == "TCP"
                        app = selector["matchLabels"]["app"]
                        edge = (app, subject["app"]) if direction == "ingress" else (subject["app"], app)
                        edges.add((*edge, port["port"]))

    expected = set()
    for caller in callers:
        container = deployments[caller]["template"]["spec"]["containers"][0]
        for var in container["env"]:
            target = var.get("value", "").split(":")[0]
            if target in services:
                port = services[target]["ports"][0]["targetPort"]
                expected.add((caller, target, port))
    assert expected | {("paymentservice", "qshield-packet-probe", 15005)} == egress
    assert expected | {("pqc-nginx", "frontend", 8080), ("qshield-packet-probe", "paymentservice", 50051)} == ingress


if __name__ == "__main__":
    test_boutique_routes()
