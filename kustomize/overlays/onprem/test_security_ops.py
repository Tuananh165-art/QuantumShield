import ast
import re
from pathlib import Path

import yaml


def test_security_ops_manifests():
    manifest = Path(__file__).parents[1] / "security-ops" / "security-ops.yaml"
    docs = list(yaml.safe_load_all(manifest.read_text(encoding="utf-8")))
    objects = {(doc["kind"], doc["metadata"]["name"]): doc for doc in docs}
    assert len(docs) == len(objects)
    ports = dict(zip(
        ("ai-agent-orchestrator", "k8s-mcp", "forensics-mcp", "github-mcp", "containment-mcp", "trivy-mcp"),
        (8080, 8000, 8001, 8002, 8003, 8004),
    ))
    commands = {
        "ai-agent-orchestrator": ["/usr/local/bin/python3.14", "-m", "qshield.serve_api"],
        "k8s-mcp": ["/usr/local/bin/python3.14", "-m", "qshield.mcp.k8s_server"],
        "forensics-mcp": ["/usr/local/bin/python3.14", "-m", "qshield.mcp.forensics_server"],
        "github-mcp": ["/usr/local/bin/python3.14", "-m", "qshield.mcp.github_server"],
        "containment-mcp": ["/usr/local/bin/python3.14", "-m", "qshield.mcp.containment_server"],
        "trivy-mcp": ["/usr/local/bin/python3.14", "-m", "qshield.mcp.trivy_server"],
    }
    assert len(set(tuple(command) for command in commands.values())) == len(commands)
    api_clients = {"k8s-mcp", "forensics-mcp", "containment-mcp"}
    for (kind, _), doc in objects.items():
        if kind != "Namespace":
            namespace = "boutique" if kind in {"Role", "RoleBinding"} else "security-ops"
            assert doc["metadata"]["namespace"] == namespace
        assert kind not in {"ClusterRole", "ClusterRoleBinding", "Secret"}

    for name, port in ports.items():
        deployment = objects["Deployment", name]["spec"]
        pod = deployment["template"]["spec"]
        service = objects["Service", name]["spec"]
        container = next(container for container in pod["containers"] if container["name"] == "server")
        assert container["command"] == commands[name]
        if name == "ai-agent-orchestrator":
            assert container.get("args", []) == []
            env = {item["name"]: item for item in container["env"]}
            mcp_names = ("k8s-mcp", "forensics-mcp", "github-mcp", "containment-mcp", "trivy-mcp")
            assert {key: env[f"QS_{key.upper().replace('-', '_')}_TOKEN"]["valueFrom"]["secretKeyRef"]
                    for key in mcp_names} == {
                key: {"name": "qshield-mcp-auth", "key": key} for key in mcp_names
            }
            assert env["LANGGRAPH_STRICT_MSGPACK"]["value"] == "true"
            assert env["QS_CBOM_PATH"]["value"] == "/var/run/qshield-cbom/cbom.json"
            assert env["QS_READINESS_REPORT_PATH"]["value"] == "/var/run/qshield-readiness/report.json"
            assert env["QS_READINESS_TRUST_PATH"]["value"] == "/var/run/qshield-readiness-trust/trust.json"
            assert env["QS_FALCO_FORWARDER_TOKEN"]["valueFrom"]["secretKeyRef"] == {
                "name": "qshield-orchestrator-auth", "key": "falco-forwarder-token",
            }
            assert env["QS_ALERT_WEBHOOK_URL"]["valueFrom"]["secretKeyRef"] == {
                "name": "qshield-alert-webhook", "key": "url", "optional": True,
            }
            cbom_volume, = [volume for volume in pod["volumes"] if volume["name"] == "cbom"]
            assert cbom_volume["configMap"] == {
                "name": "qshield-cbom", "optional": True,
                "items": [{"key": "cbom.json", "path": "cbom.json"}],
            }
            assert {mount["name"]: mount for mount in container["volumeMounts"]}["cbom"] == {
                "name": "cbom", "mountPath": "/var/run/qshield-cbom", "readOnly": True,
            }
            for volume_name, path, config_map, key, filename in (
                ("readiness-report", "/var/run/qshield-readiness", "qshield-readiness-report", "report.json", "report.json"),
                ("readiness-trust", "/var/run/qshield-readiness-trust", "qshield-readiness-trust", "trust.json", "trust.json"),
            ):
                volume, = [item for item in pod["volumes"] if item["name"] == volume_name]
                assert volume["configMap"] == {
                    "name": config_map, "optional": True,
                    "items": [{"key": key, "path": filename}],
                }
                assert {mount["name"]: mount for mount in container["volumeMounts"]}[volume_name] == {
                    "name": volume_name, "mountPath": path, "readOnly": True,
                }
            assert all("readiness-seed" not in str(item) for item in pod["volumes"] + container["volumeMounts"])
        assert service["selector"] == deployment["template"]["metadata"]["labels"]
        assert service["selector"]["quantumshield.io/network-state"] == "active"
        assert pod["serviceAccountName"] == name
        assert objects["ServiceAccount", name]["automountServiceAccountToken"] is False
        assert pod["automountServiceAccountToken"] == (name in api_clients)
        assert pod["securityContext"]["runAsNonRoot"] and container["securityContext"]["readOnlyRootFilesystem"]
        assert container["securityContext"]["allowPrivilegeEscalation"] is False
        assert set(container["resources"]) == {"limits", "requests"}
        assert service["ports"][0]["port"] == container["ports"][0]["containerPort"] == port
        assert all(container[probe]["httpGet"]["port"] == "http" for probe in ["readinessProbe", "livenessProbe"])
        assert container["startupProbe"] == {
            "httpGet": {"path": "/healthz", "port": "http"},
            "periodSeconds": 5,
            "timeoutSeconds": 2,
            "failureThreshold": 60,
        }
        if name != "ai-agent-orchestrator":
            token = next(item for item in container["env"] if item["name"] == "QS_MCP_TOKEN")
            assert token["valueFrom"]["secretKeyRef"] == {"name": "qshield-mcp-auth", "key": name}
            if name == "forensics-mcp":
                worm_modes = [item.get("value") for item in container["env"] if item["name"] == "QS_WORM_MODE"]
                assert worm_modes == ["memory"]
            incoming, = objects["NetworkPolicy", name]["spec"]["ingress"]
            assert incoming["from"] == [{"podSelector": {"matchLabels": {
                "app": "ai-agent-orchestrator", "quantumshield.io/network-state": "active",
            }}}]
            assert incoming["ports"] == [{"port": port, "protocol": "TCP"}]

    root = Path(__file__).parents[3]
    k8s_server = (root / "src/ai-agent-orchestrator/qshield/mcp/k8s_server.py").read_text(encoding="utf-8")
    forensics_server = (root / "src/ai-agent-orchestrator/qshield/mcp/forensics_server.py").read_text(encoding="utf-8")
    runtime = (root / "src/ai-agent-orchestrator/qshield/runtime.py").read_text(encoding="utf-8")
    api = (root / "src/ai-agent-orchestrator/qshield/api.py").read_text(encoding="utf-8")
    inspect_pod = k8s_server.split("def inspect_pod(", 1)[1].split("def verify_isolation_target(", 1)[0]
    assert "def verify_isolation_target(" in k8s_server
    assert "list_namespaced_endpoint_slice(" in k8s_server
    assert 'serve("k8s-mcp", 8000, inspect_pod, verify_isolation_target)' in k8s_server
    assert "read_namespaced_pod_log" not in inspect_pod
    assert "list_namespaced_event" not in inspect_pod
    assert '"verify_isolation_target"' in runtime
    assert 'await verify_isolation_report(report, incident["target"])' in api
    assert 'verification rate limit exceeded' in api
    assert 'mode = os.getenv("QS_WORM_MODE")' in forensics_server
    assert 'QS_WORM_MODE must be explicitly set to memory, s3 or minio' in forensics_server

    grants = {}
    for doc in docs:
        if doc["kind"] == "RoleBinding":
            rules = objects["Role", doc["roleRef"]["name"]]["rules"]
            for subject in doc["subjects"]:
                assert subject["kind"] == "ServiceAccount" and subject["namespace"] == "security-ops"
                grants.setdefault(subject["name"], set()).update(
                    (group, resource, verb) for rule in rules
                    for group in rule["apiGroups"] for resource in rule["resources"]
                    for verb in rule["verbs"]
                )
    forensic_reads = {("", "pods", "get"), ("", "pods/log", "get"), ("", "events", "list")}
    inspector_reads = {("", "pods", "get"), ("discovery.k8s.io", "endpointslices", "list")}
    assert grants == {"k8s-mcp": inspector_reads, "forensics-mcp": forensic_reads,
                      "containment-mcp": {("", "pods", "get"), ("", "pods", "patch")}}
    incoming = objects["NetworkPolicy", "orchestrator"]["spec"]["ingress"][0]["from"]
    assert {peer.get("namespaceSelector", {}).get("matchLabels", {}).get("kubernetes.io/metadata.name")
            for peer in incoming if "namespaceSelector" in peer} >= {"falco", "monitoring"}
    default_deny = objects["NetworkPolicy", "default-deny"]["spec"]
    assert default_deny == {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}
    orchestrator_policy = objects["NetworkPolicy", "orchestrator"]["spec"]
    assert orchestrator_policy["policyTypes"] == ["Ingress", "Egress"]
    assert len(orchestrator_policy["egress"]) == 6
    dns_rule, *mcp_rules = orchestrator_policy["egress"]
    assert dns_rule == {
        "to": [{
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
            "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
        }],
        "ports": [{"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}],
    }
    assert [rule["to"][0]["podSelector"]["matchLabels"]["app"] for rule in mcp_rules] == [
        "k8s-mcp", "forensics-mcp", "github-mcp", "containment-mcp", "trivy-mcp",
    ]
    assert [rule["ports"] for rule in mcp_rules] == [
        [{"port": port, "protocol": "TCP"}] for port in (8000, 8001, 8002, 8003, 8004)
    ]
    probe = objects["NetworkPolicy", "packet-probe-egress"]["spec"]
    assert probe["podSelector"]["matchLabels"] == {
        "app": "qshield-packet-probe", "quantumshield.io/network-state": "active",
    }
    assert probe["egress"][0]["to"] == [{
        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "boutique"}},
        "podSelector": {"matchLabels": {"app": "paymentservice"}},
    }]
    probe_ingress = objects["NetworkPolicy", "packet-probe-ingress"]["spec"]
    assert probe_ingress["policyTypes"] == ["Ingress"]
    assert probe_ingress["podSelector"]["matchLabels"] == probe["podSelector"]["matchLabels"]
    # The temporary sink must receive attempts from the quarantined target to test target egress.
    assert probe_ingress["ingress"] == [{
        "from": [{
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "boutique"}},
            "podSelector": {"matchLabels": {"app": "paymentservice"}},
        }],
        "ports": [{"port": 15005, "protocol": "TCP"}],
    }]
    trivy_container, = objects["Deployment", "trivy-mcp"]["spec"]["template"]["spec"]["containers"]
    trivy_volume, = [volume for volume in objects["Deployment", "trivy-mcp"]["spec"]["template"]["spec"]["volumes"]
                     if volume["name"] == "scan-report"]
    assert trivy_volume["configMap"]["name"] == "qshield-trivy-report"
    assert trivy_volume["configMap"]["items"] == [{"key": "trivy-summary.json", "path": "trivy-summary.json"}]
    assert trivy_container["volumeMounts"][0]["readOnly"] is True


def test_falco_chart_forwards_events_with_secret_header_to_orchestrator():
    root = Path(__file__).parents[2] / "security" / "falco"
    sidekick_values_text = (root / "falcosidekick-values.yaml").read_text(encoding="utf-8")
    sidekick = yaml.safe_load(sidekick_values_text)
    assert sidekick["image"]["digest"] == (
        "sha256:e6bdad486680adc63dd2ace80f9d237bf9784ab9774b4e20e4eeb53b246668c6"
    )
    assert sidekick["image"]["variant"] == "slim"
    assert sidekick["test"]["image"]["tag"] == (
        "8.11.1@sha256:c1fe1679c34d9784c1b0d1e5f62ac0a79fca01fb6377cdd33e90473c6f9f9a69"
    )
    assert sidekick["ui"]["enabled"] is False
    assert sidekick["config"]["runtime_defaults"]["minimum_priority"] == "warning"
    assert sidekick["podLabels"] == {"quantumshield.io/network-state": "active"}
    assert sidekick["secrets"] == ["qshield-falco-webhook-auth"]
    assert sidekick["outputs"]["webhook"]["host"] == "http://ai-agent-orchestrator.security-ops.svc:8080"
    assert sidekick["outputs"]["webhook"]["endpoint"] == "/webhook/falcosidekick"
    assert sidekick["outputs"]["webhook"]["headers"]["X-QuantumShield-Falco-Token"]["files"] == [
        "/etc/falcosidekick/secrets/qshield-falco-webhook-auth/falco-forwarder-token",
    ]
    falco = yaml.safe_load((root / "falco-values.yaml").read_text(encoding="utf-8"))
    assert falco["image"]["tag"] == (
        "0.45.2@sha256:1562a643953f938e02f47319b5214d93a235f11f646d60e9b8a516fd5a64698e"
    )
    assert falco["driver"]["kind"] == "modern_ebpf"
    assert falco["driver"]["modernEbpf"]["leastPrivileged"] is True
    assert falco["driver"]["loader"]["enabled"] is False
    assert falco["falcoctl"]["image"]["tag"] == (
        "0.14.3@sha256:2230fb4802aafe09455b58d38f8f1faedd8f09f042e9a18fffd397e63488c023"
    )
    assert falco["falco"]["http_output"] == {
        "enabled": True, "url": "http://falcosidekick.falco.svc:2801",
    }
    assert "falco-webhook-secret" not in sidekick_values_text


def test_onprem_cilium_policy_limits_control_plane_egress_to_mcp_callers():
    overlay = Path(__file__).parents[1]
    local_base = yaml.safe_load((overlay / "local-base" / "kustomization.yaml").read_text(encoding="utf-8"))
    aws_resources = yaml.safe_load((overlay / "aws" / "kustomization.yaml").read_text(encoding="utf-8"))["resources"]
    manifest = yaml.safe_load((overlay / "local-base" / "cilium-kube-api.yaml").read_text(encoding="utf-8"))
    assert "cilium-kube-api.yaml" in local_base["resources"]
    assert "cilium-kube-api.yaml" not in aws_resources
    assert manifest["apiVersion"] == "cilium.io/v2"
    assert manifest["kind"] == "CiliumNetworkPolicy"
    assert manifest["metadata"]["namespace"] == "security-ops"
    selector = manifest["spec"]["endpointSelector"]
    assert selector["matchLabels"] == {"quantumshield.io/network-state": "active"}
    assert selector["matchExpressions"] == [{
        "key": "app", "operator": "In", "values": ["k8s-mcp", "forensics-mcp", "containment-mcp"],
    }]
    rule, = manifest["spec"]["egress"]
    assert rule["toEntities"] == ["kube-apiserver"]
    assert rule["toPorts"] == [{"ports": [
        {"port": "443", "protocol": "TCP"}, {"port": "6443", "protocol": "TCP"},
    ]}]


def test_onprem_approval_webhook_egress_uses_cilium_fqdn_allowlist():
    overlay = Path(__file__).parents[1]
    local = yaml.safe_load((overlay / "local-base" / "kustomization.yaml").read_text(encoding="utf-8"))
    assert "cilium-alert-egress.yaml" in local["resources"]
    aws = yaml.safe_load((overlay / "aws" / "kustomization.yaml").read_text(encoding="utf-8"))
    assert "cilium-alert-egress.yaml" not in aws["resources"]
    security_ops = list(yaml.safe_load_all(
        (overlay / "security-ops" / "security-ops.yaml").read_text(encoding="utf-8")
    ))
    orchestrator = next(item for item in security_ops
                        if item["kind"] == "NetworkPolicy" and item["metadata"]["name"] == "orchestrator")
    dns_rule, = [rule for rule in orchestrator["spec"]["egress"]
                 if {port["port"] for port in rule.get("ports", [])} == {53}]
    assert dns_rule["to"] == [{
        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
        "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
    }]
    assert all(53 not in {port["port"] for port in rule.get("ports", [])}
               for rule in orchestrator["spec"]["egress"] if rule is not dns_rule)
    policy = yaml.safe_load((overlay / "local-base" / "cilium-alert-egress.yaml").read_text(encoding="utf-8"))
    assert policy["kind"] == "CiliumNetworkPolicy"
    assert policy["metadata"]["namespace"] == "security-ops"
    assert policy["spec"]["endpointSelector"]["matchLabels"] == {
        "app": "ai-agent-orchestrator", "quantumshield.io/network-state": "active",
    }
    dns_rule, https_rule = policy["spec"]["egress"]
    assert dns_rule["toEndpoints"] == [{"matchLabels": {
        "k8s:io.kubernetes.pod.namespace": "kube-system", "k8s:k8s-app": "kube-dns",
    }}]
    assert dns_rule["toPorts"][0]["rules"]["dns"] == [
        {"matchName": "hooks.slack.com"}, {"matchName": "discord.com"},
        {"matchPattern": "*.security-ops.svc"},
        {"matchPattern": "*.security-ops.svc.cluster.local"},
    ]
    assert https_rule["toFQDNs"] == [
        {"matchName": "hooks.slack.com"}, {"matchName": "discord.com"},
    ]
    assert https_rule["toPorts"] == [{"ports": [{"port": "443", "protocol": "TCP"}]}]
    bootstrap = (Path(__file__).parents[3] / "scripts/setup-local-cluster.ps1").read_text(encoding="utf-8")
    assert "--set l7Proxy=true" in bootstrap


def test_local_checkpoint_volume_has_a_kind_only_static_binding():
    overlay = Path(__file__).parents[1]
    local = overlay / "local-base" / "kustomization.yaml"
    local_base = overlay / "local-base"
    pv_path = local_base / "kind-qshield-pv.yaml"
    pvc_patch_path = local_base / "kind-qshield-pvc-patch.yaml"
    if not (pv_path.exists() and pvc_patch_path.exists()):
        raise AssertionError("local kind checkpoint volume manifests are missing")
    local_resources = yaml.safe_load(local.read_text(encoding="utf-8"))
    assert "kind-qshield-pv.yaml" in local_resources["resources"]
    patches = local_resources.get("patches", [])
    assert any(patch.get("path") == "kind-qshield-pvc-patch.yaml" for patch in patches)
    pv = yaml.safe_load(pv_path.read_text(encoding="utf-8"))
    assert pv["apiVersion"] == "v1" and pv["kind"] == "PersistentVolume"
    assert pv["metadata"]["name"] == "qshield-kind"
    assert pv["spec"]["storageClassName"] == "qshield-kind"
    assert pv["spec"]["persistentVolumeReclaimPolicy"] == "Retain"
    assert pv["spec"]["local"] == {"path": "/var/local-path-provisioner/qshield"}
    assert pv["spec"]["nodeAffinity"]["required"]["nodeSelectorTerms"][0]["matchExpressions"] == [{
        "key": "kubernetes.io/hostname", "operator": "In", "values": ["quantumshield-worker"],
    }]
    root = Path(__file__).parents[3]
    bootstrap = (root / "scripts/setup-local-cluster.ps1").read_text(encoding="utf-8")
    kind_config = yaml.safe_load((overlay / "onprem/kind-cluster.yaml").read_text(encoding="utf-8"))
    assert "$clusterName = 'quantumshield'" in bootstrap
    assert '$workerNode = "$clusterName-worker"' in bootstrap
    assert len(kind_config["nodes"]) == 3 and kind_config["nodes"][1]["role"] == "worker"
    pvc_patch = yaml.safe_load(pvc_patch_path.read_text(encoding="utf-8"))
    assert pvc_patch["metadata"]["namespace"] == "security-ops"
    assert pvc_patch["spec"]["storageClassName"] == "qshield-kind"
    state_check = (root / "scripts/test-local-state-volume.ps1").read_text(encoding="utf-8")
    assert "if ($Context -cne 'kind-quantumshield')" in state_check
    assert "deployment/ai-agent-orchestrator" in state_check
    assert "os.O_EXCL" in state_check
    assert "marker-persisted" in state_check and "p.stat().st_uid==10001" in state_check
    assert "securityContext.fsGroup -ne $null" in state_check
    assert "stat.S_IMODE(d.st_mode)==0o700" in state_check
    assert "@('rollout', 'status', 'deployment/ai-agent-orchestrator'" in state_check
    assert "p.unlink()" in state_check
    embedded = [
        re.search(r'^\$pythonWrite = @"\r?\n(.*?)\r?\n"@$', state_check, re.MULTILINE | re.DOTALL),
        re.search(r'^\$pythonVerify = "([^"]+)"$', state_check, re.MULTILINE),
        re.search(r'^\$pythonDelete = "([^"]+)"$', state_check, re.MULTILINE),
    ]
    assert all(embedded), "marker Python commands are missing"
    for command in embedded:
        source = command.group(1).replace("$markerPath", "/var/lib/qshield/.marker").replace("$markerValue", "marker-value")
        ast.parse(source)


def test_local_orchestrator_volume_keeps_file_modes_private():
    import subprocess

    local_overlay = Path(__file__).parents[1] / "local-base"
    rendered = subprocess.run(
        ["kubectl", "kustomize", str(local_overlay)],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    documents = [item for item in yaml.safe_load_all(rendered) if item]
    deployment = next(
        item
        for item in documents
        if item.get("kind") == "Deployment"
        and item.get("metadata", {}).get("name") == "ai-agent-orchestrator"
    )
    security_context = deployment["spec"]["template"]["spec"]["securityContext"]
    assert security_context["runAsUser"] == 10001
    assert "fsGroup" not in security_context
    approval_volume = next(
        volume for volume in deployment["spec"]["template"]["spec"]["volumes"]
        if volume["name"] == "approval-key"
    )
    assert approval_volume["secret"]["defaultMode"] == 0o444


if __name__ == "__main__":
    test_security_ops_manifests()
    test_falco_chart_forwards_events_with_secret_header_to_orchestrator()
    test_onprem_cilium_policy_limits_control_plane_egress_to_mcp_callers()
    test_onprem_approval_webhook_egress_uses_cilium_fqdn_allowlist()
    test_local_checkpoint_volume_has_a_kind_only_static_binding()
