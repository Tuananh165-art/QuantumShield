import ipaddress
from pathlib import Path
import re
import subprocess

import yaml


ROOT = Path(__file__).resolve().parents[2]


def test_aws_overlay_overrides_onprem_never_pull_for_boutique_deployments():
    rendered = subprocess.check_output(
        ["kubectl", "kustomize", str(ROOT / "kustomize/overlays/aws")], text=True
    )
    resources = [item for item in yaml.safe_load_all(rendered) if item]
    boutique = [
        item for item in resources
        if item.get("kind") == "Deployment" and item["metadata"].get("namespace") == "boutique"
    ]
    assert boutique
    assert all(
        container.get("imagePullPolicy") == "IfNotPresent"
        for deployment in boutique
        for container in deployment["spec"]["template"]["spec"]["containers"]
    )


def test_kyverno_application_uses_server_side_apply_for_large_crds():
    application = yaml.safe_load((ROOT / "argocd/apps/kyverno.yaml").read_text(encoding="utf-8"))
    options = application["spec"]["syncPolicy"]["syncOptions"]
    assert "ServerSideApply=true" in options


def test_aws_overlay_uses_eks_storage_and_an_explicit_image_digest_placeholder():
    rendered = subprocess.check_output(
        ["kubectl", "kustomize", str(ROOT / "kustomize/overlays/aws")], text=True
    )
    resources = [item for item in yaml.safe_load_all(rendered) if item]
    assert not any(item.get("kind") == "CiliumNetworkPolicy" for item in resources)
    assert not any(item.get("kind") == "PersistentVolume" and item.get("metadata", {}).get("name") == "qshield-kind" for item in resources)
    pvc = next(item for item in resources if item.get("kind") == "PersistentVolumeClaim" and item["metadata"]["name"] == "orchestrator-data")
    assert pvc["spec"]["storageClassName"] == "gp3"
    deployments = [item for item in resources if item.get("kind") == "Deployment" and item["metadata"].get("namespace") == "security-ops"]
    assert len(deployments) == 6
    for deployment in deployments:
        container = deployment["spec"]["template"]["spec"]["containers"][0]
        assert container["imagePullPolicy"] == "IfNotPresent"
        assert re.fullmatch(
            r"(?:replace-with-ecr-registry\.invalid|[0-9]{12}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com)/quantumshield/ai-agent-orchestrator@sha256:[a-f0-9]{64}",
            container["image"],
        )
    expected_cluster_bound = {"ai-agent-orchestrator", "k8s-mcp", "forensics-mcp", "containment-mcp"}
    for deployment in deployments:
        if deployment["metadata"]["name"] in expected_cluster_bound:
            container = deployment["spec"]["template"]["spec"]["containers"][0]
            env = {item["name"]: item.get("value") for item in container["env"]}
            assert re.fullmatch(
                r"(?:replace-with-eks-cluster-name|[a-z][a-z0-9-]{0,99})",
                env["QS_CLUSTER_ID"],
            )
    boutique_images = [
        container["image"]
        for deployment in resources
        if deployment.get("kind") == "Deployment" and deployment["metadata"].get("namespace") == "boutique"
        for container in deployment["spec"]["template"]["spec"]["containers"]
    ]
    expected_repositories = {
        "cartservice", "checkoutservice", "currencyservice", "emailservice", "frontend",
        "paymentservice", "productcatalogservice", "recommendationservice", "redis", "shippingservice",
    }
    actual_repositories = set()
    for image in boutique_images:
        match = re.fullmatch(
            r"(?:replace-with-ecr-registry\.invalid|[0-9]{12}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com)/quantumshield/([a-z0-9-]+)@sha256:[a-f0-9]{64}",
            image,
        )
        assert match, image
        actual_repositories.add(match.group(1))
    assert actual_repositories == expected_repositories
    frontend = next(
        item for item in resources
        if item.get("kind") == "Deployment" and item["metadata"].get("namespace") == "boutique"
        and item["metadata"]["name"] == "frontend"
    )
    frontend_env = {
        item["name"]: item.get("value")
        for item in frontend["spec"]["template"]["spec"]["containers"][0]["env"]
    }
    assert frontend_env.get("SECURE_COOKIES") == "true"
    monitoring = [
        item for item in resources
        if item.get("kind") == "Deployment" and item["metadata"].get("namespace") == "monitoring"
    ]
    assert {item["metadata"]["name"] for item in monitoring} == {"grafana", "prometheus"}
    for deployment in monitoring:
        image = deployment["spec"]["template"]["spec"]["containers"][0]["image"]
        assert re.fullmatch(
            rf"(?:replace-with-ecr-registry\.invalid|[0-9]{{12}}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com)/quantumshield/{deployment['metadata']['name']}@sha256:[a-f0-9]{{64}}",
            image,
        )
    assert any(
        item.get("kind") == "NetworkPolicy" and item["metadata"].get("namespace") == "monitoring"
        and item["metadata"]["name"] == "default-deny"
        for item in resources
    )
    orchestrator_policy = next(
        item for item in resources
        if item.get("kind") == "NetworkPolicy" and item["metadata"].get("namespace") == "security-ops"
        and item["metadata"]["name"] == "orchestrator"
    )
    dns_rules = [rule for rule in orchestrator_policy["spec"]["egress"]
                 if rule.get("ports") == [{"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}]]
    assert len(dns_rules) == 1
    assert dns_rules[0]["to"][0]["podSelector"]["matchLabels"] == {"k8s-app": "kube-dns"}
    orchestrator = next(item for item in deployments if item["metadata"]["name"] == "ai-agent-orchestrator")
    containers = orchestrator["spec"]["template"]["spec"]["containers"]
    env = {item["name"]: item.get("value") for item in containers[0]["env"]}
    assert containers[0]["command"] == ["/usr/local/bin/python3.14", "-m", "qshield.serve_api"]
    assert containers[0].get("args", []) == []
    assert env["QS_ALLOW_SYNTHETIC_REPLAY"] == "false"
    assert env["LANGGRAPH_STRICT_MSGPACK"] == "true"
    mcp_services = ("k8s-mcp", "forensics-mcp", "github-mcp", "containment-mcp", "trivy-mcp")
    orchestrator_env = {item["name"]: item for item in containers[0]["env"]}
    assert {service: orchestrator_env[f"QS_{service.upper().replace('-', '_')}_TOKEN"]["valueFrom"]["secretKeyRef"]
            for service in mcp_services} == {
        service: {"name": "qshield-mcp-auth", "key": service} for service in mcp_services
    }
    for service in mcp_services:
        deployment = next(item for item in deployments if item["metadata"]["name"] == service)
        token_env = next(item for item in deployment["spec"]["template"]["spec"]["containers"][0]["env"]
                         if item["name"] == "QS_MCP_TOKEN")
        assert token_env["valueFrom"]["secretKeyRef"] == {"name": "qshield-mcp-auth", "key": service}
    assert "otel-collector" not in {container["name"] for container in containers}
    assert "OTEL_EXPORTER_OTLP_ENDPOINT" not in env
    assert not any(item.get("kind") == "ConfigMap" and item["metadata"]["name"] == "qshield-otel-collector"
                   for item in resources)
    forensics = next(item for item in deployments if item["metadata"]["name"] == "forensics-mcp")
    forensics_variables = forensics["spec"]["template"]["spec"]["containers"][0]["env"]
    assert [item.get("value") for item in forensics_variables if item["name"] == "QS_WORM_MODE"] == ["s3"]
    forensics_env = {item["name"]: item.get("value") for item in forensics_variables}
    assert forensics_env["QS_WORM_MODE"] == "s3"
    assert re.fullmatch(r"(?:replace-with-foundation-retention-days|[1-9][0-9]{0,3})",
                        forensics_env["QS_EVIDENCE_RETENTION_DAYS"])
    assert re.fullmatch(r"(?:replace-with-foundation-region|[a-z]{2}-[a-z]+-[0-9])",
                        forensics_env["AWS_REGION"])
    assert forensics_env["AWS_STS_REGIONAL_ENDPOINTS"] == "regional"
    assert re.fullmatch(
        r"(?:replace-with-evidence-bucket-name|qs-evidence-[0-9]{12}-[a-z0-9-]+-[a-f0-9]+)",
        forensics_env["QS_S3_BUCKET"],
    )
    assert re.fullmatch(
        r"(?:replace-with-evidence-kms-key-arn|arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key/[a-f0-9-]{36})",
        forensics_env["QS_S3_KMS_KEY_ARN"],
    )
    service_account = next(item for item in resources if item.get("kind") == "ServiceAccount" and item["metadata"]["name"] == "forensics-mcp")
    assert re.fullmatch(
        r"(?:replace-with-forensics-irsa-role-arn|arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+)",
        service_account["metadata"]["annotations"]["eks.amazonaws.com/role-arn"],
    )
    policy = next(item for item in resources if item.get("kind") == "NetworkPolicy" and item["metadata"]["name"] == "forensics-s3-egress")
    egress = policy["spec"]["egress"]
    dns_rules = [rule for rule in egress if rule["ports"] == [
        {"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"},
    ]]
    https_rules = [rule for rule in egress if rule["ports"] == [{"port": 443, "protocol": "TCP"}]]
    assert len(dns_rules) == 1 and len(https_rules) <= 1
    assert len(egress) == len(dns_rules) + len(https_rules)
    assert not any(
        peer.get("ipBlock", {}).get("cidr") == "0.0.0.0/0"
        for rule in egress for peer in rule.get("to", [])
    )
    dns, = dns_rules
    assert dns["to"][0]["podSelector"]["matchLabels"] == {"k8s-app": "kube-dns"}
    assert dns["ports"] == [{"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}]
    if https_rules:
        peers = https_rules[0]["to"]
        assert peers
        for peer in peers:
            assert set(peer) == {"ipBlock"}
            network = ipaddress.ip_network(peer["ipBlock"]["cidr"], strict=True)
            assert network.version == 4 and network.prefixlen == 32 and network.network_address.is_private
        assert re.fullmatch(r"[a-z0-9-]{3,32}", policy["metadata"]["annotations"]["quantumshield.io/aws-region"])
    kube_api_policy = next(item for item in resources if item.get("kind") == "NetworkPolicy" and item["metadata"]["name"] == "local-kubernetes-api")
    assert kube_api_policy["spec"]["egress"][0]["to"][0]["ipBlock"]["cidr"] == "10.96.0.1/32"
    eks = (ROOT / "terraform/aws/02-ephemeral-eks/main.tf").read_text(encoding="utf-8")
    assert 'service_ipv4_cidr = "10.96.0.0/12"' in eks



def test_aws_overlay_deploys_pqc_nginx_from_its_immutable_ecr_digest():
    rendered = subprocess.check_output(
        ["kubectl", "kustomize", str(ROOT / "kustomize/overlays/aws")], text=True
    )
    resources = [item for item in yaml.safe_load_all(rendered) if item]
    deployment = next(
        item for item in resources
        if item.get("kind") == "Deployment"
        and item["metadata"].get("name") == "qshield-pqc-nginx"
        and item["metadata"].get("namespace") == "pqc-edge"
    )
    container = deployment["spec"]["template"]["spec"]["containers"][0]
    assert re.fullmatch(
        r"(?:replace-with-ecr-registry\.invalid|[0-9]{12}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com)/quantumshield/pqc-nginx@sha256:[a-f0-9]{64}",
        container["image"],
    )
    assert container["imagePullPolicy"] == "IfNotPresent"
    config_volume = next(
        volume for volume in deployment["spec"]["template"]["spec"]["volumes"]
        if volume.get("name") == "config"
    )
    assert config_volume["configMap"]["name"] == "qshield-pqc-nginx"
    assert deployment["spec"]["template"]["spec"]["volumes"][-2]["secret"]["secretName"] == "qshield-pqc-tls"
    assert any(
        item.get("kind") == "Service"
        and item["metadata"].get("name") == "qshield-pqc-nginx"
        and item["metadata"].get("namespace") == "pqc-edge"
        and item["spec"].get("type") == "ClusterIP"
        for item in resources
    )


def test_aws_gitops_application_has_no_automatic_sync_or_credentials():
    application = yaml.safe_load((ROOT / "argocd/apps/quantumshield-aws.yaml").read_text())
    assert application["kind"] == "Application"
    assert application["spec"]["source"]["path"] == "kustomize/overlays/aws"
    assert "automated" not in application["spec"].get("syncPolicy", {})
    assert "password" not in str(application).lower()
    assert "token" not in str(application).lower()


def test_persistent_root_exposes_an_immutable_scanned_ecr_repository():
    main = (ROOT / "terraform/aws/01-persistent/main.tf").read_text()
    outputs = (ROOT / "terraform/aws/01-persistent/outputs.tf").read_text()
    assert 'resource "aws_ecr_repository" "orchestrator"' in main
    assert "image_tag_mutability = \"IMMUTABLE\"" in main
    assert "scan_on_push = true" in main
    assert "prevent_destroy = true" in main
    assert 'output "orchestrator_repository_url"' in outputs
    assert 'resource "aws_ecr_repository" "microservices"' in main
    assert 'output "microservice_repository_urls"' in outputs
    assert 'resource "aws_ecr_repository" "monitoring"' in main
    assert 'output "monitoring_repository_urls"' in outputs


def test_eks_worker_has_private_aws_service_endpoints():
    eks = (ROOT / "terraform/aws/02-ephemeral-eks/main.tf").read_text()
    variables = (ROOT / "terraform/aws/02-ephemeral-eks/variables.tf").read_text()
    tf_tests = (ROOT / "terraform/aws/02-ephemeral-eks/tests/cluster.tftest.hcl").read_text()
    assert 'eks     = "com.amazonaws.${var.foundation.region}.eks"' in eks
    assert 'resource "aws_vpc_security_group_egress_rule" "https"' in eks
    assert "for_each          = var.general_https_egress_cidrs" in eks
    assert "cidr_ipv4         = each.key" in eks
    assert 'variable "general_https_egress_cidrs"' in variables
    assert 'default     = []' in variables
    assert "cidrsubnet(cidr, 0, 0) == cidr" in variables
    assert '"0.0.0.0/8"' in variables and ") != reserved" in variables
    assert "explicit_general_https_egress_allowlist" in tf_tests
    assert "reject_world_worker_https_egress" in tf_tests
    assert 'aws_vpc_security_group_egress_rule.private_endpoints.referenced_security_group_id == aws_security_group.forensics_endpoint.id' in tf_tests


def test_aws_handover_requires_fail_closed_vpc_cni_before_workload_sync():
    guide = (ROOT / "docs/guides/03-aws-terraform-deploy-guide.md").read_text(encoding="utf-8")
    verifier = (ROOT / "scripts/check-aws-cni-strict.ps1").read_text(encoding="utf-8")
    plan = (ROOT / "PLAN.md").read_text(encoding="utf-8")
    specification = (ROOT / "docs/specs/03-aws-finops-terraform-and-gitops-spec.md").read_text(encoding="utf-8")
    assert "aws eks update-kubeconfig" in guide
    assert '--alias "quantumshield-eks-$clusterName"' in guide
    assert "kubectl --context $eksContext cluster-info" in guide
    assert "NETWORK_POLICY_ENFORCING_MODE=strict" in guide
    assert "-Region $region -ExpectedAccountId $accountId -PreflightOnly" in guide
    assert guide.index("-PreflightOnly") < guide.index("kubectl --context $eksContext -n kube-system set env")
    assert guide.index("coredns-upstream-egress.yaml") < guide.index("-PreflightOnly")
    assert "sts get-caller-identity" in verifier
    assert "--region $Region" in verifier
    assert "Assert-QsExpectedAccount $ExpectedAccountId" in verifier
    assert "if ($PreflightOnly)" in verifier
    assert "kubectl.Source \"--context=$Context\" diff -f $manifestPath" in verifier
    for path in (
        "kustomize/overlays/aws/coredns-upstream-egress.yaml",
        "kustomize/overlays/aws/ebs-csi-egress.yaml",
        "argocd/apps/01-argocd-egress.yaml",
        "argocd/apps/02-kyverno-egress.yaml",
    ):
        assert path in verifier
    assert "kubectl diff exit $exitCode was accepted" in verifier
    assert "describe-addon --cluster-name $ClusterName --addon-name vpc-cni" in verifier
    assert "describe-cluster --name $ClusterName" in verifier
    assert "addon.status -cne 'ACTIVE'" in verifier
    assert "addon.addon.addonVersion" in verifier
    assert "v1.20.9-eksbuild.1" in verifier
    assert "1.21.0" in verifier
    assert "aws-eks-nodeagent" in verifier
    assert "$agents.Count -ne 1" in verifier
    assert "$policyArgs.Count -ne 1" in verifier
    assert "--enable-network-policy=true" in verifier
    assert "VPC CNI $addonVersion and aws-eks-nodeagent enforce NetworkPolicy" in verifier
    assert "disabled network policy agent was accepted" in verifier
    assert "missing network policy agent was accepted" in verifier
    assert "numberAvailable -ne $desired" in verifier
    assert "numberMisscheduled -ne 0" in verifier
    assert "NETWORK_POLICY_ENFORCING_MODE" in verifier
    assert "-SelfTest" in (ROOT / "scripts/validate-all-local.ps1").read_text(encoding="utf-8")
    assert "rollout status daemonset/aws-node" in guide
    assert "Chỉ khi preflight PASS" in guide
    assert "sau mỗi lần cập nhật VPC CNI add-on" in guide
    assert "NETWORK_POLICY_ENFORCING_MODE=strict" in plan
    assert "NETWORK_POLICY_ENFORCING_MODE=strict" in specification


def test_forensics_irsa_can_set_and_verify_s3_object_lock_retention():
    eks = (ROOT / "terraform/aws/02-ephemeral-eks/main.tf").read_text()
    outputs = (ROOT / "terraform/aws/01-persistent/outputs.tf").read_text()
    actions = ["s3:PutObject", "s3:PutObjectRetention", "s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectRetention"]
    assert all(f'"{action}"' in eks for action in actions)
    assert 'output "evidence_bucket_name"' in outputs
    assert 'resource "aws_vpc_endpoint" "forensics"' in eks
    assert 'data "aws_ip_ranges"' not in eks
    assert re.search(r'service_name\s+= each\.value', eks)
    assert re.search(r'subnet_ids\s+= var\.foundation\.subnet_ids', eks)
    assert 'private_dns_enabled = true' in eks
    assert 'private_dns_only_for_inbound_resolver_endpoint = false' in eks
    assert 'resource "aws_vpc_security_group_ingress_rule" "forensics_endpoint"' in eks
    assert 'referenced_security_group_id = aws_security_group.worker.id' in eks
    assert 'output "forensics_endpoint_interfaces"' in (ROOT / "terraform/aws/02-ephemeral-eks/outputs.tf").read_text()


if __name__ == "__main__":
    test_aws_overlay_uses_eks_storage_and_an_explicit_image_digest_placeholder()
    test_aws_gitops_application_has_no_automatic_sync_or_credentials()
    test_persistent_root_exposes_an_immutable_scanned_ecr_repository()
    test_eks_worker_has_private_aws_service_endpoints()
    test_forensics_irsa_can_set_and_verify_s3_object_lock_retention()
