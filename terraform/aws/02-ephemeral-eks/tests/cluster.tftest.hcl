mock_provider "aws" {
  mock_resource "aws_iam_role" {
    defaults = {
      arn = "arn:aws:iam::000000000000:role/offline-test-role"
    }
  }

  mock_resource "aws_launch_template" {
    defaults = {
      id = "lt-0123456789abcdef0"
    }
  }
}

# Synthetic identifiers; pinned add-on versions exercise the mock provider only.
variables {
  foundation = {
    name                          = "offline-test"
    region                        = "ap-southeast-1"
    retention_days                = 7
    vpc_id                        = "vpc-00000000000000000"
    subnet_ids                    = ["subnet-00000000000000001", "subnet-00000000000000002"]
    evidence_bucket               = "arn:aws:s3:::offline-test-evidence"
    evidence_kms_key              = "arn:aws:kms:ap-southeast-1:000000000000:key/00000000-0000-0000-0000-000000000000"
    eks_addon_registry_account_id = "602401143452"
    kyverno_chart_repository_arn  = "arn:aws:ecr:ap-southeast-1:000000000000:repository/offline-test/kyverno"
    image_repository_arns = [for repository in [
      "ai-agent-orchestrator", "argocd", "cartservice", "checkoutservice", "currencyservice", "emailservice",
      "cloudflared", "frontend", "grafana", "paymentservice", "pqc-nginx", "productcatalogservice", "prometheus", "recommendationservice", "redis", "shippingservice",
      "kyverno/background-controller", "kyverno/cleanup-controller", "kyverno/kyverno", "kyverno/kyverno-cli", "kyverno/kyvernopre", "kyverno/readiness-checker", "kyverno/reports-controller",
    ] : "arn:aws:ecr:ap-southeast-1:000000000000:repository/offline-test/${repository}"]
  }
  operator_role_arn = "arn:aws:iam::000000000000:role/offline-test"
  addon_versions    = { vpc_cni = "v1.23.2-eksbuild.12", kube_proxy = "v1.35.3-eksbuild.69", coredns = "v1.14.7-eksbuild.35", ebs_csi = "v1.58.0-eksbuild.1" }
}

run "cluster_defaults" {
  command = apply

  override_resource {
    target = aws_iam_role.cluster
    values = {
      arn = "arn:aws:iam::000000000000:role/offline-test-cluster"
    }
  }

  override_resource {
    target = aws_eks_cluster.demo
    values = {
      identity = [{
        oidc = [{
          issuer = "https://oidc.eks.ap-southeast-1.amazonaws.com/id/offline-test"
        }]
      }]
    }
  }

  assert {
    condition = (
      aws_eks_cluster.demo.version == "1.35" &&
      !aws_eks_cluster.demo.bootstrap_self_managed_addons &&
      aws_eks_cluster.demo.kubernetes_network_config[0].service_ipv4_cidr == "10.96.0.0/12" &&
      !aws_eks_cluster.demo.vpc_config[0].endpoint_public_access &&
      aws_eks_cluster.demo.vpc_config[0].endpoint_private_access &&
      aws_cloudwatch_log_group.control_plane.name == "/aws/eks/${local.name}/cluster" &&
      aws_cloudwatch_log_group.control_plane.retention_in_days == 30 &&
      aws_eks_node_group.spot.capacity_type == "SPOT" &&
      aws_eks_node_group.spot.scaling_config[0].max_size == 3 &&
      aws_launch_template.worker.metadata_options[0].http_endpoint == "enabled" &&
      aws_launch_template.worker.metadata_options[0].http_tokens == "required" &&
      aws_launch_template.worker.metadata_options[0].http_put_response_hop_limit == 1 &&
      aws_launch_template.worker.block_device_mappings[0].ebs[0].volume_type == "gp3" &&
      aws_launch_template.worker.block_device_mappings[0].ebs[0].encrypted &&
      aws_launch_template.worker.block_device_mappings[0].ebs[0].delete_on_termination &&
      aws_launch_template.worker.tag_specifications[0].resource_type == "instance" &&
      aws_launch_template.worker.tag_specifications[0].tags["QuantumShieldCluster"] == local.name &&
      aws_launch_template.worker.tag_specifications[1].resource_type == "volume" &&
      aws_launch_template.worker.tag_specifications[1].tags["QuantumShieldCluster"] == local.name &&
      aws_launch_template.worker.tag_specifications[2].resource_type == "network-interface" &&
      aws_launch_template.worker.tag_specifications[2].tags["QuantumShieldCluster"] == local.name &&
      aws_eks_addon.cni.addon_version == var.addon_versions.vpc_cni &&
      jsondecode(aws_eks_addon.cni.configuration_values).enableNetworkPolicy == "true" &&
      aws_eks_addon.proxy.addon_version == var.addon_versions.kube_proxy &&
      aws_iam_role_policy_attachment.ebs.policy_arn == "arn:aws:iam::aws:policy/AmazonEBSCSIDriverEKSClusterScopedPolicy" &&
      aws_iam_role.irsa["ebs"].tags["eks-cluster-name"] == local.name &&
      output.forensics_endpoint_interfaces.vpc_id == var.foundation.vpc_id &&
      toset(output.forensics_endpoint_interfaces.subnet_ids) == toset(var.foundation.subnet_ids) &&
      output.forensics_endpoint_interfaces.endpoints.s3.service_name == "com.amazonaws.${var.foundation.region}.s3" &&
      output.forensics_endpoint_interfaces.endpoints.sts.service_name == "com.amazonaws.${var.foundation.region}.sts" &&
      output.forensics_endpoint_interfaces.endpoints.ec2.service_name == "com.amazonaws.${var.foundation.region}.ec2" &&
      toset(output.forensics_endpoint_interfaces.endpoints.s3.subnet_ids) == toset(var.foundation.subnet_ids) &&
      toset(output.forensics_endpoint_interfaces.endpoints.sts.subnet_ids) == toset(var.foundation.subnet_ids) &&
      toset(output.forensics_endpoint_interfaces.endpoints.ec2.subnet_ids) == toset(var.foundation.subnet_ids)
    )
    error_message = "Review EKS logging retention, private endpoint, Spot size, CNI policy, IMDSv2 and encrypted ephemeral worker disk settings."
  }

  assert {
    condition = (
      toset(keys(local.irsa_users)) == toset(["argocd_ecr", "cni", "ebs", "forensics"]) &&
      alltrue([for name, subject in local.irsa_users :
        jsondecode(aws_iam_role.irsa[name].assume_role_policy).Statement[0].Principal.Federated == aws_iam_openid_connect_provider.cluster.arn &&
        jsondecode(aws_iam_role.irsa[name].assume_role_policy).Statement[0].Condition.StringEquals["${local.issuer}:sub"] == subject &&
        jsondecode(aws_iam_role.irsa[name].assume_role_policy).Statement[0].Condition.StringEquals["${local.issuer}:aud"] == "sts.amazonaws.com"
      ]) &&
      aws_eks_access_entry.operator.principal_arn == var.operator_role_arn &&
      aws_eks_access_policy_association.operator.policy_arn == "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy" &&
      aws_eks_access_policy_association.operator.access_scope[0].type == "cluster"
    )
    error_message = "IRSA must trust only the four exact service accounts and the operator access entry must retain its explicit cluster scope."
  }

  assert {
    condition = (
      local.irsa_users.argocd_ecr == "system:serviceaccount:argocd:argocd-ecr-credential-refresh" &&
      jsondecode(aws_iam_role_policy.argocd_ecr.policy).Statement[0].Action == ["ecr:GetAuthorizationToken"] &&
      jsondecode(aws_iam_role_policy.argocd_ecr.policy).Statement[0].Resource == "*" &&
      jsondecode(aws_iam_role_policy.argocd_ecr.policy).Statement[0].Condition.StringEquals["aws:RequestedRegion"] == var.foundation.region &&
      jsondecode(aws_iam_role_policy.argocd_ecr.policy).Statement[1].Resource == var.foundation.kyverno_chart_repository_arn &&
      toset(jsondecode(aws_iam_role_policy.argocd_ecr.policy).Statement[1].Action) == toset(["ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]) &&
      output.argocd_ecr_role_arn == aws_iam_role.irsa["argocd_ecr"].arn
    )
    error_message = "The Argo ECR refresher must read only the private Kyverno chart repository."
  }

  assert {
    condition = (
      toset(jsondecode(aws_iam_role_policy.worker_discovery.policy).Statement[0].Action) == toset([
        "ec2:DescribeInstances", "ec2:DescribeInstanceTypes", "ec2:DescribeRouteTables",
        "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets", "ec2:DescribeVolumes",
        "ec2:DescribeVolumesModifications", "ec2:DescribeVpcs",
      ]) &&
      jsondecode(aws_iam_role_policy.worker_discovery.policy).Statement[0].Resource == "*" &&
      jsondecode(aws_iam_role_policy.worker_discovery.policy).Statement[0].Condition.StringEquals["aws:RequestedRegion"] == var.foundation.region &&
      jsondecode(aws_iam_role_policy.worker_discovery.policy).Statement[1].Resource == aws_eks_cluster.demo.arn &&
      jsondecode(aws_iam_role_policy.worker_ecr_pull.policy).Statement[0].Action == ["ecr:GetAuthorizationToken"] &&
      jsondecode(aws_iam_role_policy.worker_ecr_pull.policy).Statement[0].Resource == "*" &&
      jsondecode(aws_iam_role_policy.worker_ecr_pull.policy).Statement[0].Condition.StringEquals["aws:RequestedRegion"] == var.foundation.region &&
      toset(jsondecode(aws_iam_role_policy.worker_ecr_pull.policy).Statement[1].Action) == toset([
        "ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer",
      ]) &&
      toset(jsondecode(aws_iam_role_policy.worker_ecr_pull.policy).Statement[1].Resource) == toset(var.foundation.image_repository_arns) &&
      toset(jsondecode(aws_iam_role_policy.worker_ecr_pull.policy).Statement[2].Action) == toset([
        "ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer",
      ]) &&
      jsondecode(aws_iam_role_policy.worker_ecr_pull.policy).Statement[2].Resource == "arn:aws:ecr:${var.foundation.region}:${var.foundation.eks_addon_registry_account_id}:repository/*"
    )
    error_message = "Worker discovery is read-only/region-bound; project and EKS add-on image pulls use separate scopes."
  }

  assert {
    condition = (
      local.irsa_users.forensics == "system:serviceaccount:security-ops:forensics-mcp" &&
      jsondecode(aws_iam_role_policy.forensics.policy).Statement[0].Resource == "${var.foundation.evidence_bucket}/evidence/*" &&
      toset(jsondecode(aws_iam_role_policy.forensics.policy).Statement[0].Action) == toset(["s3:PutObject", "s3:PutObjectRetention", "s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectRetention"])
    )
    error_message = "Forensics may only write and verify evidence versions in its prefix."
  }

  assert {
    condition = (
      toset(jsondecode(aws_iam_role_policy.forensics.policy).Statement[1].Action) == toset(["kms:GenerateDataKey", "kms:Decrypt"]) &&
      jsondecode(aws_iam_role_policy.forensics.policy).Statement[1].Resource == var.foundation.evidence_kms_key &&
      jsondecode(aws_iam_role_policy.forensics.policy).Statement[1].Condition.StringEquals["kms:ViaService"] == "s3.${var.foundation.region}.amazonaws.com" &&
      jsondecode(aws_iam_role_policy.forensics.policy).Statement[1].Condition.StringLike["kms:EncryptionContext:aws:s3:arn"] == "${var.foundation.evidence_bucket}/evidence/*" &&
      aws_vpc_endpoint.forensics["s3"].vpc_endpoint_type == "Interface" &&
      aws_vpc_endpoint.forensics["s3"].private_dns_enabled &&
      aws_vpc_endpoint.forensics["sts"].vpc_endpoint_type == "Interface" &&
      aws_vpc_endpoint.forensics["sts"].private_dns_enabled
    )
    error_message = "IRSA forensics access must be restricted to its evidence prefix through private S3/STS endpoints."
  }

  assert {
    condition = (
      aws_vpc_security_group_ingress_rule.api.security_group_id == aws_eks_cluster.demo.vpc_config[0].cluster_security_group_id &&
      aws_vpc_security_group_ingress_rule.api.referenced_security_group_id == aws_security_group.worker.id &&
      aws_vpc_security_group_ingress_rule.api.ip_protocol == "tcp" &&
      aws_vpc_security_group_ingress_rule.api.from_port == 443 &&
      aws_vpc_security_group_ingress_rule.api.to_port == 443 &&
      aws_vpc_security_group_ingress_rule.forensics_endpoint.security_group_id == aws_security_group.forensics_endpoint.id &&
      aws_vpc_security_group_ingress_rule.forensics_endpoint.referenced_security_group_id == aws_security_group.worker.id &&
      aws_vpc_security_group_ingress_rule.forensics_endpoint.ip_protocol == "tcp" &&
      aws_vpc_security_group_ingress_rule.forensics_endpoint.from_port == 443 &&
      aws_vpc_security_group_ingress_rule.forensics_endpoint.to_port == 443 &&
      toset(keys(aws_vpc_security_group_ingress_rule.control_plane)) == toset(["443", "10250", "9443", "15017"]) &&
      alltrue([for port, rule in aws_vpc_security_group_ingress_rule.control_plane :
        rule.security_group_id == aws_security_group.worker.id &&
        rule.referenced_security_group_id == aws_eks_cluster.demo.vpc_config[0].cluster_security_group_id &&
        rule.ip_protocol == "tcp" &&
        rule.from_port == tonumber(port) && rule.to_port == tonumber(port) &&
        rule.cidr_ipv4 == null && rule.cidr_ipv6 == null
      ]) &&
      aws_vpc_security_group_ingress_rule.peers.security_group_id == aws_security_group.worker.id &&
      aws_vpc_security_group_ingress_rule.peers.referenced_security_group_id == aws_security_group.worker.id &&
      aws_vpc_security_group_ingress_rule.peers.ip_protocol == "-1" &&
      aws_vpc_security_group_ingress_rule.peers.cidr_ipv4 == null &&
      aws_vpc_security_group_ingress_rule.peers.cidr_ipv6 == null &&
      length(aws_vpc_security_group_egress_rule.https) == 0 &&
      aws_vpc_security_group_egress_rule.peers.referenced_security_group_id == aws_security_group.worker.id &&
      aws_vpc_security_group_egress_rule.peers.ip_protocol == "-1" &&
      aws_vpc_security_group_egress_rule.cluster_api.referenced_security_group_id == aws_eks_cluster.demo.vpc_config[0].cluster_security_group_id &&
      aws_vpc_security_group_egress_rule.cluster_api.ip_protocol == "tcp" &&
      aws_vpc_security_group_egress_rule.cluster_api.from_port == 443 &&
      aws_vpc_security_group_egress_rule.cluster_api.to_port == 443 &&
      aws_vpc_security_group_egress_rule.private_endpoints.referenced_security_group_id == aws_security_group.forensics_endpoint.id &&
      aws_vpc_security_group_egress_rule.private_endpoints.ip_protocol == "tcp" &&
      aws_vpc_security_group_egress_rule.private_endpoints.from_port == 443 &&
      aws_vpc_security_group_egress_rule.private_endpoints.to_port == 443 &&
      aws_vpc_endpoint.nodes["ecr_api"].service_name == "com.amazonaws.${var.foundation.region}.ecr.api" &&
      aws_vpc_endpoint.nodes["ecr_dkr"].private_dns_enabled &&
      aws_vpc_endpoint.nodes["ec2"].private_dns_enabled &&
      aws_vpc_endpoint.nodes["eks"].service_name == "com.amazonaws.${var.foundation.region}.eks" &&
      aws_vpc_endpoint.nodes["eks"].private_dns_enabled
    )
    error_message = "Worker/endpoint security-group rules must retain their exact source groups, protocols and ports."
  }
}

run "private_operator_access_is_security_group_scoped" {
  command = plan
  variables {
    operator_private_sg_id = "sg-00000000000000001"
  }

  assert {
    condition = (
      !aws_eks_cluster.demo.vpc_config[0].endpoint_public_access &&
      aws_eks_cluster.demo.vpc_config[0].endpoint_private_access &&
      length(aws_vpc_security_group_ingress_rule.operator) == 1 &&
      aws_vpc_security_group_ingress_rule.operator[0].security_group_id == aws_eks_cluster.demo.vpc_config[0].cluster_security_group_id &&
      aws_vpc_security_group_ingress_rule.operator[0].referenced_security_group_id == var.operator_private_sg_id &&
      aws_vpc_security_group_ingress_rule.operator[0].ip_protocol == "tcp" &&
      aws_vpc_security_group_ingress_rule.operator[0].from_port == 443 &&
      aws_vpc_security_group_ingress_rule.operator[0].to_port == 443 &&
      aws_vpc_security_group_ingress_rule.operator[0].cidr_ipv4 == null &&
      aws_vpc_security_group_ingress_rule.operator[0].cidr_ipv6 == null
    )
    error_message = "Private operator access must use only its supplied security group on the private EKS API endpoint."
  }
}

run "reject_invalid_private_operator_security_group_id" {
  command = plan
  variables {
    operator_private_sg_id = "operator-network"
  }
  expect_failures = [var.operator_private_sg_id]
}

run "public_operator_access_is_ipv4_32_scoped" {
  command = plan
  variables {
    operator_public_ipv4 = ["8.8.8.8/32", "1.1.1.1/32"]
  }

  assert {
    condition = (
      aws_eks_cluster.demo.vpc_config[0].endpoint_public_access &&
      aws_eks_cluster.demo.vpc_config[0].endpoint_private_access &&
      toset(aws_eks_cluster.demo.vpc_config[0].public_access_cidrs) == toset(var.operator_public_ipv4) &&
      length(aws_vpc_security_group_ingress_rule.operator) == 0
    )
    error_message = "Optional public operator access must retain private endpoint access and exact approved IPv4 /32s."
  }
}

run "explicit_general_https_egress_allowlist" {
  command = plan
  variables {
    general_https_egress_cidrs = ["8.8.8.0/24", "1.1.1.0/24"]
  }

  assert {
    condition = (
      toset([for rule in aws_vpc_security_group_egress_rule.https : rule.cidr_ipv4]) == toset(var.general_https_egress_cidrs) &&
      alltrue([for rule in aws_vpc_security_group_egress_rule.https : rule.ip_protocol == "tcp" && rule.from_port == 443 && rule.to_port == 443])
    )
    error_message = "General worker HTTPS egress must target only the explicit CIDR allowlist and remain limited to TCP/443."
  }
}

run "cloudflare_tunnel_egress_is_disabled_by_default" {
  command = plan
  assert {
    condition     = !var.cloudflare_tunnel_egress_enabled && length(aws_vpc_security_group_egress_rule.cloudflare_tunnel) == 0
    error_message = "Cloudflare Tunnel must not open worker egress unless its opt-in is enabled."
  }
}

run "enable_only_cloudflare_global_tunnel_udp_egress" {
  command = plan
  variables {
    cloudflare_tunnel_egress_enabled = true
  }
  assert {
    condition = (
      length(aws_vpc_security_group_egress_rule.cloudflare_tunnel) == 20 &&
      toset([for rule in aws_vpc_security_group_egress_rule.cloudflare_tunnel : rule.cidr_ipv4]) == local.cloudflare_tunnel_cidrs &&
      alltrue([for rule in aws_vpc_security_group_egress_rule.cloudflare_tunnel :
        rule.ip_protocol == "udp" && rule.from_port == 7844 && rule.to_port == 7844
      ])
    )
    error_message = "Opt-in Cloudflare Tunnel egress must only target the documented global endpoint IPs over UDP/7844."
  }
}

run "reject_world_worker_https_egress" {
  command = plan
  variables {
    general_https_egress_cidrs = ["0.0.0.0/0"]
  }
  expect_failures = [var.general_https_egress_cidrs]
}

run "reject_broad_worker_https_egress" {
  command = plan
  variables {
    general_https_egress_cidrs = ["198.51.100.0/23"]
  }
  expect_failures = [var.general_https_egress_cidrs]
}

run "reject_noncanonical_worker_https_egress" {
  command = plan
  variables {
    general_https_egress_cidrs = ["198.51.100.17/24"]
  }
  expect_failures = [var.general_https_egress_cidrs]
}

run "reject_private_worker_https_egress" {
  command = plan
  variables {
    general_https_egress_cidrs = ["10.20.30.0/24"]
  }
  expect_failures = [var.general_https_egress_cidrs]
}

run "reject_shared_worker_https_egress" {
  command = plan
  variables {
    general_https_egress_cidrs = ["100.64.12.0/24"]
  }
  expect_failures = [var.general_https_egress_cidrs]
}

run "reject_documentation_worker_https_egress" {
  command = plan
  variables {
    general_https_egress_cidrs = ["198.51.100.0/24"]
  }
  expect_failures = [var.general_https_egress_cidrs]
}

run "reject_vpc_cni_without_network_policy_support" {
  command = plan
  variables {
    addon_versions = {
      vpc_cni    = "v1.20.9-eksbuild.1"
      kube_proxy = "v1.35.3-eksbuild.69"
      coredns    = "v1.14.7-eksbuild.35"
      ebs_csi    = "v1.58.0-eksbuild.1"
    }
  }
  expect_failures = [var.addon_versions]
}

run "reject_ebs_csi_without_cluster_scoped_volume_tags" {
  command = plan
  variables {
    addon_versions = {
      vpc_cni    = "v1.21.0-eksbuild.1"
      kube_proxy = "v1.35.3-eksbuild.69"
      coredns    = "v1.14.7-eksbuild.35"
      ebs_csi    = "v1.57.9-eksbuild.1"
    }
  }
  expect_failures = [var.addon_versions]
}

run "reject_world_access" {
  command = plan
  variables {
    operator_public_ipv4 = ["0.0.0.0/0"]
  }
  expect_failures = [var.operator_public_ipv4]
}

run "reject_broad_operator_public_cidr" {
  command = plan
  variables {
    operator_public_ipv4 = ["198.51.100.0/24"]
  }
  expect_failures = [var.operator_public_ipv4]
}

run "reject_private_operator_public_ip" {
  command = plan
  variables {
    operator_public_ipv4 = ["10.42.0.9/32"]
  }
  expect_failures = [var.operator_public_ipv4]
}

run "reject_loopback_operator_public_ip" {
  command = plan
  variables {
    operator_public_ipv4 = ["127.0.0.1/32"]
  }
  expect_failures = [var.operator_public_ipv4]
}

run "reject_documentation_operator_public_ip" {
  command = plan
  variables {
    operator_public_ipv4 = ["203.0.113.7/32"]
  }
  expect_failures = [var.operator_public_ipv4]
}

run "reject_unscoped_worker_image_repository" {
  command = plan
  variables {
    foundation = {
      name                          = "offline-test"
      region                        = "ap-southeast-1"
      retention_days                = 7
      vpc_id                        = "vpc-00000000000000000"
      subnet_ids                    = ["subnet-00000000000000001", "subnet-00000000000000002"]
      evidence_bucket               = "arn:aws:s3:::offline-test-evidence"
      evidence_kms_key              = "arn:aws:kms:ap-southeast-1:000000000000:key/00000000-0000-0000-0000-000000000000"
      eks_addon_registry_account_id = "602401143452"
      kyverno_chart_repository_arn  = "arn:aws:ecr:ap-southeast-1:000000000000:repository/offline-test/kyverno"
      image_repository_arns = concat(
        ["arn:aws:ecr:ap-southeast-1:000000000000:repository/*"],
        [for repository in [
          "argocd", "cartservice", "checkoutservice", "currencyservice", "emailservice", "frontend",
          "cloudflared", "grafana", "paymentservice", "productcatalogservice", "prometheus", "recommendationservice", "redis", "shippingservice",
          "kyverno/background-controller", "kyverno/cleanup-controller", "kyverno/kyverno", "kyverno/kyverno-cli", "kyverno/kyvernopre", "kyverno/readiness-checker", "kyverno/reports-controller",
        ] : "arn:aws:ecr:ap-southeast-1:000000000000:repository/offline-test/${repository}"],
      )
    }
  }
  expect_failures = [var.foundation]
}

run "reject_project_account_as_eks_image_publisher" {
  command = plan
  variables {
    foundation = {
      name                          = "offline-test"
      region                        = "ap-southeast-1"
      retention_days                = 7
      vpc_id                        = "vpc-00000000000000000"
      subnet_ids                    = ["subnet-00000000000000001", "subnet-00000000000000002"]
      evidence_bucket               = "arn:aws:s3:::offline-test-evidence"
      evidence_kms_key              = "arn:aws:kms:ap-southeast-1:000000000000:key/00000000-0000-0000-0000-000000000000"
      eks_addon_registry_account_id = "000000000000"
      kyverno_chart_repository_arn  = "arn:aws:ecr:ap-southeast-1:000000000000:repository/offline-test/kyverno"
      image_repository_arns = [for repository in [
        "ai-agent-orchestrator", "argocd", "cartservice", "checkoutservice", "currencyservice", "emailservice",
        "cloudflared", "frontend", "grafana", "paymentservice", "productcatalogservice", "prometheus", "recommendationservice", "redis", "shippingservice",
        "kyverno/background-controller", "kyverno/cleanup-controller", "kyverno/kyverno", "kyverno/kyverno-cli", "kyverno/kyvernopre", "kyverno/readiness-checker", "kyverno/reports-controller",
      ] : "arn:aws:ecr:ap-southeast-1:000000000000:repository/offline-test/${repository}"]
    }
  }
  expect_failures = [var.foundation]
}

run "reject_invalid_foundation_network_and_storage_ids" {
  command = plan
  variables {
    foundation = {
      name                          = "offline-test"
      region                        = "ap-southeast-1"
      retention_days                = 7
      vpc_id                        = "vpc-invalid"
      subnet_ids                    = ["subnet-00000000000000001", "subnet-00000000000000001"]
      evidence_bucket               = "arn:aws:s3:::offline-test-evidence"
      evidence_kms_key              = "arn:aws:kms:ap-southeast-1:000000000000:key/00000000-0000-0000-0000-000000000000"
      eks_addon_registry_account_id = "602401143452"
      kyverno_chart_repository_arn  = "arn:aws:ecr:ap-southeast-1:000000000000:repository/offline-test/kyverno"
      image_repository_arns = [for repository in [
        "ai-agent-orchestrator", "argocd", "cartservice", "checkoutservice", "currencyservice", "emailservice",
        "cloudflared", "frontend", "grafana", "paymentservice", "productcatalogservice", "prometheus", "recommendationservice", "redis", "shippingservice",
        "kyverno/background-controller", "kyverno/cleanup-controller", "kyverno/kyverno", "kyverno/kyverno-cli", "kyverno/kyvernopre", "kyverno/readiness-checker", "kyverno/reports-controller",
      ] : "arn:aws:ecr:ap-southeast-1:000000000000:repository/offline-test/${repository}"]
    }
  }
  expect_failures = [var.foundation]
}

run "reject_cross_region_evidence_key" {
  command = plan
  variables {
    foundation = {
      name                          = "offline-test"
      region                        = "ap-southeast-1"
      retention_days                = 7
      vpc_id                        = "vpc-00000000000000000"
      subnet_ids                    = ["subnet-00000000000000001", "subnet-00000000000000002"]
      evidence_bucket               = "arn:aws:s3:::offline-test-evidence"
      evidence_kms_key              = "arn:aws:kms:us-gov-west-1:000000000000:key/00000000-0000-0000-0000-000000000000"
      eks_addon_registry_account_id = "602401143452"
      kyverno_chart_repository_arn  = "arn:aws:ecr:ap-southeast-1:000000000000:repository/offline-test/kyverno"
      image_repository_arns = [for repository in [
        "ai-agent-orchestrator", "argocd", "cartservice", "checkoutservice", "currencyservice", "emailservice",
        "cloudflared", "frontend", "grafana", "paymentservice", "productcatalogservice", "prometheus", "recommendationservice", "redis", "shippingservice",
        "kyverno/background-controller", "kyverno/cleanup-controller", "kyverno/kyverno", "kyverno/kyverno-cli", "kyverno/kyvernopre", "kyverno/readiness-checker", "kyverno/reports-controller",
      ] : "arn:aws:ecr:ap-southeast-1:000000000000:repository/offline-test/${repository}"]
    }
  }
  expect_failures = [var.foundation]
}

run "reject_invalid_evidence_retention_days" {
  command = plan
  variables {
    foundation = {
      name                          = "offline-test"
      region                        = "ap-southeast-1"
      retention_days                = 0
      vpc_id                        = "vpc-00000000000000000"
      subnet_ids                    = ["subnet-00000000000000001", "subnet-00000000000000002"]
      evidence_bucket               = "arn:aws:s3:::offline-test-evidence"
      evidence_kms_key              = "arn:aws:kms:ap-southeast-1:000000000000:key/00000000-0000-0000-0000-000000000000"
      eks_addon_registry_account_id = "602401143452"
      kyverno_chart_repository_arn  = "arn:aws:ecr:ap-southeast-1:000000000000:repository/offline-test/kyverno"
      image_repository_arns = [for repository in [
        "ai-agent-orchestrator", "argocd", "cartservice", "checkoutservice", "currencyservice", "emailservice",
        "cloudflared", "frontend", "grafana", "paymentservice", "productcatalogservice", "prometheus", "recommendationservice", "redis", "shippingservice",
        "kyverno/background-controller", "kyverno/cleanup-controller", "kyverno/kyverno", "kyverno/kyverno-cli", "kyverno/kyvernopre", "kyverno/readiness-checker", "kyverno/reports-controller",
      ] : "arn:aws:ecr:ap-southeast-1:000000000000:repository/offline-test/${repository}"]
    }
  }
  expect_failures = [var.foundation]
}
