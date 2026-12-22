locals {
  name   = var.foundation.name
  issuer = trimprefix(aws_eks_cluster.demo.identity[0].oidc[0].issuer, "https://")
  ebs_zone_b_subnet_id = one([
    for subnet in data.aws_subnet.foundation : subnet.id
    if subnet.availability_zone == "${var.foundation.region}b"
  ])
  irsa_users = {
    cni        = "system:serviceaccount:kube-system:aws-node"
    ebs        = "system:serviceaccount:kube-system:ebs-csi-controller-sa"
    forensics  = "system:serviceaccount:security-ops:forensics-mcp"
    argocd_ecr = "system:serviceaccount:argocd:argocd-ecr-credential-refresh"
  }
  forensics_endpoint_services = {
    s3  = "com.amazonaws.${var.foundation.region}.s3"
    sts = "com.amazonaws.${var.foundation.region}.sts"
  }
  node_endpoint_services = {
    ec2     = "com.amazonaws.${var.foundation.region}.ec2"
    ecr_api = "com.amazonaws.${var.foundation.region}.ecr.api"
    ecr_dkr = "com.amazonaws.${var.foundation.region}.ecr.dkr"
    eks     = "com.amazonaws.${var.foundation.region}.eks"
  }
  cloudflare_tunnel_cidrs = toset([
    "198.41.192.167/32", "198.41.192.67/32", "198.41.192.57/32", "198.41.192.107/32", "198.41.192.27/32",
    "198.41.192.7/32", "198.41.192.227/32", "198.41.192.47/32", "198.41.192.37/32", "198.41.192.77/32",
    "198.41.200.13/32", "198.41.200.193/32", "198.41.200.33/32", "198.41.200.233/32", "198.41.200.53/32",
    "198.41.200.63/32", "198.41.200.113/32", "198.41.200.73/32", "198.41.200.43/32", "198.41.200.23/32",
  ])
}

data "aws_subnet" "foundation" {
  for_each = toset(var.foundation.subnet_ids)
  id       = each.value
}

data "aws_ssm_parameter" "github_egress_proxy_ami" {
  count = var.github_egress_proxy_enabled ? 1 : 0
  name  = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

resource "aws_iam_role" "cluster" {
  name = "${local.name}-cluster"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "eks.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "cluster" {
  role       = aws_iam_role.cluster.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
}

resource "aws_cloudwatch_log_group" "control_plane" {
  name              = "/aws/eks/${local.name}/cluster"
  retention_in_days = 30
}

# EKS 1.35 provides AWS KMS v2 envelope encryption for all Kubernetes API data by default.
# Keep the cluster on the AWS-owned key; a customer-managed key adds lifecycle/recovery coupling.
#trivy:ignore:AVD-AWS-0039:exp:2027-12-31
resource "aws_eks_cluster" "demo" {
  name                          = local.name
  role_arn                      = aws_iam_role.cluster.arn
  version                       = "1.35"
  bootstrap_self_managed_addons = false
  kubernetes_network_config {
    # Match security-ops/local-kubernetes-api's API Service /32 egress rule.
    service_ipv4_cidr = "10.96.0.0/12"
  }
  enabled_cluster_log_types = ["api", "audit", "authenticator", "controllerManager", "scheduler"]
  access_config {
    authentication_mode                         = "API"
    bootstrap_cluster_creator_admin_permissions = false
  }
  upgrade_policy {
    support_type = "STANDARD"
  }
  vpc_config {
    subnet_ids              = var.foundation.subnet_ids
    endpoint_private_access = true
    endpoint_public_access  = length(var.operator_public_ipv4) > 0
    public_access_cidrs     = length(var.operator_public_ipv4) > 0 ? var.operator_public_ipv4 : null
  }
  depends_on = [aws_iam_role_policy_attachment.cluster, aws_cloudwatch_log_group.control_plane]
}

resource "aws_eks_access_entry" "operator" {
  cluster_name  = aws_eks_cluster.demo.name
  principal_arn = var.operator_role_arn
  type          = "STANDARD"
}

resource "aws_eks_access_policy_association" "operator" {
  cluster_name  = aws_eks_access_entry.operator.cluster_name
  principal_arn = aws_eks_access_entry.operator.principal_arn
  policy_arn    = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy"
  access_scope {
    type = "cluster"
  }
}

resource "aws_iam_openid_connect_provider" "cluster" {
  url            = aws_eks_cluster.demo.identity[0].oidc[0].issuer
  client_id_list = ["sts.amazonaws.com"]
}

resource "aws_iam_role" "irsa" {
  for_each = local.irsa_users
  name     = "${local.name}-${each.key}"
  tags     = each.key == "ebs" ? { "eks-cluster-name" = local.name } : {}
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = aws_iam_openid_connect_provider.cluster.arn }
      Condition = { StringEquals = {
        "${local.issuer}:sub" = each.value
        "${local.issuer}:aud" = "sts.amazonaws.com"
      } }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "cni" {
  role       = aws_iam_role.irsa["cni"].name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy"
}

resource "aws_iam_role_policy_attachment" "ebs" {
  role       = aws_iam_role.irsa["ebs"].name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEBSCSIDriverEKSClusterScopedPolicy"
}

resource "aws_iam_role_policy" "forensics" {
  name = "record-and-verify-evidence-versions"
  role = aws_iam_role.irsa["forensics"].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:PutObject", "s3:PutObjectRetention", "s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectRetention"]
        Resource = "${var.foundation.evidence_bucket}/evidence/*"
      },
      {
        Effect   = "Allow"
        Action   = ["kms:GenerateDataKey", "kms:Decrypt"]
        Resource = var.foundation.evidence_kms_key
        Condition = {
          StringEquals = { "kms:ViaService" = "s3.${var.foundation.region}.amazonaws.com" }
          StringLike   = { "kms:EncryptionContext:aws:s3:arn" = "${var.foundation.evidence_bucket}/evidence/*" }
        }
      }
    ]
  })
}

resource "aws_iam_role_policy" "argocd_ecr" {
  name = "refresh-kyverno-chart-credentials"
  role = aws_iam_role.irsa["argocd_ecr"].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Action    = ["ecr:GetAuthorizationToken"]
        Resource  = "*"
        Condition = { StringEquals = { "aws:RequestedRegion" = var.foundation.region } }
      },
      {
        Effect   = "Allow"
        Action   = ["ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
        Resource = var.foundation.kyverno_chart_repository_arn
      },
    ]
  })
}

resource "aws_iam_role" "worker" {
  name = "${local.name}-worker"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ec2.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy" "worker_discovery" {
  name = "regional-eks-node-discovery"
  role = aws_iam_role.worker.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "ec2:DescribeInstances", "ec2:DescribeInstanceTypes", "ec2:DescribeRouteTables",
          "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets", "ec2:DescribeVolumes",
          "ec2:DescribeVolumesModifications", "ec2:DescribeVpcs",
        ]
        # EC2 Describe actions do not support resource-level permissions; region is still constrained.
        Resource  = "*"
        Condition = { StringEquals = { "aws:RequestedRegion" = var.foundation.region } }
      },
      {
        Effect   = "Allow"
        Action   = ["eks:DescribeCluster"]
        Resource = aws_eks_cluster.demo.arn
      },
    ]
  })
}

resource "aws_iam_role_policy" "worker_ecr_pull" {
  name = "pull-deployed-images-only"
  role = aws_iam_role.worker.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Action    = ["ecr:GetAuthorizationToken"]
        Resource  = "*"
        Condition = { StringEquals = { "aws:RequestedRegion" = var.foundation.region } }
      },
      {
        Effect   = "Allow"
        Action   = ["ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
        Resource = var.foundation.image_repository_arns
      },
      {
        Effect   = "Allow"
        Action   = ["ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
        Resource = "arn:aws:ecr:${var.foundation.region}:${var.foundation.eks_addon_registry_account_id}:repository/*"
      },
    ]
  })
}

resource "aws_security_group" "worker" {
  name_prefix = "${local.name}-worker-"
  description = "Private cluster and inter-worker traffic; no unsolicited internet ingress"
  vpc_id      = var.foundation.vpc_id
  # Keep rules in standalone resources; the provider removes AWS's default allow-all egress.
}

resource "aws_security_group" "forensics_endpoint" {
  name_prefix = "${local.name}-forensics-endpoint-"
  description = "Allow workers and workloads to reach private S3, STS, EC2, and ECR endpoints over HTTPS"
  vpc_id      = var.foundation.vpc_id
}

resource "aws_vpc_security_group_ingress_rule" "forensics_endpoint" {
  security_group_id            = aws_security_group.forensics_endpoint.id
  referenced_security_group_id = aws_security_group.worker.id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
}

resource "aws_vpc_endpoint" "forensics" {
  for_each            = local.forensics_endpoint_services
  vpc_id              = var.foundation.vpc_id
  service_name        = each.value
  vpc_endpoint_type   = "Interface"
  subnet_ids          = var.foundation.subnet_ids
  security_group_ids  = [aws_security_group.forensics_endpoint.id]
  private_dns_enabled = true

  # S3's inbound-only private DNS mode requires a gateway endpoint and bypasses these ENI IPs in-VPC.
  dynamic "dns_options" {
    for_each = each.key == "s3" ? [true] : []
    content {
      private_dns_only_for_inbound_resolver_endpoint = false
    }
  }
}

resource "aws_vpc_endpoint" "nodes" {
  for_each            = local.node_endpoint_services
  vpc_id              = var.foundation.vpc_id
  service_name        = each.value
  vpc_endpoint_type   = "Interface"
  subnet_ids          = var.foundation.subnet_ids
  security_group_ids  = [aws_security_group.forensics_endpoint.id]
  private_dns_enabled = true
}

resource "aws_vpc_security_group_ingress_rule" "operator" {
  count                        = var.operator_private_sg_id == null ? 0 : 1
  security_group_id            = aws_eks_cluster.demo.vpc_config[0].cluster_security_group_id
  referenced_security_group_id = var.operator_private_sg_id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
}

resource "aws_vpc_security_group_ingress_rule" "api" {
  security_group_id            = aws_eks_cluster.demo.vpc_config[0].cluster_security_group_id
  referenced_security_group_id = aws_security_group.worker.id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
}

resource "aws_vpc_security_group_ingress_rule" "control_plane" {
  for_each                     = toset(["443", "10250", "9443", "15017"])
  security_group_id            = aws_security_group.worker.id
  referenced_security_group_id = aws_eks_cluster.demo.vpc_config[0].cluster_security_group_id
  ip_protocol                  = "tcp"
  from_port                    = tonumber(each.key)
  to_port                      = tonumber(each.key)
}

resource "aws_vpc_security_group_ingress_rule" "public_frontend_nodeport" {
  count             = var.public_frontend_nodeport_enabled ? 1 : 0
  security_group_id = aws_security_group.worker.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 30443
  to_port           = 30443
  description       = "Public HTTPS storefront through the PQC NGINX gateway NodePort"
}

resource "aws_vpc_security_group_ingress_rule" "peers" {
  security_group_id            = aws_security_group.worker.id
  referenced_security_group_id = aws_security_group.worker.id
  ip_protocol                  = "-1"
}

resource "aws_vpc_security_group_egress_rule" "peers" {
  security_group_id            = aws_security_group.worker.id
  referenced_security_group_id = aws_security_group.worker.id
  ip_protocol                  = "-1"
}

resource "aws_vpc_security_group_egress_rule" "cluster_api" {
  security_group_id            = aws_security_group.worker.id
  referenced_security_group_id = aws_eks_cluster.demo.vpc_config[0].cluster_security_group_id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
}

resource "aws_vpc_security_group_egress_rule" "https" {
  for_each          = var.general_https_egress_cidrs
  security_group_id = aws_security_group.worker.id
  cidr_ipv4         = each.key
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_egress_rule" "cloudflare_tunnel" {
  for_each          = var.cloudflare_tunnel_egress_enabled ? local.cloudflare_tunnel_cidrs : toset([])
  security_group_id = aws_security_group.worker.id
  cidr_ipv4         = each.value
  ip_protocol       = "udp"
  from_port         = 7844
  to_port           = 7844
}

resource "aws_vpc_security_group_egress_rule" "private_endpoints" {
  security_group_id            = aws_security_group.worker.id
  referenced_security_group_id = aws_security_group.forensics_endpoint.id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
}

resource "aws_vpc_security_group_egress_rule" "github_proxy" {
  count                        = var.github_egress_proxy_enabled ? 1 : 0
  security_group_id            = aws_security_group.worker.id
  referenced_security_group_id = aws_security_group.github_egress_proxy[0].id
  ip_protocol                  = "tcp"
  from_port                    = 3128
  to_port                      = 3128
  description                  = "Argo CD HTTPS proxy only"
}

resource "aws_security_group" "github_egress_proxy" {
  count       = var.github_egress_proxy_enabled ? 1 : 0
  name_prefix = "${local.name}-github-proxy-"
  description = "GitHub HTTPS CONNECT proxy; reachable only from EKS worker security group"
  vpc_id      = var.foundation.vpc_id
}

resource "aws_vpc_security_group_ingress_rule" "github_proxy" {
  count                        = var.github_egress_proxy_enabled ? 1 : 0
  security_group_id            = aws_security_group.github_egress_proxy[0].id
  referenced_security_group_id = aws_security_group.worker.id
  ip_protocol                  = "tcp"
  from_port                    = 3128
  to_port                      = 3128
  description                  = "Only EKS workers can use the GitHub proxy"
}

resource "aws_vpc_security_group_egress_rule" "github_proxy_https" {
  count             = var.github_egress_proxy_enabled ? 1 : 0
  security_group_id = aws_security_group.github_egress_proxy[0].id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  description       = "Upstream HTTPS for allowlisted GitHub CONNECT tunnels and initial package install"
}

resource "aws_instance" "github_egress_proxy" {
  count                       = var.github_egress_proxy_enabled ? 1 : 0
  ami                         = data.aws_ssm_parameter.github_egress_proxy_ami[0].value
  instance_type               = "t3.micro"
  subnet_id                   = var.foundation.subnet_ids[0]
  vpc_security_group_ids      = [aws_security_group.github_egress_proxy[0].id]
  associate_public_ip_address = true
  user_data_replace_on_change = true
  user_data                   = <<-USERDATA
    #!/bin/bash
    set -euo pipefail
    dnf install -y squid
    cat >/etc/squid/squid.conf <<'SQUID'
    http_port 3128
    acl CONNECT method CONNECT
    acl SSL_ports port 443
    acl github_domains dstdomain .github.com .githubusercontent.com
    http_access deny !CONNECT
    http_access deny !SSL_ports
    http_access allow github_domains CONNECT
    http_access deny all
    cache deny all
    access_log stdio:/var/log/squid/access.log
    SQUID
    systemctl enable --now squid
  USERDATA

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    encrypted   = true
    volume_type = "gp3"
    volume_size = 8
  }

  tags = {
    Name = "${local.name}-github-egress-proxy"
  }
}

resource "aws_launch_template" "worker" {
  name_prefix            = "${local.name}-worker-"
  vpc_security_group_ids = [aws_security_group.worker.id]
  tag_specifications {
    resource_type = "instance"
    tags = {
      Project              = "QuantumShield"
      Layer                = "ephemeral"
      QuantumShieldCluster = local.name
    }
  }
  tag_specifications {
    resource_type = "volume"
    tags = {
      Project              = "QuantumShield"
      Layer                = "ephemeral"
      QuantumShieldCluster = local.name
    }
  }
  tag_specifications {
    resource_type = "network-interface"
    tags = {
      Project              = "QuantumShield"
      Layer                = "ephemeral"
      QuantumShieldCluster = local.name
    }
  }
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }
  block_device_mappings {
    device_name = "/dev/xvda"
    ebs {
      volume_type           = "gp3"
      volume_size           = 30
      encrypted             = true
      delete_on_termination = true
    }
  }
}

resource "aws_eks_node_group" "spot" {
  cluster_name    = aws_eks_cluster.demo.name
  node_group_name = "${local.name}-spot"
  node_role_arn   = aws_iam_role.worker.arn
  subnet_ids      = var.foundation.subnet_ids
  capacity_type   = "SPOT"
  instance_types  = ["m7i-flex.large"]
  ami_type        = "AL2023_x86_64_STANDARD"
  scaling_config {
    min_size = 2
    # Keep worker capacity available in both configured AZs for EBS-backed pods.
    desired_size = 3
    max_size     = 3
  }
  launch_template {
    id      = aws_launch_template.worker.id
    version = aws_launch_template.worker.latest_version
  }
  # The cluster disables bootstrap add-ons; install VPC CNI and kube-proxy before kubelets join.
  depends_on = [
    aws_iam_role_policy.worker_discovery, aws_iam_role_policy.worker_ecr_pull,
    aws_eks_addon.cni, aws_eks_addon.proxy,
    aws_vpc_security_group_ingress_rule.api, aws_vpc_security_group_ingress_rule.control_plane,
    aws_vpc_security_group_ingress_rule.peers, aws_vpc_security_group_ingress_rule.forensics_endpoint,
    aws_vpc_security_group_egress_rule.peers,
    aws_vpc_security_group_egress_rule.cluster_api,
    aws_vpc_security_group_egress_rule.https, aws_vpc_security_group_egress_rule.private_endpoints,
    aws_vpc_endpoint.forensics, aws_vpc_endpoint.nodes
  ]
}

# Keep EBS-backed workloads schedulable in AZ 2b. The existing Spot node group
# cannot fulfill its m7i-flex.large request there, so this diversified one-node
# group adds capacity without replacing the existing node group.
resource "aws_eks_node_group" "spot_ebs_zone_b" {
  cluster_name    = aws_eks_cluster.demo.name
  node_group_name = "${local.name}-spot-ebs-b"
  node_role_arn   = aws_iam_role.worker.arn
  subnet_ids      = [local.ebs_zone_b_subnet_id]
  capacity_type   = "SPOT"
  instance_types  = ["m7i-flex.large", "m6i.large", "m6a.large", "m7a.large"]
  ami_type        = "AL2023_x86_64_STANDARD"

  scaling_config {
    min_size     = 1
    desired_size = 1
    max_size     = 1
  }

  launch_template {
    id      = aws_launch_template.worker.id
    version = aws_launch_template.worker.latest_version
  }

  depends_on = [aws_eks_node_group.spot]
}

resource "aws_eks_addon" "cni" {
  cluster_name             = aws_eks_cluster.demo.name
  addon_name               = "vpc-cni"
  addon_version            = var.addon_versions.vpc_cni
  service_account_role_arn = aws_iam_role.irsa["cni"].arn
  configuration_values     = jsonencode({ enableNetworkPolicy = "true" })
  depends_on               = [aws_iam_role_policy_attachment.cni]
}

resource "aws_eks_addon" "proxy" {
  cluster_name  = aws_eks_cluster.demo.name
  addon_name    = "kube-proxy"
  addon_version = var.addon_versions.kube_proxy
}

resource "aws_eks_addon" "dns" {
  cluster_name  = aws_eks_node_group.spot.cluster_name
  addon_name    = "coredns"
  addon_version = var.addon_versions.coredns
  depends_on    = [aws_eks_addon.cni, aws_eks_addon.proxy]
}

resource "aws_eks_addon" "ebs" {
  cluster_name             = aws_eks_node_group.spot.cluster_name
  addon_name               = "aws-ebs-csi-driver"
  addon_version            = var.addon_versions.ebs_csi
  service_account_role_arn = aws_iam_role.irsa["ebs"].arn
  depends_on               = [aws_iam_role_policy_attachment.ebs, aws_eks_addon.cni]
}
