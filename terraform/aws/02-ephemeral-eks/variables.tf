variable "foundation" {
  description = "Exact foundation output of the persistent root."
  type = object({
    name                          = string
    region                        = string
    retention_days                = number
    vpc_id                        = string
    subnet_ids                    = list(string)
    evidence_bucket               = string
    evidence_kms_key              = string
    eks_addon_registry_account_id = string
    image_repository_arns         = list(string)
    kyverno_chart_repository_arn  = string
  })
  validation {
    condition = (
      can(regex("^[a-z][a-z0-9-]{1,30}$", var.foundation.name)) &&
      can(regex("^[a-z0-9-]+$", var.foundation.region)) &&
      var.foundation.retention_days >= 1 && var.foundation.retention_days <= 36500 && floor(var.foundation.retention_days) == var.foundation.retention_days &&
      can(regex("^vpc-[0-9a-f]{8,17}$", var.foundation.vpc_id)) &&
      length(var.foundation.subnet_ids) == 2 &&
      length(distinct(var.foundation.subnet_ids)) == 2 &&
      alltrue([for id in var.foundation.subnet_ids : can(regex("^subnet-[0-9a-f]{8,17}$", id))]) &&
      can(regex("^arn:aws:s3:::[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", var.foundation.evidence_bucket)) &&
      can(regex("^arn:aws:kms:${var.foundation.region}:[0-9]{12}:key/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", var.foundation.evidence_kms_key)) &&
      can(regex("^[0-9]{12}$", var.foundation.eks_addon_registry_account_id)) &&
      length(var.foundation.image_repository_arns) == 23 &&
      length(distinct(var.foundation.image_repository_arns)) == 23 &&
      alltrue([for arn in var.foundation.image_repository_arns : can(regex(
        "^arn:aws:ecr:${var.foundation.region}:[0-9]{12}:repository/${var.foundation.name}/(ai-agent-orchestrator|argocd|cartservice|checkoutservice|cloudflared|currencyservice|emailservice|frontend|grafana|paymentservice|pqc-nginx|productcatalogservice|prometheus|recommendationservice|redis|shippingservice|kyverno/(background-controller|cleanup-controller|kyverno|kyverno-cli|kyvernopre|readiness-checker|reports-controller))$",
        arn,
      ))]) &&
      alltrue([for arn in var.foundation.image_repository_arns : split(":", arn)[4] != var.foundation.eks_addon_registry_account_id]) &&
      can(regex("^arn:aws:ecr:${var.foundation.region}:[0-9]{12}:repository/${var.foundation.name}/kyverno$", var.foundation.kyverno_chart_repository_arn)) &&
      alltrue([for arn in var.foundation.image_repository_arns : try(
        regex("^arn:aws:ecr:${var.foundation.region}:([0-9]{12}):repository/", arn)[0] ==
        regex("^arn:aws:ecr:${var.foundation.region}:([0-9]{12}):repository/", var.foundation.kyverno_chart_repository_arn)[0],
        false,
      )])
    )
    error_message = "Foundation must supply two distinct subnet IDs, valid VPC/S3/KMS identifiers, the exact 23 project image ECR repository ARNs, and the same-account Kyverno chart repository ARN."
  }
}

variable "operator_role_arn" {
  description = "Existing operator IAM role allowed to bootstrap GitOps through the EKS API."
  type        = string
  validation {
    condition     = can(regex("^arn:aws:iam::[0-9]{12}:role/.+$", var.operator_role_arn))
    error_message = "Supply an IAM role ARN."
  }
}

variable "operator_private_sg_id" {
  description = "Optional security group of an existing operator host with a route to the VPC's private Kubernetes endpoint."
  type        = string
  default     = null
  validation {
    condition     = var.operator_private_sg_id == null || can(regex("^sg-([0-9a-f]{8}|[0-9a-f]{17})$", var.operator_private_sg_id))
    error_message = "Supply a valid AWS security group ID or leave operator_private_sg_id unset."
  }
}

variable "general_https_egress_cidrs" {
  description = "Temporary public canonical IPv4 destination CIDRs with /24 or longer prefixes allowed TCP/443 from workers. Selected non-public and special-purpose ranges are rejected; keep empty after mirroring bootstrap or GitOps sources."
  type        = set(string)
  default     = []
  validation {
    condition = alltrue([for cidr in var.general_https_egress_cidrs :
      can(cidrnetmask(cidr)) && try(
        tonumber(split("/", cidr)[1]) >= 24 &&
        cidrsubnet(cidr, 0, 0) == cidr &&
        # With inputs limited to /24 through /32, a matching normalized prefix detects overlap.
        alltrue([for reserved in [
          "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
          "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
          "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
          "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
          ] : cidrsubnet(
          "${split("/", cidr)[0]}/${split("/", reserved)[1]}",
          0,
          0,
        ) != reserved]),
        false
      )
    ])
    error_message = "General HTTPS egress must use public canonical IPv4 CIDRs with /24 or longer prefixes; selected non-public and special-purpose ranges are rejected."
  }
}

variable "github_egress_proxy_enabled" {
  description = "Create a small HTTPS CONNECT proxy in the worker VPC for Argo CD GitHub access. The proxy is allowlisted to GitHub domains and reachable only from the worker security group."
  type        = bool
  default     = false
}

variable "cloudflare_tunnel_egress_enabled" {
  description = "Enable narrowly-scoped worker UDP/7844 egress to Cloudflare's global Tunnel endpoints when deploying the optional AWS Cloudflare overlay."
  type        = bool
  default     = false
}

variable "public_frontend_nodeport_enabled" {
  description = "Expose only the PQC HTTPS frontend gateway on public EKS worker nodes at TCP/30443."
  type        = bool
  default     = false
}

variable "operator_public_ipv4" {
  description = "Optional approved, globally routable operator IPv4 /32s. Selected non-public and special-purpose ranges are rejected. Empty leaves the Kubernetes endpoint private."
  type        = set(string)
  default     = []
  validation {
    condition = alltrue([for cidr in var.operator_public_ipv4 :
      can(cidrnetmask(cidr)) && endswith(cidr, "/32") && try(
        alltrue([for reserved in [
          "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
          "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
          "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
          "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
          ] : cidrsubnet(
          "${split("/", cidr)[0]}/${split("/", reserved)[1]}",
          0,
          0,
        ) != reserved]),
        false
      )
    ])
    error_message = "Each public endpoint access rule must be a globally routable IPv4 /32; selected private, shared, loopback, link-local, documentation, multicast and reserved ranges are rejected."
  }
}

variable "addon_versions" {
  description = "Pin release versions confirmed for EKS 1.35 in the target region; VPC CNI must be at least 1.21.0 for NetworkPolicy and the EBS CSI driver must be at least 1.58.0 for cluster-scoped volume tags."
  type = object({
    vpc_cni    = string
    kube_proxy = string
    coredns    = string
    ebs_csi    = string
  })
  validation {
    condition     = alltrue([for version in values(var.addon_versions) : can(regex("^v[0-9]+[.][0-9]+[.][0-9]+-eksbuild[.][0-9]+$", version))])
    error_message = "Provide four exact EKS add-on release versions."
  }
  validation {
    condition = try(
      tonumber(split(".", trimprefix(var.addon_versions.vpc_cni, "v"))[0]) > 1 ||
      (tonumber(split(".", trimprefix(var.addon_versions.vpc_cni, "v"))[0]) == 1 &&
      tonumber(split(".", trimprefix(var.addon_versions.vpc_cni, "v"))[1]) >= 21),
      false
    )
    error_message = "Amazon VPC CNI 1.21.0 or newer is required for EKS NetworkPolicy enforcement."
  }
  validation {
    condition = try(
      tonumber(split(".", trimprefix(var.addon_versions.ebs_csi, "v"))[0]) > 1 ||
      (tonumber(split(".", trimprefix(var.addon_versions.ebs_csi, "v"))[0]) == 1 &&
      tonumber(split(".", trimprefix(var.addon_versions.ebs_csi, "v"))[1]) >= 58),
      false
    )
    error_message = "Amazon EBS CSI 1.58.0 or newer is required for cluster-scoped volume and snapshot tags."
  }
}
