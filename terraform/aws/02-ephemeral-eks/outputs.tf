output "cluster_name" {
  value = aws_eks_cluster.demo.name
}

output "forensics_role_arn" {
  description = "Use as eks.amazonaws.com/role-arn on security-ops/forensics-mcp."
  value       = aws_iam_role.irsa["forensics"].arn
}

output "argocd_ecr_role_arn" {
  description = "Use as eks.amazonaws.com/role-arn on argocd/argocd-ecr-credential-refresh."
  value       = aws_iam_role.irsa["argocd_ecr"].arn
}

output "github_egress_proxy_private_ip" {
  description = "Private IP for the Argo CD GitHub HTTPS proxy; null when github_egress_proxy_enabled is false."
  value       = var.github_egress_proxy_enabled ? aws_instance.github_egress_proxy[0].private_ip : null
}

output "forensics_endpoint_interfaces" {
  description = "Endpoint identities and private interface data used to render scoped egress policies."
  value = {
    region     = var.foundation.region
    vpc_id     = var.foundation.vpc_id
    subnet_ids = var.foundation.subnet_ids
    endpoints = merge(
      { for service, endpoint in aws_vpc_endpoint.forensics : service => {
        endpoint_id           = endpoint.id
        service_name          = endpoint.service_name
        vpc_id                = endpoint.vpc_id
        subnet_ids            = endpoint.subnet_ids
        network_interface_ids = endpoint.network_interface_ids
      } },
      { for service, endpoint in aws_vpc_endpoint.nodes : service => {
        endpoint_id           = endpoint.id
        service_name          = endpoint.service_name
        vpc_id                = endpoint.vpc_id
        subnet_ids            = endpoint.subnet_ids
        network_interface_ids = endpoint.network_interface_ids
      } },
    )
  }
}
