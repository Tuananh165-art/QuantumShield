output "foundation" {
  description = "Use this value as the ephemeral root's foundation input."
  value = {
    name                          = var.name
    region                        = var.region
    retention_days                = var.retention_days
    vpc_id                        = aws_vpc.demo.id
    subnet_ids                    = [for subnet in aws_subnet.workers : subnet.id]
    evidence_bucket               = aws_s3_bucket.evidence.arn
    evidence_kms_key              = aws_kms_key.evidence.arn
    eks_addon_registry_account_id = var.eks_addon_registry_account_id
    kyverno_chart_repository_arn  = aws_ecr_repository.kyverno_chart.arn
    image_repository_arns = concat(
      [aws_ecr_repository.orchestrator.arn],
      [aws_ecr_repository.argocd.arn],
      [for repository in values(aws_ecr_repository.microservices) : repository.arn],
      [for repository in values(aws_ecr_repository.monitoring) : repository.arn],
      [for repository in values(aws_ecr_repository.tunnel) : repository.arn],
      [for repository in values(aws_ecr_repository.pqc) : repository.arn],
      [for repository in values(aws_ecr_repository.kyverno) : repository.arn],
    )
  }
}

output "github_inspect_role_arn" {
  value = aws_iam_role.github_inspect.arn
}

output "release_signing_key_arn" {
  description = "Single-Region ML-DSA-65 KMS key used to sign release manifests."
  value       = aws_kms_key.release_signing.arn
}

output "release_signer_role_arn" {
  description = "Short-lived role allowed to sign QuantumShield releases with ML_DSA_SHAKE_256."
  value       = aws_iam_role.release_signer.arn
}

output "evidence_bucket_name" {
  description = "S3 bucket name for QS_S3_BUCKET in the AWS overlay."
  value       = aws_s3_bucket.evidence.bucket
}

output "orchestrator_repository_url" {
  description = "Immutable ECR repository for the QuantumShield orchestrator image."
  value       = aws_ecr_repository.orchestrator.repository_url
}

output "argocd_repository_url" {
  description = "Immutable, scan-on-push ECR repository for the verified Argo CD image."
  value       = aws_ecr_repository.argocd.repository_url
}

output "microservice_repository_urls" {
  description = "Immutable ECR repositories for the Boutique workload and Redis images."
  value       = { for name, repository in aws_ecr_repository.microservices : name => repository.repository_url }
}

output "monitoring_repository_urls" {
  description = "Immutable ECR repositories for local Prometheus and Grafana when deploying monitoring to AWS."
  value       = { for name, repository in aws_ecr_repository.monitoring : name => repository.repository_url }
}

output "tunnel_repository_urls" {
  description = "Immutable ECR repositories for optional Cloudflare Tunnel workloads."
  value       = { for name, repository in aws_ecr_repository.tunnel : name => repository.repository_url }
}

output "pqc_repository_urls" {
  description = "Immutable, scan-on-push ECR repositories for the PQC gateway image."
  value       = { for name, repository in aws_ecr_repository.pqc : name => repository.repository_url }
}

output "kyverno_repository_urls" {
  description = "Immutable, scanned ECR repositories for the Kyverno chart images."
  value       = { for name, repository in aws_ecr_repository.kyverno : name => repository.repository_url }
}

output "kyverno_chart_repository_arn" {
  description = "Private immutable ECR repository for the verified Kyverno OCI Helm chart."
  value       = aws_ecr_repository.kyverno_chart.arn
}

output "kyverno_chart_repository_url" {
  description = "Private immutable ECR repository for the Kyverno OCI Helm chart."
  value       = aws_ecr_repository.kyverno_chart.repository_url
}
