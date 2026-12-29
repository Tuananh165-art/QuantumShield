resource "aws_vpc" "demo" {
  cidr_block           = "10.42.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = var.name }
}

resource "aws_subnet" "workers" {
  for_each                = { for index, zone in var.availability_zones : zone => index }
  vpc_id                  = aws_vpc.demo.id
  availability_zone       = each.key
  cidr_block              = cidrsubnet(aws_vpc.demo.cidr_block, 8, each.value)
  map_public_ip_on_launch = true
  tags                    = { Name = "${var.name}-${each.key}" }
}

resource "aws_internet_gateway" "workers" {
  vpc_id = aws_vpc.demo.id
}

resource "aws_route_table" "workers" {
  vpc_id = aws_vpc.demo.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.workers.id
  }
}

resource "aws_route_table_association" "workers" {
  for_each       = aws_subnet.workers
  subnet_id      = each.value.id
  route_table_id = aws_route_table.workers.id
}

resource "aws_kms_key" "evidence" {
  description             = "Encrypt ${var.name} evidence versions"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  lifecycle {
    prevent_destroy = true
  }
}

# ML-DSA release signatures are kept separate from the symmetric S3 evidence
# encryption key. KMS never exports this signing key's private material.
resource "aws_kms_key" "release_signing" {
  description              = "ML-DSA-65 release attestation signing key for ${var.name}"
  customer_master_key_spec = "ML_DSA_65"
  key_usage                = "SIGN_VERIFY"
  multi_region             = false
  deletion_window_in_days  = 30

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_kms_alias" "release_signing" {
  name          = "alias/${var.name}/release-signing"
  target_key_id = aws_kms_key.release_signing.key_id
}

resource "aws_s3_bucket" "evidence" {
  bucket              = var.bucket_name
  object_lock_enabled = true
  force_destroy       = false
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_s3_bucket_public_access_block" "evidence" {
  bucket                  = aws_s3_bucket.evidence.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "evidence" {
  bucket = aws_s3_bucket_versioning.evidence.id
  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = var.retention_days
    }
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.evidence.arn
    }
    # Object-level KMS encryption context binds the writer to evidence/*.
    bucket_key_enabled       = false
    blocked_encryption_types = ["SSE-C"]
  }
}

resource "aws_s3_bucket_policy" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "RequireTLS", Effect = "Deny", Principal = "*", Action = "s3:*"
        Resource  = [aws_s3_bucket.evidence.arn, "${aws_s3_bucket.evidence.arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        Sid       = "RequireKMSEncryption", Effect = "Deny", Principal = "*", Action = "s3:PutObject"
        Resource  = "${aws_s3_bucket.evidence.arn}/*"
        Condition = { StringNotEquals = { "s3:x-amz-server-side-encryption" = "aws:kms" } }
      },
      {
        Sid       = "RequireEvidenceKey", Effect = "Deny", Principal = "*", Action = "s3:PutObject"
        Resource  = "${aws_s3_bucket.evidence.arn}/*"
        Condition = { StringNotEquals = { "s3:x-amz-server-side-encryption-aws-kms-key-id" = aws_kms_key.evidence.arn } }
      },
      {
        Sid      = "DenyDeleteMarkers", Effect = "Deny", Principal = "*", Action = "s3:DeleteObject"
        Resource = "${aws_s3_bucket.evidence.arn}/*"
      }
    ]
  })
  depends_on = [aws_s3_bucket_public_access_block.evidence]
}

resource "aws_iam_openid_connect_provider" "github" {
  count          = var.existing_github_oidc_provider_arn == null ? 1 : 0
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

resource "aws_iam_role" "github_inspect" {
  name = "${var.name}-github-inspect"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = var.existing_github_oidc_provider_arn != null ? var.existing_github_oidc_provider_arn : aws_iam_openid_connect_provider.github[0].arn }
      Condition = { StringEquals = {
        "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
        "token.actions.githubusercontent.com:sub" = "repo:${split("/", var.github_repository)[0]}@${var.github_owner_id}/${split("/", var.github_repository)[1]}@${var.github_repository_id}:ref:refs/heads/${var.github_branch}"
      } }
    }]
  })
}

resource "aws_iam_role_policy" "github_inspect" {
  role = aws_iam_role.github_inspect.id
  name = "inspect-evidence-configuration"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetBucketVersioning", "s3:GetBucketObjectLockConfiguration", "s3:GetEncryptionConfiguration"]
      Resource = aws_s3_bucket.evidence.arn
    }]
  })
}

# A short-lived operator role limits the local release signer to one operation
# on this key. It trusts only the managed project role used by `aws login`.
data "aws_caller_identity" "current" {}

resource "aws_iam_role" "release_signer" {
  name = "${var.name}-release-signer"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
      Condition = { ArnEquals = {
        "aws:PrincipalArn" = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/AccountFullAccessRole"
      } }
    }]
  })
}

resource "aws_iam_role_policy" "release_signer" {
  name = "sign-quantumshield-release-attestations"
  role = aws_iam_role.release_signer.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["kms:Sign"]
        Resource = aws_kms_key.release_signing.arn
        Condition = { StringEquals = {
          "kms:SigningAlgorithm" = "ML_DSA_SHAKE_256"
        } }
      },
      {
        Effect   = "Allow"
        Action   = ["kms:DescribeKey", "kms:GetPublicKey"]
        Resource = aws_kms_key.release_signing.arn
      },
    ]
  })
}

resource "aws_budgets_budget" "account" {
  name         = "${var.name}-monthly-account"
  budget_type  = "COST"
  time_unit    = "MONTHLY"
  limit_unit   = "USD"
  limit_amount = tostring(var.monthly_budget_usd)
  dynamic "notification" {
    for_each = toset([5, 10, var.monthly_budget_usd])

    content {
      notification_type          = "ACTUAL"
      comparison_operator        = "GREATER_THAN"
      threshold                  = notification.value
      threshold_type             = "ABSOLUTE_VALUE"
      subscriber_email_addresses = [var.budget_email]
    }
  }
}

resource "aws_ecr_repository" "orchestrator" {
  name                 = "${var.name}/ai-agent-orchestrator"
  image_tag_mutability = "IMMUTABLE"
  force_delete         = false
  image_scanning_configuration { scan_on_push = true }
  encryption_configuration { encryption_type = "AES256" }

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_ecr_repository" "argocd" {
  name                 = "${var.name}/argocd"
  image_tag_mutability = "IMMUTABLE"
  force_delete         = false
  image_scanning_configuration { scan_on_push = true }
  encryption_configuration { encryption_type = "AES256" }

  lifecycle {
    prevent_destroy = true
  }
}

locals {
  microservice_image_names = toset([
    "cartservice",
    "checkoutservice",
    "currencyservice",
    "emailservice",
    "frontend",
    "paymentservice",
    "productcatalogservice",
    "recommendationservice",
    "redis",
    "shippingservice",
  ])

  monitoring_image_names = toset(["grafana", "prometheus"])
  tunnel_image_names     = toset(["cloudflared"])
  pqc_image_names        = toset(["pqc-nginx"])
  kyverno_image_names = toset([
    "kyverno/background-controller",
    "kyverno/cleanup-controller",
    "kyverno/kyverno",
    "kyverno/kyverno-cli",
    "kyverno/kyvernopre",
    "kyverno/readiness-checker",
    "kyverno/reports-controller",
  ])

  ecr_image_lifecycle_policy = jsonencode({
    rules = [
      {
        rulePriority = 1
        description  = "Retain the five most recent QuantumShield releases"
        selection = {
          tagStatus      = "tagged"
          tagPatternList = ["qs-*"]
          countType      = "imageCountMoreThan"
          countNumber    = 5
        }
        action = { type = "expire" }
      },
      {
        rulePriority = 2
        description  = "Expire untagged uploads after one day"
        selection = {
          tagStatus   = "untagged"
          countType   = "sinceImagePushed"
          countUnit   = "days"
          countNumber = 1
        }
        action = { type = "expire" }
      },
    ]
  })
}

resource "aws_ecr_lifecycle_policy" "orchestrator" {
  repository = aws_ecr_repository.orchestrator.name
  policy     = local.ecr_image_lifecycle_policy
}

resource "aws_ecr_lifecycle_policy" "argocd" {
  repository = aws_ecr_repository.argocd.name
  policy     = local.ecr_image_lifecycle_policy
}

resource "aws_ecr_lifecycle_policy" "microservices" {
  for_each = {
    for name, repository in aws_ecr_repository.microservices : name => repository
    if name != "redis"
  }
  repository = each.value.name
  policy     = local.ecr_image_lifecycle_policy
}

resource "aws_ecr_lifecycle_policy" "monitoring" {
  for_each   = aws_ecr_repository.monitoring
  repository = each.value.name
  policy     = local.ecr_image_lifecycle_policy
}

resource "aws_ecr_lifecycle_policy" "tunnel" {
  for_each   = aws_ecr_repository.tunnel
  repository = each.value.name
  policy     = local.ecr_image_lifecycle_policy
}

resource "aws_ecr_lifecycle_policy" "pqc" {
  for_each   = aws_ecr_repository.pqc
  repository = each.value.name
  policy     = local.ecr_image_lifecycle_policy
}

resource "aws_ecr_lifecycle_policy" "kyverno" {
  for_each   = aws_ecr_repository.kyverno
  repository = each.value.name
  policy     = local.ecr_image_lifecycle_policy
}

resource "aws_ecr_repository" "microservices" {
  for_each             = local.microservice_image_names
  name                 = "${var.name}/${each.key}"
  image_tag_mutability = "IMMUTABLE"
  force_delete         = false
  image_scanning_configuration { scan_on_push = true }
  encryption_configuration { encryption_type = "AES256" }

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_ecr_repository" "monitoring" {
  for_each             = local.monitoring_image_names
  name                 = "${var.name}/${each.key}"
  image_tag_mutability = "IMMUTABLE"
  force_delete         = false
  image_scanning_configuration { scan_on_push = true }
  encryption_configuration { encryption_type = "AES256" }

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_ecr_repository" "tunnel" {
  for_each             = local.tunnel_image_names
  name                 = "${var.name}/${each.key}"
  image_tag_mutability = "IMMUTABLE"
  force_delete         = false
  image_scanning_configuration { scan_on_push = true }
  encryption_configuration { encryption_type = "AES256" }

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_ecr_repository" "pqc" {
  for_each             = local.pqc_image_names
  name                 = "${var.name}/${each.key}"
  image_tag_mutability = "IMMUTABLE"
  force_delete         = false
  image_scanning_configuration { scan_on_push = true }
  encryption_configuration { encryption_type = "AES256" }

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_ecr_repository" "kyverno" {
  for_each             = local.kyverno_image_names
  name                 = "${var.name}/${each.key}"
  image_tag_mutability = "IMMUTABLE"
  force_delete         = false
  image_scanning_configuration { scan_on_push = true }
  encryption_configuration { encryption_type = "AES256" }

  lifecycle {
    prevent_destroy = true
  }
}

# This immutable OCI Helm chart is pinned to its official release package SHA-256 and rendered-manifest scan.
# ECR image scanning applies to container images, not this Helm chart artifact.
#trivy:ignore:AVD-AWS-0030:exp:2027-12-31
resource "aws_ecr_repository" "kyverno_chart" {
  name                 = "${var.name}/kyverno"
  image_tag_mutability = "IMMUTABLE"
  force_delete         = false
  image_scanning_configuration { scan_on_push = false }
  encryption_configuration { encryption_type = "AES256" }

  lifecycle {
    prevent_destroy = true
  }
}
