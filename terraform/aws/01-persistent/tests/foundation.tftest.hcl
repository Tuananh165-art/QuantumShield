mock_provider "aws" {}

variables {
  region                        = "ap-southeast-1"
  eks_addon_registry_account_id = "602401143452"
  bucket_name                   = "offline-test-evidence"
  retention_days                = 7
  availability_zones            = ["ap-southeast-1a", "ap-southeast-1b"]
  github_repository             = "example/demo"
  github_owner_id               = "12345"
  github_repository_id          = "67890"
  monthly_budget_usd            = 100
  budget_email                  = "operator@example.invalid"
}

run "reject_invalid_eks_addon_registry_account_id" {
  command = plan
  variables {
    eks_addon_registry_account_id = "not-an-account"
  }
  expect_failures = [var.eks_addon_registry_account_id]
}

run "reject_malformed_project_region" {
  command = plan
  variables {
    region = "not-a-region"
  }
  expect_failures = [var.region]
}

run "reject_s3_bucket_name_shorter_than_three_characters" {
  command = plan
  variables { bucket_name = "ab" }
  expect_failures = [var.bucket_name]
}

run "reject_s3_bucket_name_longer_than_sixty_three_characters" {
  command = plan
  variables { bucket_name = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }
  expect_failures = [var.bucket_name]
}

run "reject_uppercase_or_unsupported_s3_bucket_characters" {
  command = plan
  variables { bucket_name = "Invalid_bucket" }
  expect_failures = [var.bucket_name]
}

run "reject_s3_bucket_name_with_adjacent_periods" {
  command = plan
  variables { bucket_name = "invalid..name" }
  expect_failures = [var.bucket_name]
}

run "reject_ip_address_s3_bucket_name" {
  command = plan
  variables { bucket_name = "192.168.5.4" }
  expect_failures = [var.bucket_name]
}

run "reject_reserved_s3_bucket_prefixes" {
  command = plan
  variables { bucket_name = "xn--reserved-name" }
  expect_failures = [var.bucket_name]
}

run "reject_s3_website_reserved_bucket_prefix" {
  command = plan
  variables { bucket_name = "sthree-evidence" }
  expect_failures = [var.bucket_name]
}

run "reject_s3_demo_reserved_bucket_prefix" {
  command = plan
  variables { bucket_name = "amzn-s3-demo-evidence" }
  expect_failures = [var.bucket_name]
}

run "reject_s3_bucket_names_with_invalid_boundaries" {
  command = plan
  variables { bucket_name = "-evidence-bucket" }
  expect_failures = [var.bucket_name]
}

run "reject_s3_access_point_alias_suffix" {
  command = plan
  variables { bucket_name = "evidence-s3alias" }
  expect_failures = [var.bucket_name]
}

run "reject_s3_object_lambda_alias_suffix" {
  command = plan
  variables { bucket_name = "evidence--ol-s3" }
  expect_failures = [var.bucket_name]
}

run "reject_s3_multi_region_access_point_suffix" {
  command = plan
  variables { bucket_name = "evidence.mrap" }
  expect_failures = [var.bucket_name]
}

run "reject_s3_directory_bucket_suffix" {
  command = plan
  variables { bucket_name = "evidence--x-s3" }
  expect_failures = [var.bucket_name]
}

run "reject_s3_table_bucket_suffix" {
  command = plan
  variables { bucket_name = "evidence--table-s3" }
  expect_failures = [var.bucket_name]
}

run "reject_account_regional_suffix_for_global_bucket_resource" {
  command = plan
  variables { bucket_name = "evidence-an" }
  expect_failures = [var.bucket_name]
}

run "protect_evidence" {
  command = apply

  assert {
    condition = (
      aws_s3_bucket.evidence.object_lock_enabled && !aws_s3_bucket.evidence.force_destroy &&
      aws_s3_bucket_versioning.evidence.versioning_configuration[0].status == "Enabled" &&
      aws_s3_bucket_object_lock_configuration.evidence.rule[0].default_retention[0].mode == "COMPLIANCE" &&
      aws_s3_bucket_object_lock_configuration.evidence.rule[0].default_retention[0].days == var.retention_days &&
      one(aws_s3_bucket_server_side_encryption_configuration.evidence.rule).apply_server_side_encryption_by_default[0].sse_algorithm == "aws:kms" &&
      one(aws_s3_bucket_server_side_encryption_configuration.evidence.rule).apply_server_side_encryption_by_default[0].kms_master_key_id == aws_kms_key.evidence.arn &&
      !one(aws_s3_bucket_server_side_encryption_configuration.evidence.rule).bucket_key_enabled &&
      jsondecode(aws_s3_bucket_policy.evidence.policy).Statement[0].Sid == "RequireTLS" &&
      jsondecode(aws_s3_bucket_policy.evidence.policy).Statement[0].Effect == "Deny" &&
      jsondecode(aws_s3_bucket_policy.evidence.policy).Statement[0].Principal == "*" &&
      jsondecode(aws_s3_bucket_policy.evidence.policy).Statement[0].Action == "s3:*" &&
      toset(jsondecode(aws_s3_bucket_policy.evidence.policy).Statement[0].Resource) == toset([
        aws_s3_bucket.evidence.arn, "${aws_s3_bucket.evidence.arn}/*",
      ]) &&
      jsondecode(aws_s3_bucket_policy.evidence.policy).Statement[0].Condition.Bool["aws:SecureTransport"] == "false" &&
      jsondecode(aws_s3_bucket_policy.evidence.policy).Statement[1].Sid == "RequireKMSEncryption" &&
      jsondecode(aws_s3_bucket_policy.evidence.policy).Statement[1].Effect == "Deny" &&
      jsondecode(aws_s3_bucket_policy.evidence.policy).Statement[1].Action == "s3:PutObject" &&
      jsondecode(aws_s3_bucket_policy.evidence.policy).Statement[1].Resource == "${aws_s3_bucket.evidence.arn}/*" &&
      jsondecode(aws_s3_bucket_policy.evidence.policy).Statement[1].Condition.StringNotEquals["s3:x-amz-server-side-encryption"] == "aws:kms" &&
      jsondecode(aws_s3_bucket_policy.evidence.policy).Statement[2].Sid == "RequireEvidenceKey" &&
      jsondecode(aws_s3_bucket_policy.evidence.policy).Statement[2].Effect == "Deny" &&
      jsondecode(aws_s3_bucket_policy.evidence.policy).Statement[2].Action == "s3:PutObject" &&
      jsondecode(aws_s3_bucket_policy.evidence.policy).Statement[2].Resource == "${aws_s3_bucket.evidence.arn}/*" &&
      jsondecode(aws_s3_bucket_policy.evidence.policy).Statement[2].Condition.StringNotEquals["s3:x-amz-server-side-encryption-aws-kms-key-id"] == aws_kms_key.evidence.arn &&
      jsondecode(aws_s3_bucket_policy.evidence.policy).Statement[3].Sid == "DenyDeleteMarkers" &&
      jsondecode(aws_s3_bucket_policy.evidence.policy).Statement[3].Effect == "Deny" &&
      jsondecode(aws_s3_bucket_policy.evidence.policy).Statement[3].Principal == "*" &&
      jsondecode(aws_s3_bucket_policy.evidence.policy).Statement[3].Action == "s3:DeleteObject" &&
      jsondecode(aws_s3_bucket_policy.evidence.policy).Statement[3].Resource == "${aws_s3_bucket.evidence.arn}/*" &&
      aws_kms_key.evidence.enable_key_rotation &&
      aws_s3_bucket_public_access_block.evidence.restrict_public_buckets &&
      output.evidence_bucket_name == aws_s3_bucket.evidence.bucket
    )
    error_message = "Evidence must retain encrypted, private, locked versions."
  }

  assert {
    condition     = length(aws_subnet.workers) == 2 && alltrue([for subnet in aws_subnet.workers : subnet.map_public_ip_on_launch])
    error_message = "Zero-NAT workers need two public subnets across AZs."
  }
}

run "protect_release_signing_key_and_limit_signer" {
  command = plan

  assert {
    condition = (
      aws_kms_key.release_signing.customer_master_key_spec == "ML_DSA_65" &&
      aws_kms_key.release_signing.key_usage == "SIGN_VERIFY" &&
      !aws_kms_key.release_signing.multi_region &&
      aws_kms_key.release_signing.deletion_window_in_days == 30 &&
      aws_kms_alias.release_signing.name == "alias/${var.name}/release-signing" &&
      jsondecode(aws_iam_role.release_signer.assume_role_policy).Statement[0].Action == "sts:AssumeRole" &&
      jsondecode(aws_iam_role.release_signer.assume_role_policy).Statement[0].Condition.ArnEquals["aws:PrincipalArn"] == "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/AccountFullAccessRole" &&
      toset(jsondecode(aws_iam_role_policy.release_signer.policy).Statement[0].Action) == toset(["kms:Sign"]) &&
      jsondecode(aws_iam_role_policy.release_signer.policy).Statement[0].Resource == aws_kms_key.release_signing.arn &&
      jsondecode(aws_iam_role_policy.release_signer.policy).Statement[0].Condition.StringEquals["kms:SigningAlgorithm"] == "ML_DSA_SHAKE_256" &&
      toset(jsondecode(aws_iam_role_policy.release_signer.policy).Statement[1].Action) == toset(["kms:DescribeKey", "kms:GetPublicKey"]) &&
      output.release_signing_key_arn == aws_kms_key.release_signing.arn &&
      output.release_signer_role_arn == aws_iam_role.release_signer.arn
    )
    error_message = "Release signatures must use a retained single-Region ML-DSA-65 key and a narrowly scoped signer role."
  }
}

run "bind_github_inspection_role_to_immutable_repository_subject" {
  command = plan

  assert {
    condition = (
      jsondecode(aws_iam_role.github_inspect.assume_role_policy).Statement[0].Principal.Federated == aws_iam_openid_connect_provider.github[0].arn &&
      jsondecode(aws_iam_role.github_inspect.assume_role_policy).Statement[0].Action == "sts:AssumeRoleWithWebIdentity" &&
      jsondecode(aws_iam_role.github_inspect.assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:aud"] == "sts.amazonaws.com" &&
      jsondecode(aws_iam_role.github_inspect.assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"] == "repo:example@12345/demo@67890:ref:refs/heads/main" &&
      toset(jsondecode(aws_iam_role_policy.github_inspect.policy).Statement[0].Action) == toset([
        "s3:GetBucketVersioning", "s3:GetBucketObjectLockConfiguration", "s3:GetEncryptionConfiguration",
      ]) &&
      jsondecode(aws_iam_role_policy.github_inspect.policy).Statement[0].Resource == aws_s3_bucket.evidence.arn
    )
    error_message = "GitHub OIDC trust must bind the immutable repository/owner IDs, branch, audience and read-only evidence bucket policy."
  }
}

run "protect_orchestrator_images" {
  command = plan

  assert {
    condition = (
      aws_ecr_repository.orchestrator.image_tag_mutability == "IMMUTABLE" &&
      aws_ecr_repository.orchestrator.image_scanning_configuration[0].scan_on_push &&
      !aws_ecr_repository.orchestrator.force_delete &&
      jsondecode(aws_ecr_lifecycle_policy.orchestrator.policy).rules[0].selection.tagPatternList == ["qs-*"] &&
      jsondecode(aws_ecr_lifecycle_policy.orchestrator.policy).rules[0].selection.countType == "imageCountMoreThan" &&
      jsondecode(aws_ecr_lifecycle_policy.orchestrator.policy).rules[0].selection.countNumber == 5 &&
      jsondecode(aws_ecr_lifecycle_policy.orchestrator.policy).rules[0].action.type == "expire" &&
      jsondecode(aws_ecr_lifecycle_policy.orchestrator.policy).rules[1].selection.tagStatus == "untagged" &&
      jsondecode(aws_ecr_lifecycle_policy.orchestrator.policy).rules[1].selection.countType == "sinceImagePushed" &&
      jsondecode(aws_ecr_lifecycle_policy.orchestrator.policy).rules[1].selection.countUnit == "days" &&
      jsondecode(aws_ecr_lifecycle_policy.orchestrator.policy).rules[1].selection.countNumber == 1 &&
      jsondecode(aws_ecr_lifecycle_policy.orchestrator.policy).rules[1].action.type == "expire" &&
      length(output.orchestrator_repository_url) > 0 &&
      contains(output.foundation.image_repository_arns, aws_ecr_repository.orchestrator.arn) &&
      output.foundation.eks_addon_registry_account_id == var.eks_addon_registry_account_id
    )
    error_message = "Orchestrator images must use immutable tags, scan-on-push, bounded retention and a protected repository."
  }
}

run "protect_microservice_images" {
  command = plan

  assert {
    condition = (
      length(aws_ecr_repository.microservices) == 10 &&
      toset(keys(aws_ecr_repository.microservices)) == toset([
        "cartservice", "checkoutservice", "currencyservice", "emailservice", "frontend",
        "paymentservice", "productcatalogservice", "recommendationservice", "redis", "shippingservice",
      ]) &&
      alltrue([for repository in aws_ecr_repository.microservices :
        repository.image_tag_mutability == "IMMUTABLE" &&
        repository.image_scanning_configuration[0].scan_on_push &&
        !repository.force_delete
      ]) &&
      length(aws_ecr_lifecycle_policy.microservices) == 9 &&
      toset(keys(aws_ecr_lifecycle_policy.microservices)) == toset([
        "cartservice", "checkoutservice", "currencyservice", "emailservice", "frontend",
        "paymentservice", "productcatalogservice", "recommendationservice", "shippingservice",
      ]) &&
      alltrue([for policy in aws_ecr_lifecycle_policy.microservices :
        jsondecode(policy.policy).rules[0].selection.tagPatternList == ["qs-*"] &&
        jsondecode(policy.policy).rules[0].selection.countType == "imageCountMoreThan" &&
        jsondecode(policy.policy).rules[0].selection.countNumber == 5 &&
        jsondecode(policy.policy).rules[0].action.type == "expire" &&
        jsondecode(policy.policy).rules[1].selection.tagStatus == "untagged" &&
        jsondecode(policy.policy).rules[1].selection.countType == "sinceImagePushed" &&
        jsondecode(policy.policy).rules[1].selection.countUnit == "days" &&
        jsondecode(policy.policy).rules[1].selection.countNumber == 1 &&
        jsondecode(policy.policy).rules[1].action.type == "expire"
      ]) &&
      length(output.microservice_repository_urls) == 10 &&
      alltrue([for repository in aws_ecr_repository.microservices : contains(output.foundation.image_repository_arns, repository.arn)]) &&
      length(output.foundation.image_repository_arns) == 23
    )
    error_message = "The exact deployed Boutique and Redis image set needs protected, scanned ECR repositories and safe lifecycle retention."
  }
}

run "protect_argocd_image" {
  command = plan

  assert {
    condition = (
      aws_ecr_repository.argocd.name == "${var.name}/argocd" &&
      aws_ecr_repository.argocd.image_tag_mutability == "IMMUTABLE" &&
      aws_ecr_repository.argocd.image_scanning_configuration[0].scan_on_push &&
      !aws_ecr_repository.argocd.force_delete &&
      jsondecode(aws_ecr_lifecycle_policy.argocd.policy).rules[0].selection.tagPatternList == ["qs-*"] &&
      jsondecode(aws_ecr_lifecycle_policy.argocd.policy).rules[0].selection.countNumber == 5 &&
      output.argocd_repository_url == aws_ecr_repository.argocd.repository_url &&
      contains(output.foundation.image_repository_arns, aws_ecr_repository.argocd.arn) &&
      length(output.foundation.image_repository_arns) == 23
    )
    error_message = "Argo CD needs a separate immutable, scanned ECR repository with protected release retention."
  }
}

run "protect_monitoring_images" {
  command = plan

  assert {
    condition = (
      toset(keys(aws_ecr_repository.monitoring)) == toset(["grafana", "prometheus"]) &&
      length(aws_ecr_lifecycle_policy.monitoring) == 2 &&
      alltrue([for repository in aws_ecr_repository.monitoring :
        repository.image_tag_mutability == "IMMUTABLE" &&
        repository.image_scanning_configuration[0].scan_on_push &&
        !repository.force_delete &&
        contains(output.foundation.image_repository_arns, repository.arn)
      ]) &&
      length(output.monitoring_repository_urls) == 2
    )
    error_message = "Prometheus and Grafana need immutable, scanned, protected ECR repositories."
  }
}

run "protect_cloudflared_image" {
  command = plan

  assert {
    condition = (
      toset(keys(aws_ecr_repository.tunnel)) == toset(["cloudflared"]) &&
      length(aws_ecr_lifecycle_policy.tunnel) == 1 &&
      aws_ecr_repository.tunnel["cloudflared"].image_tag_mutability == "IMMUTABLE" &&
      aws_ecr_repository.tunnel["cloudflared"].image_scanning_configuration[0].scan_on_push &&
      !aws_ecr_repository.tunnel["cloudflared"].force_delete &&
      contains(output.foundation.image_repository_arns, aws_ecr_repository.tunnel["cloudflared"].arn) &&
      length(output.tunnel_repository_urls) == 1
    )
    error_message = "The optional Cloudflare Tunnel image needs a protected, scanned ECR mirror."
  }
}

run "protect_pqc_nginx_image" {
  command = plan

  assert {
    condition = (
      toset(keys(aws_ecr_repository.pqc)) == toset(["pqc-nginx"]) &&
      length(aws_ecr_lifecycle_policy.pqc) == 1 &&
      aws_ecr_repository.pqc["pqc-nginx"].name == "${var.name}/pqc-nginx" &&
      aws_ecr_repository.pqc["pqc-nginx"].image_tag_mutability == "IMMUTABLE" &&
      aws_ecr_repository.pqc["pqc-nginx"].image_scanning_configuration[0].scan_on_push &&
      !aws_ecr_repository.pqc["pqc-nginx"].force_delete &&
      contains(output.foundation.image_repository_arns, aws_ecr_repository.pqc["pqc-nginx"].arn) &&
      output.pqc_repository_urls["pqc-nginx"] == aws_ecr_repository.pqc["pqc-nginx"].repository_url
    )
    error_message = "The PQC NGINX gateway needs an immutable, scanned ECR repository and exact pull allowlist entry."
  }
}

run "protect_kyverno_images" {
  command = plan

  assert {
    condition = (
      toset(keys(aws_ecr_repository.kyverno)) == toset([
        "kyverno/background-controller", "kyverno/cleanup-controller", "kyverno/kyverno",
        "kyverno/kyverno-cli", "kyverno/kyvernopre", "kyverno/readiness-checker",
        "kyverno/reports-controller",
      ]) &&
      length(aws_ecr_lifecycle_policy.kyverno) == 7 &&
      alltrue([for repository in aws_ecr_repository.kyverno :
        repository.image_tag_mutability == "IMMUTABLE" &&
        repository.image_scanning_configuration[0].scan_on_push &&
        !repository.force_delete &&
        contains(output.foundation.image_repository_arns, repository.arn)
      ]) &&
      length(output.kyverno_repository_urls) == 7 &&
      length(output.foundation.image_repository_arns) == 23
    )
    error_message = "Every Kyverno controller, hook and chart-test image needs a protected, scanned ECR mirror."
  }
}

run "protect_kyverno_chart" {
  command = plan

  assert {
    condition = (
      aws_ecr_repository.kyverno_chart.name == "${var.name}/kyverno" &&
      aws_ecr_repository.kyverno_chart.image_tag_mutability == "IMMUTABLE" &&
      !aws_ecr_repository.kyverno_chart.force_delete &&
      !aws_ecr_repository.kyverno_chart.image_scanning_configuration[0].scan_on_push &&
      output.kyverno_chart_repository_arn == aws_ecr_repository.kyverno_chart.arn &&
      output.kyverno_chart_repository_url == aws_ecr_repository.kyverno_chart.repository_url &&
      output.foundation.kyverno_chart_repository_arn == aws_ecr_repository.kyverno_chart.arn &&
      length(output.foundation.image_repository_arns) == 23
    )
    error_message = "The immutable Kyverno chart artifact must be protected and exposed separately from the scanned workload image set."
  }
}

run "account_budget_alerts" {
  command = apply

  assert {
    condition = (
      aws_budgets_budget.account.limit_amount == tostring(var.monthly_budget_usd) &&
      length(aws_budgets_budget.account.notification) == length(toset([5, 10, var.monthly_budget_usd])) &&
      toset([for alert in aws_budgets_budget.account.notification : alert.threshold]) == toset([5, 10, var.monthly_budget_usd])
    )
    error_message = "The account budget must notify at $5, $10 and the configured monthly budget limit, without duplicate thresholds."
  }

  assert {
    condition = alltrue([for alert in aws_budgets_budget.account.notification :
      alert.notification_type == "ACTUAL" &&
      alert.comparison_operator == "GREATER_THAN" &&
      alert.threshold_type == "ABSOLUTE_VALUE"
    ])
    error_message = "The account budget notifications must cover actual spend thresholds."
  }

  assert {
    condition = alltrue([for alert in aws_budgets_budget.account.notification :
      length(alert.subscriber_email_addresses) == 1
    ])
    error_message = "Each account budget threshold must notify exactly one operator."
  }
}

run "reject_duplicate_zones" {
  command = plan
  variables {
    availability_zones = ["ap-southeast-1a", "ap-southeast-1a"]
  }
  expect_failures = [var.availability_zones]
}

run "reject_non_numeric_github_repository_id" {
  command = plan
  variables {
    github_repository_id = "example-repository"
  }
  expect_failures = [var.github_repository_id]
}
