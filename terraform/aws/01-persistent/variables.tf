variable "region" {
  description = "AWS Region confirmed in the AWS Project settings and used by both layers."
  type        = string
  validation {
    condition     = can(regex("^[a-z]{2}(-gov)?-[a-z]+-[0-9]$", var.region))
    error_message = "Set region to the AWS Project's assigned Region after confirming it in AWS Project settings."
  }
}

variable "eks_addon_registry_account_id" {
  description = "AWS account ID serving Amazon EKS add-on images in this region; confirm it in the EKS image registry table."
  type        = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.eks_addon_registry_account_id))
    error_message = "Supply the 12-digit EKS image registry account ID for the selected region."
  }
}

variable "name" {
  description = "Unique project and cluster name shared by both layers."
  type        = string
  default     = "quantumshield"
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,30}$", var.name))
    error_message = "Use 2–31 lowercase letters, digits or hyphens, starting with a letter."
  }
}

variable "bucket_name" {
  description = "Globally unique name for evidence. Use a separate bucket for Terraform state."
  type        = string
  validation {
    condition = (
      length(var.bucket_name) >= 3 && length(var.bucket_name) <= 63 &&
      can(regex("^[a-z0-9][a-z0-9.-]*[a-z0-9]$", var.bucket_name)) &&
      !strcontains(var.bucket_name, "..") &&
      !can(cidrnetmask("${var.bucket_name}/32")) &&
      !startswith(var.bucket_name, "xn--") &&
      !startswith(var.bucket_name, "sthree-") &&
      !startswith(var.bucket_name, "amzn-s3-demo-") &&
      !endswith(var.bucket_name, "-s3alias") &&
      !endswith(var.bucket_name, "--ol-s3") &&
      !endswith(var.bucket_name, ".mrap") &&
      !endswith(var.bucket_name, "--x-s3") &&
      !endswith(var.bucket_name, "--table-s3") &&
      !endswith(var.bucket_name, "-an")
    )
    error_message = "Use a 3–63 character lowercase S3 general-purpose bucket name with valid boundaries; avoid IP literals, adjacent periods, and AWS-reserved prefixes and suffixes."
  }
}

variable "retention_days" {
  description = "Minimum COMPLIANCE retention for new evidence versions, selected by the owner."
  type        = number
  validation {
    condition     = var.retention_days >= 1 && var.retention_days <= 36500 && floor(var.retention_days) == var.retention_days
    error_message = "Choose a whole number of days between 1 and 36500."
  }
}

variable "availability_zones" {
  description = "Two distinct standard availability zones in the configured region."
  type        = list(string)
  validation {
    condition     = length(var.availability_zones) == 2 && length(distinct(var.availability_zones)) == 2 && alltrue([for zone in var.availability_zones : can(regex("^${var.region}[a-z]$", zone))])
    error_message = "Choose two distinct standard AZ names in the target region."
  }
}

variable "github_repository" {
  description = "GitHub owner/repository allowed to inspect the evidence bucket configuration."
  type        = string
  validation {
    condition     = can(regex("^[a-zA-Z0-9._-]+/[a-zA-Z0-9._-]+$", var.github_repository))
    error_message = "Supply an exact owner/repository."
  }
}

variable "github_owner_id" {
  description = "Immutable numeric GitHub owner ID used in the GitHub Actions OIDC subject."
  type        = string
  validation {
    condition     = can(regex("^[1-9][0-9]*$", var.github_owner_id))
    error_message = "Supply the immutable numeric GitHub owner ID."
  }
}

variable "github_repository_id" {
  description = "Immutable numeric GitHub repository ID used in the GitHub Actions OIDC subject."
  type        = string
  validation {
    condition     = can(regex("^[1-9][0-9]*$", var.github_repository_id))
    error_message = "Supply the immutable numeric GitHub repository ID."
  }
}

variable "github_branch" {
  description = "Branch for GitHub OIDC. Pull request subjects cannot match this role."
  type        = string
  default     = "main"
}

variable "existing_github_oidc_provider_arn" {
  description = "Existing account-wide provider for token.actions.githubusercontent.com, when shared."
  type        = string
  default     = null
  validation {
    condition     = var.existing_github_oidc_provider_arn == null || can(regex("^arn:aws:iam::[0-9]{12}:oidc-provider/token[.]actions[.]githubusercontent[.]com$", var.existing_github_oidc_provider_arn))
    error_message = "Use the ARN of the GitHub Actions OIDC provider."
  }
}

variable "monthly_budget_usd" {
  description = "Operator-selected account-wide monthly actual cost threshold, in USD."
  type        = number
  validation {
    condition     = var.monthly_budget_usd > 0
    error_message = "Set a positive alert threshold."
  }
}

variable "budget_email" {
  description = "Recipient for the account-wide actual-cost alert. Supply privately."
  type        = string
  sensitive   = true
  validation {
    condition     = can(regex("^[^@ ]+@[^@ ]+[.][^@ .]+$", var.budget_email))
    error_message = "Supply one valid email recipient for the budget notification."
  }
}
