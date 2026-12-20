terraform {
  required_version = ">= 1.10, < 2.0"
  backend "s3" {}
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.35.0"
    }
  }
}

provider "aws" {
  region = var.foundation.region
  default_tags {
    tags = {
      Project              = "QuantumShield"
      Layer                = "ephemeral"
      QuantumShieldCluster = var.foundation.name
    }
  }
}
