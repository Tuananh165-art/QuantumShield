plugin "aws" {
  enabled   = true
  version   = "0.50.0"
  source    = "github.com/terraform-linters/tflint-ruleset-aws"
  signature = "auto"
}

rule "aws_provider_missing_default_tags" {
  enabled = true
  tags    = ["Project", "Layer"]
}

rule "aws_security_group_inline_rules" {
  enabled = true
}

rule "aws_security_group_rule_deprecated" {
  enabled = true
}
