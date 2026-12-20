#!/usr/bin/env bash

qs_fail() { printf 'ERROR: %s\n' "$1" >&2; exit 1; }

qs_require_target() {
  [[ "$1" =~ ^[0-9]{12}$ ]] || qs_fail 'Expected AWS account ID must be 12 digits.'
  [[ "$2" =~ ^[a-z0-9]+(-[a-z0-9]+)+$ ]] || qs_fail 'Supply a valid AWS region.'
  command -v aws >/dev/null || qs_fail 'aws CLI is required.'
  command -v terraform >/dev/null || qs_fail 'terraform is required.'
}

qs_absolute_file() {
  [[ -f "$1" && -r "$1" ]] || qs_fail "File does not exist or is not readable: $1"
  (cd -- "$(dirname -- "$1")" && printf '%s/%s\n' "$PWD" "$(basename -- "$1")")
}

qs_require_state_key() {
  local file=$1 expected=$2
  awk -v expected="$expected" '
    /^[[:space:]]*(#|$)/ { next }
    /^[[:space:]]*key[[:space:]]*=/ {
      count++
      value=$0
      sub(/^[[:space:]]*key[[:space:]]*=[[:space:]]*/, "", value)
      sub(/[[:space:]]+#.*$/, "", value)
      sub(/[[:space:]]+\/\/.*$/, "", value)
      gsub(/[[:space:]]/, "", value)
      if (value == "\"" expected "\"") valid++
    }
    END { exit !(count == 1 && valid == 1) }
  ' "$file" || qs_fail "Backend config must contain exactly one key = \"$expected\" assignment."
}

qs_verify_caller() {
  local expected=$1 region=$2 actual
  actual=$(aws sts get-caller-identity --region "$region" --query Account --output text --no-cli-pager)
  [[ "$actual" == "$expected" ]] || qs_fail "AWS caller account $actual does not match expected account $expected."
}

qs_verify_terraform_target() {
  local root=$1 vars=$2 region=$3 account=$4 expected_cluster=$5 configured_region key_account configured_cluster
  configured_region=$(printf '%s\n' 'var.foundation.region' | terraform -chdir="$root" console -no-color -var-file="$vars" 2>/dev/null | tr -d '"[:space:]')
  key_account=$(printf '%s\n' 'split(":", var.foundation.evidence_kms_key)[4]' | terraform -chdir="$root" console -no-color -var-file="$vars" 2>/dev/null | tr -d '"[:space:]')
  configured_cluster=$(printf '%s\n' 'var.foundation.name' | terraform -chdir="$root" console -no-color -var-file="$vars" 2>/dev/null | tr -d '"[:space:]')
  [[ "$configured_region" == "$region" ]] || qs_fail "Terraform foundation region $configured_region does not match requested region $region."
  [[ "$key_account" == "$account" ]] || qs_fail "Evidence KMS account $key_account does not match expected AWS account $account."
  [[ "$configured_cluster" == "$expected_cluster" ]] || qs_fail "Terraform cluster name $configured_cluster does not match expected cluster $expected_cluster."
}

qs_reject_terraform_overrides() {
  local name
  for name in TF_CLI_ARGS TF_CLI_ARGS_init TF_CLI_ARGS_console TF_CLI_ARGS_validate \
    TF_CLI_ARGS_workspace TF_CLI_ARGS_plan TF_CLI_ARGS_apply TF_CLI_ARGS_output TF_CLI_ARGS_destroy; do
    [[ -z "${!name:-}" ]] || qs_fail "$name must be unset so Terraform cannot receive hidden command-line overrides."
  done
  [[ -z "${TF_DATA_DIR:-}" ]] || qs_fail 'TF_DATA_DIR must be unset so this root uses its local Terraform metadata.'
  [[ -z "${TF_WORKSPACE:-}" ]] || qs_fail 'TF_WORKSPACE must be unset; these scripts only use the default state workspace.'
}

qs_require_default_workspace() {
  local root=$1 workspace
  workspace=$(terraform -chdir="$root" workspace show)
  [[ "$workspace" == default ]] || qs_fail "Terraform workspace $workspace is not the required default workspace."
}

qs_confirm() {
  local expected=$1 prompt=$2 answer
  [[ -t 0 ]] || qs_fail 'Mutating mode requires an interactive terminal.'
  printf '%s\nType exactly: %s\n> ' "$prompt" "$expected" >&2
  IFS= read -r answer || qs_fail 'Confirmation was not received.'
  [[ "$answer" == "$expected" ]] || qs_fail 'Confirmation did not match; no action was taken.'
}
