#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: aws-start.sh --expected-account-id ID --expected-cluster-name NAME --region REGION --backend-config FILE --var-file FILE [--apply]

Default mode prints a plan only. --apply requires an exact account/region confirmation
and then Terraform's own interactive apply confirmation. Only 02-ephemeral-eks is targeted.
EOF
}

expected_account= expected_cluster= region= backend_config= var_file= apply=false
while (($#)); do
  case "$1" in
    --expected-account-id) (($# >= 2)) || { usage >&2; exit 2; }; expected_account=$2; shift 2 ;;
    --expected-cluster-name) (($# >= 2)) || { usage >&2; exit 2; }; expected_cluster=$2; shift 2 ;;
    --region) (($# >= 2)) || { usage >&2; exit 2; }; region=$2; shift 2 ;;
    --backend-config) (($# >= 2)) || { usage >&2; exit 2; }; backend_config=$2; shift 2 ;;
    --var-file) (($# >= 2)) || { usage >&2; exit 2; }; var_file=$2; shift 2 ;;
    --apply) apply=true; shift ;;
    --help|-h) usage; exit 0 ;;
    *) printf 'Unknown argument: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/lib/aws-finops.sh"
qs_reject_terraform_overrides
qs_require_target "$expected_account" "$region"
[[ "$expected_cluster" =~ ^[a-z][a-z0-9-]{1,30}$ ]] || qs_fail 'Supply the exact Terraform EKS cluster name.'
backend_config=$(qs_absolute_file "$backend_config")
var_file=$(qs_absolute_file "$var_file")
qs_require_state_key "$backend_config" 'quantumshield/02-ephemeral-eks/terraform.tfstate'
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../terraform/aws/02-ephemeral-eks" && pwd)
qs_verify_caller "$expected_account" "$region"
terraform -chdir="$root" init "-backend-config=$backend_config" -lockfile=readonly
qs_require_default_workspace "$root"
qs_verify_terraform_target "$root" "$var_file" "$region" "$expected_account" "$expected_cluster"
terraform -chdir="$root" validate -no-color

if [[ "$apply" != true ]]; then
  terraform -chdir="$root" plan -var-file="$var_file"
  exit 0
fi

qs_confirm "START QUANTUMSHIELD EKS $expected_cluster $region $expected_account" \
  'Terraform will create the ephemeral QuantumShield EKS layer. Review the plan and cost before approving.'
terraform -chdir="$root" apply -var-file="$var_file"
