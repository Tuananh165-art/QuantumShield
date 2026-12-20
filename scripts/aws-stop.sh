#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: aws-stop.sh --expected-account-id ID --expected-cluster-name NAME --region REGION --backend-config FILE --var-file FILE --context CONTEXT [--destroy]

Default mode prints a destroy plan only. --destroy requires the exact EKS context,
an exact account/region confirmation before Argo CD application deletion, and Terraform's
own interactive destroy confirmation. The persistent 01-persistent layer is never targeted.
EOF
}

expected_account= expected_cluster= region= backend_config= var_file= context= destroy=false
while (($#)); do
  case "$1" in
    --expected-account-id) (($# >= 2)) || { usage >&2; exit 2; }; expected_account=$2; shift 2 ;;
    --expected-cluster-name) (($# >= 2)) || { usage >&2; exit 2; }; expected_cluster=$2; shift 2 ;;
    --region) (($# >= 2)) || { usage >&2; exit 2; }; region=$2; shift 2 ;;
    --backend-config) (($# >= 2)) || { usage >&2; exit 2; }; backend_config=$2; shift 2 ;;
    --var-file) (($# >= 2)) || { usage >&2; exit 2; }; var_file=$2; shift 2 ;;
    --context) (($# >= 2)) || { usage >&2; exit 2; }; context=$2; shift 2 ;;
    --destroy) destroy=true; shift ;;
    --help|-h) usage; exit 0 ;;
    *) printf 'Unknown argument: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/lib/aws-finops.sh"
qs_reject_terraform_overrides
qs_require_target "$expected_account" "$region"
[[ "$expected_cluster" =~ ^[a-z][a-z0-9-]{1,30}$ ]] || qs_fail 'Supply the exact Terraform EKS cluster name.'
command -v kubectl >/dev/null || qs_fail 'kubectl is required.'
[[ -n "$context" ]] || qs_fail 'An explicit EKS --context is required.'
backend_config=$(qs_absolute_file "$backend_config")
var_file=$(qs_absolute_file "$var_file")
qs_require_state_key "$backend_config" 'quantumshield/02-ephemeral-eks/terraform.tfstate'
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../terraform/aws/02-ephemeral-eks" && pwd)
qs_verify_caller "$expected_account" "$region"
terraform -chdir="$root" init "-backend-config=$backend_config" -lockfile=readonly
qs_require_default_workspace "$root"
qs_verify_terraform_target "$root" "$var_file" "$region" "$expected_account" "$expected_cluster"
terraform -chdir="$root" validate -no-color

cluster_name=$(terraform -chdir="$root" output -raw cluster_name)
[[ "$cluster_name" =~ ^[a-z][a-z0-9-]{1,30}$ ]] || qs_fail 'Terraform state returned an invalid EKS cluster name.'
[[ "$cluster_name" == "$expected_cluster" ]] || qs_fail "Terraform state cluster $cluster_name does not match expected cluster $expected_cluster."
expected_context="quantumshield-eks-$cluster_name"
[[ "$context" == "$expected_context" ]] || qs_fail "Context must be exactly $expected_context."
cluster_arn=$(aws eks describe-cluster --name "$cluster_name" --region "$region" --query cluster.arn --output text --no-cli-pager)
cluster_endpoint=$(aws eks describe-cluster --name "$cluster_name" --region "$region" --query cluster.endpoint --output text --no-cli-pager)
[[ "$cluster_arn" == "arn:aws:eks:$region:$expected_account:cluster/$cluster_name" ]] || qs_fail 'EKS cluster ARN does not match the expected account, region, and Terraform state.'
context_endpoint=$(kubectl config view --minify --context "$context" -o jsonpath='{.clusters[0].cluster.server}')
[[ -n "$cluster_endpoint" && "$context_endpoint" == "$cluster_endpoint" ]] || qs_fail 'Kubeconfig context endpoint does not match the selected EKS cluster.'
kubectl --context "$context" cluster-info >/dev/null

if [[ "$destroy" != true ]]; then
  terraform -chdir="$root" plan -destroy -var-file="$var_file"
  exit 0
fi

terraform -chdir="$root" plan -destroy -var-file="$var_file"
qs_confirm "STOP QUANTUMSHIELD EKS $cluster_name $expected_account" \
  'This deletes the ephemeral EKS layer. The persistent evidence bucket and KMS key are outside this Terraform root.'

argocd_namespace=$(kubectl --context "$context" get namespace argocd --ignore-not-found -o name)
if [[ -n "$argocd_namespace" ]]; then
  argocd_crd=$(kubectl --context "$context" get crd applications.argoproj.io --ignore-not-found -o name)
  if [[ -n "$argocd_crd" ]]; then
    candidate_apps=$(kubectl --context "$context" -n argocd get applications.argoproj.io \
      -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}')
    apps=
    for app in quantumshield-aws quantumshield-policies kyverno quantumshield-root; do
      if grep -Fxq -- "$app" <<< "$candidate_apps"; then
        apps+="${apps:+$'\n'}$app"
      fi
    done
    if [[ -n "$apps" ]]; then
      printf 'Argo CD applications to delete in %s:\n%s\n' "$cluster_name" "$apps"
      qs_confirm "DELETE ARGO APPS $cluster_name $expected_account" \
        'The listed QuantumShield applications and their managed resources will be removed before EKS is destroyed.'
      while IFS= read -r app; do
        kubectl --context "$context" -n argocd delete applications.argoproj.io "$app" --wait=true --timeout=15m
      done <<< "$apps"
    fi
  fi
fi

terraform -chdir="$root" destroy -var-file="$var_file"
log_group="/aws/eks/$cluster_name/cluster"
if remaining_log_groups=$(aws logs describe-log-groups --region "$region" --log-group-name-prefix "$log_group" \
  --query "length(logGroups[?logGroupName=='$log_group'])" --output text --no-cli-pager); then
  if [[ "$remaining_log_groups" == "0" ]]; then
    printf 'PASS: EKS control-plane log group is absent after teardown.\n'
  else
    printf 'WARNING: EKS control-plane log group may remain or be recreated while pending logs are processed; inspect it with the read-only audit in docs/guides/04-finops-start-stop-playbook.md.\n' >&2
  fi
else
  printf 'WARNING: Could not inspect the EKS control-plane log group after teardown; run the read-only audit in docs/guides/04-finops-start-stop-playbook.md.\n' >&2
fi
printf 'Ephemeral EKS destroy completed. Persistent S3 evidence and KMS resources were not targeted. Run the remaining read-only audit commands in docs/guides/04-finops-start-stop-playbook.md.\n'
