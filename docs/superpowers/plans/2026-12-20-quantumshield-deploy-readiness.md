# QuantumShield Deploy Readiness Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close source-level gaps that prevent an honest QuantumShield AWS deployment handoff: include the hybrid-PQC gateway in AWS ECR/GitOps, make regional Terraform inputs fail closed, and show real public GitHub Actions status in the DevSecOps dashboard.

**Architecture:** Keep the current LangGraph/HITL and five separately authenticated MCP services. Extend the existing AWS image publisher/renderer and immutable ECR allowlist for the repository's pinned NGINX PQC image. Make the New AWS experience Region and region-specific EKS registry account explicit inputs. The dashboard keeps its explanatory pipeline map and reads public workflow runs from the repository's GitHub Actions API without a token, with a clear fallback to the Actions page.

**Tech Stack:** Terraform AWS provider, Kustomize, PowerShell publisher/renderer, Python/FastAPI static dashboard, GitHub Actions REST API.

**Spec:** `docs/specs/02-pqc-cryptography-and-cbom-spec.md`, `docs/specs/03-aws-finops-terraform-and-gitops-spec.md`, `docs/specs/04-devsecops-8-stage-pipeline-and-policy-spec.md`, `docs/specs/05-ai-agent-mcp-and-dfir-spec.md`, `docs/specs/06-ai-agent-observability.md`, `docs/specs/06-testing-verification-and-demo-spec.md`.

## Global Constraints

- Do not run Terraform `apply`, `destroy`, or `import`; do not run AWS, Kubernetes, or GitHub mutations.
- All regional AWS resources must use the project's assigned Region, which the operator must confirm in AWS Settings > View all projects > New Project > Overview > Additional Info > Region.
- Do not infer AWS runtime acceptance from source configuration, local tests, mock-provider tests, or a GitHub workflow definition.
- Keep ML-DSA-65 evidence signatures and the existing local `X25519MLKEM768` handshake claims scoped to the evidence actually collected.
- Keep unsupported or missing Quantum Readiness runtime proofs at zero; do not add a proof slot without a verifier and owner trust pin.
- The LLM, GitHub remediation, and local WORM adapters remain explicitly labeled mock/local unless a separately configured provider is proven.
- Preserve the existing user's working tree. Do not reset, clean, stage, commit, or push.

## Review Focus

- A `pqc-nginx` digest is present in publisher output, ECR IAM pull allowlists, Terraform outputs, and generated AWS overlay with exact repository/account/region binding.
- The AWS PQC component receives a required TLS Secret and its Kubernetes NetworkPolicy/port matches the existing strict TLS configuration.
- No silent Singapore default or stale EKS image-registry ID can be used for a project whose assigned Region has not been confirmed.
- GitHub Actions dashboard fetch handles unavailable/private/rate-limited APIs and renders untrusted workflow strings with text-only DOM operations.
- Existing static pipeline description, incident dashboard, and security controls remain available when GitHub API status cannot be loaded.

---

### Task 1: Add the PQC gateway to the AWS image and GitOps path

**Files:**
- Modify `terraform/aws/01-persistent/main.tf`, `outputs.tf`, `terraform/aws/02-ephemeral-eks/variables.tf`, `main.tf`, and `terraform/aws/01-persistent/tests/foundation.tftest.hcl`.
- Modify `scripts/publish-aws-ecr-images.ps1`, `scripts/render-aws-deployment.ps1`, `scripts/test-publish-aws-ecr-images.ps1`, and `kustomize/overlays/aws/kustomization.yaml`.
- Modify `kustomize/components/test_aws_overlay.py` and add focused publisher/renderer contracts where the current fixtures permit.
- Modify `docs/guides/03-aws-terraform-deploy-guide.md` and `docs/guides/07-quantumshield-architecture-and-aws-runbook.md`.

**Interfaces:**
- Consumes the existing pinned `kustomize/components/pqc-nginx/Dockerfile` and NGINX TLS configuration.
- Produces immutable ECR repository `quantumshield/pqc-nginx`, a digest-bound publisher report entry, and an AWS rendered deployment containing the PQC component.
- AWS deployment requires an operator-created `qshield-pqc-tls` Secret in namespace `pqc-edge`; its cert/key values must remain outside Git.

- [x] **Step 1: Write failing contracts** for AWS overlay inclusion, ECR repository allowlisting, publisher source build/output, and renderer digest binding.
- [x] **Step 2: Run the focused contract checks** and confirm they fail on the missing PQC image path.
- [x] **Step 3: Implement the smallest Terraform, publisher, renderer, Kustomize, and documentation changes** to route the built image through scan-on-push and exact digest references.
- [x] **Step 4: Run the focused checks** and confirm the new path is complete and existing image counts are updated consistently.

### Task 2: Make AWS Region and EKS registry configuration fail closed

**Files:**
- Modify `terraform/aws/01-persistent/variables.tf`, Terraform tests/README, and `scripts/publish-aws-ecr-images.ps1`.
- Modify `docs/guides/03-aws-terraform-deploy-guide.md`, `docs/guides/07-quantumshield-architecture-and-aws-runbook.md`, and deployment scripts that state an implicit region.

**Interfaces:**
- Persistent Terraform requires explicit `region`, two AZ names in that Region, and the exact EKS add-on registry account ID for that Region.
- EKS uses only the foundation Region. AWS CLI profiles are not proof of the project's assigned Region.
- Deploy/publish commands fail with a clear message when Region or registry account configuration is missing.

- [x] **Step 1: Add configuration contracts** for malformed Region and malformed region-specific EKS registry ID.
- [x] **Step 2: Run the focused contracts** and confirm malformed values are rejected and Region/registry inputs have no defaults.
- [x] **Step 3: Remove unsafe defaults and update operator instructions** to confirm the Region in AWS Settings before filling private tfvars or generating backend configs.
- [x] **Step 4: Run Terraform formatting/validation and focused config contracts**; do not initialize remote state or contact AWS.

### Task 3: Show live GitHub Actions runs on the DevSecOps dashboard

**Files:**
- Modify `src/ai-agent-orchestrator/qshield/devsecops_dashboard.py`.
- Add/update `src/ai-agent-orchestrator/tests/test_devsecops_dashboard.py` and update the runbook dashboard description.

**Interfaces:**
- Browser reads `https://api.github.com/repos/Tuananh165-art/QuantumShield/actions/runs?per_page=10` with no credential or write scope.
- Workflow names, status, conclusion, branch, and run URL are rendered with `textContent`; no user-controlled HTML is inserted.
- On 404/private repository, rate limit, network failure, or malformed response, retain the static stage map and show a clear link to GitHub Actions.

- [x] **Step 1: Add failing tests** for the live-status source and fallback labels while retaining the static map.
- [x] **Step 2: Run focused dashboard tests** and confirm the dynamic status behavior is absent.
- [x] **Step 3: Implement the no-token read-only browser fetch and safe rendering** with timeout/error fallback.
- [x] **Step 4: Run focused dashboard tests** and inspect the final source for injection and credential risks.

### Task 4: Refresh deployment status and handoff checklist

**Files:**
- Update `docs/guides/07-quantumshield-architecture-and-aws-runbook.md` and the task ledger with code vs external evidence boundaries.

**Interfaces:**
- Document local CNI/PQC/ML-DSA evidence separately from AWS EKS, S3 Object Lock, live admission/Falco, hosted workflow, Ambient, and provider-backed AI/GitHub evidence.
- List external operator inputs: confirmed project Region, state bucket, Terraform values, service support/quota/spend check, reviewed plan, TLS Secret, MCP/Grafana secrets, GitOps source, and exact post-deploy probes.

- [x] **Step 1: Reconcile the handoff with actual source and test outputs.**
- [x] **Step 2: Mark source-complete tasks and external AWS/runtime gates separately.**
- [x] **Step 3: Confirm the go/no-go checklist never treats local/mock evidence as AWS proof.**

