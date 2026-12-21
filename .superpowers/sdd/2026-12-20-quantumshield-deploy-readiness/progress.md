# SDD ledger — plan: docs/superpowers/plans/2026-12-20-quantumshield-deploy-readiness.md

## Preflight

- Branch: `main`; user explicitly directed us to continue implementation in this repository.
- Existing working tree: 241 tracked deletions under pytest/readiness scratch paths, 3 modified source files and 2 untracked files before this plan was added. Preserve all of them; do not reset, clean, stage, commit, or push.
- Planned implementation file overlap: Task 1 owns AWS Terraform repository/publisher/renderer/Kustomize files; Task 2 follows and owns region config in the same Terraform/publisher family; Task 3 owns dashboard source/tests. Execute sequentially where files overlap.
- AWS identity currently verified via `quantumshield-terraform`: account `310649434686`, `AccountFullAccessRole`; AWS CLI profile region is `ap-southeast-2`.
- Project assigned Region is not yet confirmed in AWS Settings. Decision: do not hardcode a guessed region; make Terraform/publisher require explicit region and keep all cloud mutation blocked.
- No Terraform plan/apply, AWS resource mutation, Kubernetes mutation, GitHub write, or push is authorized in this plan.

## Tasks

- [x] Task 1: Add the PQC gateway to the AWS image and GitOps path (review complete; no Critical/Important findings, two Minor findings recorded).
- [x] Task 2: Make AWS Region and EKS registry configuration fail closed.
- [x] Task 3: Show live GitHub Actions runs on the DevSecOps dashboard.
- [x] Task 4: Refresh deployment status and handoff checklist.

## Preflight conflict scan

| Pair/task | Shared files or interface | Finding and ruling |
|---|---|---|
| Task 1 ↔ Task 2 | Terraform `main.tf`, `outputs.tf`, `variables.tf`, tests; AWS publisher | Both change the image inventory and publisher contract. Run Task 1 first to add `pqc-nginx`, then Task 2 to remove region defaults; Task 2 must preserve the expanded exact inventory. |
| Task 1 ↔ Task 4 | AWS deploy guide and QuantumShield runbook | Task 1 documents the PQC Secret/image path; Task 4 reconciles all handoff gates. Run Task 4 last so it records the final implementation. |
| Task 2 ↔ Task 4 | AWS deploy guide and QuantumShield runbook | Task 2 adds assigned-Region requirements; Task 4 records the no-apply gate and operator steps. Run Task 4 last. |
| Task 3 ↔ Task 4 | DevSecOps dashboard description in runbook | Task 3 changes the dashboard from static-only to live public Actions status with fallback; Task 4 documents those exact semantics. Run Task 4 last. |
| Task 1 self-check | ECR, publisher, renderer and AWS overlay | All paths must carry the same `pqc-nginx` key; report and render gates check exact source/repository/digest. TLS credentials remain external. No contradiction found. |
| Task 2 self-check | Terraform variables, publisher parameters and docs | Plan requires explicit region plus region-specific EKS registry account; tests and operator guide must carry them together. No contradiction found. |
| Task 3 self-check | Dashboard source and dashboard tests | Static stage map remains; public API failure falls back; test asserts behavior marker and route surface. No contradiction found. |
| Task 4 self-check | Status/runbook docs and TASKS ledger | Docs distinguish source/local/mock acceptance from hosted/cloud runtime evidence; no cloud mutation is added. No contradiction found. |

All plan findings have a ruling above. Task 1 may start.

## Task 3 review

- First implementation: focused pytest reported 2 passed.
- Independent review found an Important UTF-8/mojibake defect in dashboard strings and test fixtures; fix round 1 is in progress. Reviewer also found partial cards can remain if a malformed run throws; fix round 1 covers defensive filtering/clear-before-fallback.
- Reviewer noted the Python tests are static source contracts and do not execute browser DOM behavior; source inspection confirms timeout, textContent, safe run ID, and fallback. Track as a minor coverage limitation unless fix work adds a safe local behavior harness.
- Fix round 1 re-review: UTF-8 defect addressed; malformed mixed array remains partially open because invalid items are silently dropped. Fix round 2 must show fallback on any invalid item while keeping an empty array as a valid no-runs result.
- Fix round 2 re-review: all findings addressed; malformed mixed arrays clear partial cards and show fallback, empty arrays show the no-runs state. Final scoped review found no new Critical/Important issues. `python -m pytest tests/test_devsecops_dashboard.py -q` → 2 passed.

## Evidence

- 2026-12-20 read-only domain audits: PQC, DevSecOps, AI/MCP, AWS/Terraform, and existing task ledger.
- AWS CLI read-only identity verified twice after login; no Terraform or AWS resource mutations run.
- Source checkpoint dated 2026-12-13 reports selected local CNI/ML-DSA/hybrid TLS evidence and open provider/cloud/runtime gates.
- Task 1 implementer reports focused PQC overlay contract 1 passed, ECR publisher fixture tests passed, renderer/Kustomize/failure-cleanup fixtures passed, scoped diff check clean. No Terraform tests or AWS commands ran.
- Task 1 independent review: no Critical/Important findings. Minor findings were stale “22” wording (corrected to 23) and Alpine `openssl` package version not explicitly pinned; the Docker base image is digest-pinned and deployment is digest-bound.
- Task 2 changes: removed Region and EKS add-on registry account defaults, added explicit Region-format validation, required publisher `-Region`, corrected deploy-guide examples to use confirmed project Region / region-specific registry account placeholders, and clarified the Project Settings gate. AWS Project Region remains unverified by the operator.
- Task 2 verification: publisher fixture test passed; persistent Terraform mock tests 30/30; EKS Terraform mock tests 25/25; `terraform validate -no-color` passed in both roots; `terraform fmt -check -recursive terraform/aws/01-persistent terraform/aws/02-ephemeral-eks` passed; focused dashboard tests 2 passed; focused PQC overlay and fail-closed CNI handover contracts 2 passed; renderer/Kustomize/failure-cleanup fixture passed. One broader combined pytest attempt first exposed a stale CNI guide contract; the guide now states the exact guarded mode-setting and rollout behavior and the focused contract passes.
- Task 2 contract-order note: the new malformed-Region and malformed-registry-ID Terraform cases were added after the variable changes, so no RED result was observed for those new cases. The implementation is validated by explicit rejection tests and source inspection; this is a TDD evidence limitation, not a runtime AWS proof.
- Region evidence update: read-only `aws configure get region` returned `ap-southeast-2` for both `quantumshield-project` and `quantumshield-terraform`, matching the earlier Console region screenshot. Since the operator said they were unsure, the docs still require confirmation in AWS Settings before deployment inputs are fixed.
- Final independent review: no Critical/Important findings in Region fail-closed configuration or source-vs-live claims. Minor path mismatch in plan was aligned with `AGENTS.md`.
- Follow-up handover: operator provided AWS Settings screenshot confirming Sydney `ap-southeast-2`, successful STS identity for the intended project and three available AZs. Updated guide with exact Region/registry/AZ values, S3 state bucket bootstrap and verification using versioning, Block Public Access, SSE-S3 and two lockfile state keys, plus explicit local plan/review commands. No cloud mutation was performed by the assistant.
- Task 4 docs: runbook and manual handover checklist identify source vs AWS evidence, the unconfirmed Region blocker, the 23-image/PQC TLS secret path, and dynamic dashboard fallback semantics. No Terraform plan/apply, AWS mutation, Kubernetes mutation, hosted Actions run, or browser E2E was performed.

## Rulings

- Ruling: preserve local mock LLM/GitHub/WORM adapters — the user previously chose simulated adapters for the initial vertical slice and the existing AI/MCP spec explicitly scopes them; production/provider proof will be labeled as a later external gate.
- Ruling: use public read-only GitHub Actions API from the dashboard browser — this adds live run visibility without storing a token in the orchestrator or broadening its denied egress; show an explicit unavailable state for private/rate-limited/network failures.
- Ruling: leave the AWS assigned Region unresolved — the operator reported they have not verified it in Project Settings; fail closed and require explicit Region + regional EKS add-on registry ID, at the cost of delaying any plan until that lookup is complete.
- Ruling: retain the digest-pinned Alpine base without pinning the `openssl` apk revision — the image source base and deployed digest remain pinned; rebuild reproducibility for that package remains a minor follow-up.
- Ruling: work in the authorized current checkout — `.git` is read-only in the supplied workspace profile and the user explicitly asked to continue here; preserve all existing dirty state.
