# GitHub Actions Workflows

## Pull request checks

`ci-pr.yaml` runs the upstream Go/.NET unit tests and `go test ./...` for the complete frontend module. `ci-main.yaml` repeats the frontend module tests on main/release pushes. `quantumshield-ci.yaml` runs the QuantumShield security pipeline: secret checks, workflow and contract lint, orchestrator tests, SAST, dependency scanning, rendered manifest/IaC scanning, and digest-bound image evidence. Pull request workflows have read-only repository permissions and no cloud identity or deployment step.

`dast-pqc-verify.yaml` is a separate local-only gate. It runs a pinned Nuclei scan against the ephemeral loopback NGINX endpoint and checks hybrid TLS negotiation plus classical-only refusal. It has no cloud credentials and does not verify a public or AWS endpoint.

`quantumshield-aws-foundation-audit.yaml` is manually dispatched on the configured branch and repository; protect that branch in GitHub. It uses immutable GitHub OIDC subject claims to assume the persistent Terraform root's read-only inspection role, then checks S3 versioning, Object Lock COMPLIANCE retention and SSE-KMS. It is not a pull-request workflow and cannot write to AWS.

## Archived GKE workflows

The inherited GKE staging deploy and namespace cleanup workflows were removed. `ci-main.yaml` runs only code tests. Local QuantumShield acceptance uses an explicitly selected local Kubernetes context instead.

## Release publishing

The inherited GCP `make-release.yaml` GitHub Actions entrypoint was removed so this repository cannot authenticate to Google Cloud or publish Online Boutique images to Google Artifact Registry through a manually dispatched workflow. The upstream files under `docs/releasing/` remain for source provenance only and are not part of the QuantumShield release path. AWS image publication is performed by the reviewed local `scripts/publish-aws-ecr-images.ps1` workflow in `docs/guides/03-aws-terraform-deploy-guide.md`; this script is not run by GitHub Actions and requires an operator-configured AWS identity and Terraform state.
