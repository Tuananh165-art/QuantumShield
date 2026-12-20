# Rendered QuantumShield AWS deployment

Generated from the source repository without modifying it.

- AWS account: 123456789012
- AWS region: us-east-1
- EKS cluster: qshield-test
- Immutable image release: qs-20261212203233-1234567-12345678
- GitOps source: https://github.com/quantumshield/demo.git (main)

Review every generated manifest and commit this tree to the owner-controlled GitOps repository before syncing Argo CD. This renderer does not apply Kubernetes resources or mutate AWS. It does not include Secrets or credentials.

The workload overlay is `kustomize/overlays/aws`; the opt-in Cloudflare path is `kustomize/overlays/aws-cloudflare`. Render each with `kubectl kustomize` and run the configured policy scanners before Argo sync.