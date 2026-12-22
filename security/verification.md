# QuantumShield security controls

The pull-request workflow checks out the merge revision with read-only repository access. It fails on any detected secret, matching Semgrep error (including weak TLS minimums, disabled certificate verification, and MD5/SHA-1 use), failed unit or admission test, or high/critical Trivy finding. It builds the four hardened Go services and orchestrator into local OCI tar archives, verifies each manifest digest against its matching blob, and scans each archive with Trivy. CycloneDX SBOMs are emitted for all five images; before deriving CBOM evidence, the forensic signer rejects SBOM JSON with duplicate object keys or non-finite numbers. CI emits both a signer-scoped CBOM and a system CBOM with fixed 80% infrastructure / 20% application-and-DFIR weights. Configuration references receive no verified score, Go workload entries remain unknown, and no runtime verification credit is awarded by the PR build. The in-toto statement binds the system CBOM hash, signer CBOM hash, and SBOM hash. A digest/SBOM-hash inventory for the Go images and the orchestrator statement are signed using a disposable key and Sigstore bundles. The workflow publishes no image.

These source permissions do not prove the GitHub repository's organization settings. Before enabling the workflows, set default `GITHUB_TOKEN` permissions to read-only, protect `main` with required reviews/checks and no force-push or deletion, and restrict manual invocation of workflows with write or OIDC permissions. The inherited GCP release workflow was removed; AWS image publication remains an explicit operator-run local command and is not part of pull request CI.

The IaC stage renders nine Kustomize outputs, including the separately deployed `security-ops` orchestrator/OTel overlay, and scans all rendered manifests plus the AWS Terraform roots under `terraform/aws` with Trivy. The legacy `terraform/` root provisions the upstream GKE sample and is outside this AWS deployment gate; it needs its own GCP network configuration and scan before that separate stack is deployed.

The separate DAST workflow builds a disposable NGINX image and verifies `X25519MLKEM768` negotiation plus certificate/hostname verification and classical-only rejection. It uploads a structured receipt bound to the Git revision and saved image-archive hash. The receipt is scoped to a CI-local container and does not claim the Kubernetes deployment, Ambient HBONE, or Cloudflare tunnel was verified.

## Local checks

```text
python -m unittest discover -s security/tests -v
kubectl kustomize kustomize/security/kyverno
kubectl kustomize kustomize/security/falco
kubectl kustomize kustomize/security/monitoring
actionlint .github/workflows/quantumshield-ci.yaml
semgrep --metrics=off --test --config security/semgrep/weak-crypto.yaml security/semgrep/tests/
kyverno test kustomize/security/kyverno/tests
```

CI downloads Kyverno CLI `v1.20.0` from its official release. It verifies the release `checksums.txt` against the release-page SHA-256, then checks the Linux archive against that pinned manifest before running the suite. Admission uses Kyverno CEL `ValidatingPolicy` resources; the suite supplies offline context for the namespace-wide default-deny lookup.

The Kyverno policies target Pods in `boutique` and `security-ops`. Boutique additionally requires its bidirectional `default-deny` NetworkPolicy before Pod creation. Only `argocd/argocd-application-controller` may manage those policies once admission is enabled. Pod network state can change only under `security-ops/containment-mcp`. Pin every application image, including locally built images, to its real manifest digest before enabling admission. CLI fixtures provide a mock NetworkPolicy through CEL resource context; no cluster resource is read by the test suite.

Trusted release signature admission is **BLOCKED** until the owner supplies the first-party image pattern and a separately trusted Cosign public key. The optional Kyverno `ImageValidatingPolicy` template in `security/release/` expects the public key in ConfigMap `security-ops/quantumshield-release-public-key`, key `publicKey`. It is outside every Kustomization. Scope the pattern to published first-party images. The disposable PR key confers no release identity.

## NetworkPolicy enforcement

The local bootstrap verifies and installs Cilium with kindnet disabled, but cluster readiness alone does not prove policy enforcement. The `quantumshield-cni-ci.yaml` workflow creates a disposable kind cluster and sends real TCP probes with positive controls, checks blocked ingress and egress, verifies the healthy payment sibling remains reachable through the Service, and checks the EndpointSlice identity. It has read-only repository permission and removes only the run-owned cluster. The on-prem guide requires the same packet smoke test before workload deployment. Keep the local CNI gate **BLOCKED** until its real packet probe passes; YAML or source-contract checks are not runtime evidence.

For incident containment, `ISOLATED_VERIFIED` requires both the operator's packet report and a live Kubernetes recheck of the exact target UID/resourceVersion, quarantine label, Service exclusion, and ready active sibling. The packet result remains an operator attestation, not remote attestation of the probe script.

## Runtime checks

The Falco Kustomization packages the two rules for mounting under Falco's rules directory. The separate `canary.yaml` reads a fixed, public ConfigMap marker once. The accompanying JSON records an explicitly synthetic replay. Live syscall detection requires a functioning driver, Kubernetes container metadata and an authenticated Falco/sidekick receiver. Until a fresh Pod UID and event are observed on that kernel, runtime detection stays **BLOCKED**.

The monitoring Kustomization contains an opt-in Prometheus Operator ScrapeConfig. The Operator must select this resource, reach the orchestrator's `/metrics` endpoint, and admit only the listed aggregate series. The scrape configuration keeps the bounded `result` label on incident counters and discards workload, event and operator labels. The orchestrator reads an optional `qshield-cbom` ConfigMap through a read-only mount, caps input at 64 KiB, rejects duplicate/non-finite or excessively nested JSON, accepts only the fixed eight-slot `quantumshield-system` profile and its fixed 80% infrastructure / 20% application-and-DFIR weights, and recomputes score and coverage. CBOM `runtime_verified` claims remain rejected. A separate readiness report may award fixed slot weight only after ML-DSA-65 verification against the independent readiness keyring, raw report hash pin, expected deployment ID, current timestamp and expected subject digest. The issuer supports NGINX origin TLS and a separately verified ML-DSA forensic signer receipt. The DFIR signer slot (0.10) requires an independent public keyring and a fresh receipt; `local_mock` proves signer operation only and does not establish WORM persistence. The NGINX deployment ID binds the measured `kube-system` namespace UID plus image and Deployment template digests. Reports expire after one hour. These metrics describe the latest owner-pinned measurement, not a live Kubernetes API query; the owner must invalidate/update trust at rollout time. The readiness signing seed remains operator-side and is separate from the DFIR key. Static CBOM provenance is not signature-verified; these metrics remain informational and must not drive admission or containment. Missing/invalid CBOM reports unavailable with zero metrics; invalid/missing proof keeps inventory coverage but runtime score/coverage at zero. A live scrape remains **BLOCKED** until the exporter and monitoring stack are running.
