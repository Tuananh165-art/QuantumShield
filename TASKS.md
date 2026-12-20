# WBS QuantumShield

## Local health probe hardening and guarded rollout 2026-12-13

- Read-only kind events showed intermittent failures against the chart's Kubernetes-default 1-second health-probe timeout. Updated readiness probes to `timeoutSeconds: 3` and liveness probes to `timeoutSeconds: 3` / `failureThreshold: 5` in all 10 Kustomize base workloads and all 10 Helm templates (44 probe blocks). Added a regression contract; confirmed RED before implementation and GREEN afterward.
- Added `scripts/apply-onprem-health-probes.ps1` and its fixture suite. The live helper is pinned to the dedicated `kind-quantumshield` context, accepts only the eight stateless services, patches one existing Deployment at a time, preserves its image, checks Pod identity and the exact Ready EndpointSlice target every 10 seconds throughout the configured stability window, and asserts payment Pod identity/state/image/restart counts and active-only endpoint membership before and after every rollout. The payment service, Redis, orchestrator and MCP workloads are excluded.
- Applied and verified the guarded rollout individually for cartservice, checkoutservice, currencyservice, emailservice, frontend, productcatalogservice, recommendationservice and shippingservice. Final read-only snapshot: all eight Deployments `1/1 Ready`, each with one Ready endpoint, expected probe values, unchanged `local-v1` image, and current Pod restart count 0. All three kind nodes and all six `security-ops` Deployments/Pods are Ready.
- Payment invariant remained intact: quarantined target UID `a420550c-2c21-45e2-a811-8275b858fb23` and active sibling UID `157c0da8-113c-4a48-99eb-22472e17f50e` are both Running/Ready with restart counts 7 and 6; only the active sibling remains in the payment EndpointSlice. No payment, Redis, orchestrator, MCP, source image, AWS, or aggregate-overlay mutation occurred.
- Focused checks after the implementation: `python -m unittest discover -s security/tests` **76 passed**; guarded rollout self-test and validator self-test pass; Kustomize on-prem and Helm template renders pass. Final full offline validator: **65 PASS / 0 FAIL / 1 SKIP / 27 BLOCKED** (exit 0). It used the existing offline Go caches; Terraform and Go gates passed. Remaining blocks include absent scanners/linters and live acceptance intentionally outside the offline validator.

## Offline validator sandbox classification 2026-12-13

- The renderer fixture's new short temp path now passes in the full local validator. The aggregate validator classifies Windows `Access to the path ... is denied` as `BLOCKED`, with a regression in its self-test; RED was observed before adding the classification, then the self-test passed.
- Latest full offline validator: **61 PASS / 0 FAIL / 1 SKIP / 30 BLOCKED**. Renderer fixture, security contracts and both Terraform suites pass. The locked orchestrator and cached-image harness cannot create their processes/temp artifacts in the restricted aggregate process; rerunning with authorized local execution passed the exact locked suite (**323 passed, 5 skipped**) and the sandboxed cached-image suite (**328/328**) against `sha256:daac39b7f2c76cbb408ab80f11f7e4d56901baca220c0d5aad0c6b0459b91cda`. The exact suite used Python 3.14, `uv.lock`, `--locked --offline`; no dependency resolution or network access was allowed. The cached-image harness disabled network and used read-only mounts/non-root limits.
- Remaining BLOCKED gates include local Docker API access in the validator, scanners/linters not installed, Git Bash signal-pipe startup, and live runtime/cloud proof. Aggregate validation still exits non-zero because BLOCKED is not a release pass. No AWS, cluster, or Git remote operation occurred.

## Local Terraform verification 2026-12-13

- Restored the pinned AWS provider `6.35.0` to both local Terraform roots without reading AWS state or credentials. Added the provider's signed Windows package checksum to both lockfiles; versions and all pre-existing checksums remain aligned. `terraform validate` and `terraform fmt -check -recursive terraform/aws` pass.
- Terraform contract tests pass with mock AWS providers only: `01-persistent` **27/27**, `02-ephemeral-eks` **25/25**. The EKS mock now supplies a syntactically valid IAM role ARN, OIDC issuer, and launch-template ID so provider-side schema validation can exercise the actual configuration.
- Fixed the evidence-retention test to read the single S3 rule with `one(...)`; split the budget test's sensitive email comparison into a source contract check plus mocked threshold/type checks. Added a regression asserting the two actual-spend alerts use the configured operator email and the $5/$10 thresholds. `security/tests/test_controls.py`: **74 passed, 3 skipped**.
- The subsequent full aggregate validator passes the AWS renderer fixture and now reports **61 PASS / 0 FAIL / 1 SKIP / 30 BLOCKED**; the latest aggregate result and sandbox limitations are recorded above.
- No Terraform plan against AWS, AWS identity query, apply/destroy/import, EKS deployment, image load, or Git push was run.

## Local Go and source-image verification 2026-12-13

- Restored the pinned Go 1.27.1 toolchain and module cache under `src/ai-agent-orchestrator/.uv-cache` (ignored), with `GOFLAGS=-mod=readonly`. `go test ./...` and `go vet ./...` pass in `checkoutservice`, `frontend`, `productcatalogservice`, and `shippingservice`. Before/after shippingservice SHA-256 values were identical: `go.mod` `E5A0ECC334A62EF571D6E15CC493D8E4B54AD93C6B0EF96689916FE9E604FB0D`; `go.sum` `76B9A7BD55B31D96507818AB52F189FA0E9A23BF8872DE90600DF2C3C167F757`.
- Pulled only the ten exact upstream base-image digests referenced by repository Dockerfiles, then built the nine Boutique apps and AI orchestrator from current source with `--pull=false --platform linux/amd64`. Each output has a new `source-20261213` Docker-local tag; no first-party GCR image was pulled, and none of these tags were loaded into kind.

| Local source image | Image ID (`sha256`) |
|---|---|
| `quantumshield/cartservice:source-20261213` | `5615e14fb755c15759d16fa957e334aafc2d37cbebf25dac9dfb37a1ac3b51b5` |
| `quantumshield/checkoutservice:source-20261213` | `f316b8bbf7f805cb443bcfb68ec3e59a7b469f0fe6c97baa9f46614500fc18e8` |
| `quantumshield/currencyservice:source-20261213` | `f7df14b2f77cb53a40d233bd4f4c3a267bd0beb37ff4ac337482cbdbecefa276` |
| `quantumshield/emailservice:source-20261213` | `e7e516fe156c76caccc17e70cdd4d52131ac19a21c5dbff2c8dd8c7f18d067e0` |
| `quantumshield/frontend:source-20261213` | `3b65117ae64b4218361a4ad190b6ff70b5c73270372d992319a87d6df24514ac` |
| `quantumshield/paymentservice:source-20261213` | `80143caa14285fa668d64b11e07acf4e4076517b309380b6a7bcb7079d6af208` |
| `quantumshield/productcatalogservice:source-20261213` | `0223f38871e6dcc38b50b94ead28d3cdf1bd3197a42958c19ab8c0e3403c237e` |
| `quantumshield/recommendationservice:source-20261213` | `0b2e919dd76d3302cfc78a38ce7a4aaca433790112669907e3c07e7c5a13d85c` |
| `quantumshield/shippingservice:source-20261213` | `4b55a165e22d2f33f872c906d9cb531dd2aaf88923d7ba1b97405acc870b3c69` |
| `quantumshield/ai-agent-orchestrator:source-20261213` | `7dcb6baa1cfb450fad0588d455d53dfb82b9c6be7535787260ab652d7ca51e12` |

- Post-build local-cluster read confirms payment target UID `a420550c-2c21-45e2-a811-8275b858fb23` remains `quarantined`, sibling UID `157c0da8-113c-4a48-99eb-22472e17f50e` remains `active` and is the sole Ready EndpointSlice target, and both keep image ID `sha256:639f98b98332294cbdd08cff1aface85e1ffc0d346efb53ccdd4c3ff38c8d356`. No image was loaded, no Pod was restarted, and no incident state changed.
- Refreshed `scripts/validate-all-local.ps1` with the pinned Go/Python caches and `GOPROXY=off`: **55 PASS / 0 FAIL / 1 SKIP / 34 BLOCKED**. All four Go test/vet gates are PASS. The Dockerfile pin contract now excludes `.uv-cache`, `.venv`, and other generated/cache folders, so cached third-party Dockerfiles are not mistaken for product source; the security contract suite is PASS (3 environment-dependent cases skipped). AWS renderer fixtures pass with a short project-local temp root. Remaining BLOCKED gates include missing scanner/linters and AWS provider, plus intentionally separate live acceptance stages.

## Exact-lock Python follow-up 2026-12-13

- With the project-local `.uv-cache`, `uv --cache-dir .uv-cache sync --locked --offline --extra dev --python 3.14 --no-install-project` resolved 129 packages and checked 127 installed packages; the venv contains the exact locked `botocore 1.44.20` and `pytest-asyncio 1.3.0`. A subsequent locked sync built and installed the project using `hatchling==1.33.0`; `uv.lock` was not regenerated.
- Exact-lock orchestrator suite now passes: **323 passed, 5 skipped** with `uv --cache-dir .uv-cache run --locked --offline --extra dev python -m pytest --tb=short --basetemp pytest-exact-20261213\summary-temp`. To make the oversized-config case work on Windows, parametrized evidence-keyring inputs now have short explicit pytest IDs; before the change, pytest attempted to put a 1 MiB parameter repr into `PYTEST_CURRENT_TEST`, exceeding Windows' environment-variable limit. The first sandboxed run also demonstrated that pytest temp access requires the approved elevated test process. Cached-image 328/328 remains supplemental evidence. No cluster or AWS action occurred.

## Phase 6 local acceptance report 2026-12-13

- Added `docs/acceptance/2026-12-13-local-acceptance-checkpoint.md` and linked it from README. It maps all six phases to observed PASS/partial/BLOCKED status, records the current CNI receipt, AI/MCP and cached test evidence, live readiness image drift, and the AWS/no-push guardrail. The report explicitly does not claim project completion. `security/tests/test_controls.py`: 70 passed, 3 skipped, 64 subtests; report-local links resolve 2/2.
- Rechecked incident status through an authenticated, in-Pod read-only API request without printing the token: incident `1b7c83de-0dcc-4efe-bd00-76caa00a3c9d` is `ISOLATED_VERIFIED` / `EVIDENCE_VERIFIED` for the quarantined target; incident `093d14cd-4747-47e3-b019-a74e2684d298` remains `WORKFLOW_FAILED` / `NOT_REQUESTED`. Neither incident was changed.

## Progress 2026-12-13 (CI Go image inventory binding)

- Nối `go-images.json` đã ký trong QuantumShield CI vào system CBOM: parser kiểm tra chính xác bốn service, repository/revision, OCI SHA-256 và hash byte SBOM CycloneDX. Mỗi Go slot hợp lệ chuyển từ `unknown` sang `source_reference`; system CBOM mang inventory hash và in-toto statement ràng buộc cả inventory + system CBOM. Mở rộng strict readiness schema để chấp nhận metadata hash chỉ trên đủ bốn Go slot và không cấp runtime credit. Local CBOM không có inventory CI tiếp tục để slot unknown. Regression cross-module xác nhận CBOM do builder tạo được readiness consumer chấp nhận: score 0, coverage 80, runtime coverage 0; bốn readiness schema/builder tests passed. `security/tests/test_controls.py`: 70 passed, 3 skipped, 64 subtests; py_compile pass. Hosted workflow, build image, scan và cosign chưa chạy; pipeline attestation thực tế còn chưa được chứng minh.
- Full offline validator sau thay đổi: **53 PASS / 0 FAIL / 1 SKIP / 36 BLOCKED**. Security contracts, syntax, Boutique network-policy assertions và các Kustomize/Helm render pass. Orchestrator locked suite thiếu `botocore==1.44.20`; cached-image harness không truy cập được trong môi trường này; shipping Go modules báo Access Denied; scanner/linter và AWS provider chưa có cache; Docker Engine bị từ chối. Không chạy cluster mutation, image build, dependency fetch hay AWS operation.
- Revalidated after source rollout: dedicated `kind-quantumshield` shows all three Kubernetes 1.35.0 nodes Ready; frontend, checkoutservice, and productcatalogservice remain Ready on their recorded source-built image/config digests with 0 restarts. Both payment Pods remain Ready, original UID `a420550c-2c21-45e2-a811-8275b858fb23` still quarantined and sibling UID `157c0da8-113c-4a48-99eb-22472e17f50e` unchanged. The network-disabled cached-image harness passed **328/328** against `sha256:daac39b7f2c76cbb408ab80f11f7e4d56901baca220c0d5aad0c6b0459b91cda`, with repository/test mounts read-only; this is supplemental because pytest-asyncio 1.4.0 differs from the lock's 1.3.0. No cluster or AWS mutation occurred.
- Live Cilium policy acceptance rerun after the selective app rollouts: `scripts/test-local-cni-enforcement.ps1` passed **12/12** real TCP observations (7 connected positive controls, 5 policy blocks, zero mismatches). Its owned smoke namespace UID `1c6566e0-5ee3-432e-b525-d31be750aaec` was deleted and verified absent. Receipt `%TEMP%\qshield-cni-current-d1ea5462e9d647f4afdbd8e24f93baad.json`, SHA-256 `1630474715b7e12f4a6d6fa4988c746f24dd855912ef9a4996b85d1043ed969e`, observed `2026-12-13T04:26:58Z`. Independent post-check confirms the payment target UID remains quarantined, active sibling UID remains the sole Ready EndpointSlice target, and neither was mutated.
- Read-only metrics scrape from the live orchestrator after the source CBOM/slot-metric changes returned `cbom_available=1`, score `0.0`, inventory coverage `70.0`, runtime coverage `0.0`, and no `quantumshield_readiness_slot_verified` series. The cluster is still running an older image, so the new per-slot/category observability and CI Go-inventory coverage are source/test verified but not deployed. Do not restart the orchestrator while the forensic payment Pod remains quarantined; exact pinned Python base and hash-locked dependency wheel are also absent, so no substitute ad-hoc image was built or rolled out.

## Runtime progress 2026-12-13

- Read-only state-volume check through the dedicated local kubeconfig: `orchestrator-data` PVC and `qshield-kind` PV are Bound, the PV path is pinned to `quantumshield-worker`, and the single orchestrator Pod is Ready with restartCount 0. In-container read-only `stat` reports UID/owner `10001`, directory mode `0700`, writable. Payment target UID `a420550c-2c21-45e2-a811-8275b858fb23` remains quarantined, so no marker write or Deployment restart was attempted. This verifies current mount/binding only; persistence across restart remains unverified.
- Quantum Readiness observability now emits one fixed-cardinality `quantumshield_readiness_slot_verified{category,slot,weight}` gauge per system-profile slot and shows the values in a Grafana table. Fixed labels expose Infrastructure 80%, Application 10%, DFIR 10%. Only the existing signature-verified, current, owner-pinned proof verifier can set a slot to 1; missing/stale/mismatched/unsupported proofs stay 0. Prometheus preserves these fixed labels. API tests cover all eight category/weight values with no proof and only NGINX=1 for the signed NGINX fixture; dashboard contract confirms the table. RED was observed for missing metadata and label retention before implementation; monitoring contract and Kustomize render pass afterward. Ambient HBONE and Go slots remain unsupported and receive no credit. Source changes are not deployed in the current cluster; the local image builder remains blocked by absent pinned bases.
- Final full offline validator after category/weight label integration: **55 PASS / 0 FAIL / 1 SKIP / 34 BLOCKED**; the separate network-disabled cached-image orchestrator suite passed **324/324**. Exact lock, shipping Go modules, scanners/linters, Terraform provider, image bases and live policy/AWS gates retain their existing BLOCKED/SKIP status.
- Live CNI packet acceptance rerun on the dedicated `kind-quantumshield` cluster passed **12/12** observations (7 connected positive controls, 5 blocked negative checks, zero mismatches). Cilium was Ready 3/3; the digest-pinned BusyBox smoke workload ran only in an owned temporary namespace, which the probe removed by UID. Receipt: `%TEMP%\quantumshield-cni-receipt-6eec4c8e1eb34e49ba44b30a668381cd.json`, SHA-256 `990530A1D6DC9F9CDF3F322492FF86A09FEFB3A81FDFD56D88E8247FAFE27F11`, observed `2026-12-13T03:37:29Z`. Follow-up confirms the real quarantined payment Pod UID `a420550c-2c21-45e2-a811-8275b858fb23` and active sibling UID `157c0da8-113c-4a48-99eb-22472e17f50e` were unchanged; the Service EndpointSlice still contains only the Ready sibling. This verifies the local CNI/policy path with disposable replicas; it does not close or mutate the real payment incident.
- Fresh full offline validator after the PQC documentation and readiness regressions: **53 PASS / 0 FAIL / 1 SKIP / 36 BLOCKED**. Docker Engine access was denied, so cached-image tests/image build were not run by this validator; shipping Go test/vet were BLOCKED by denied writes to the shared module cache. No Docker build/pull, dependency download, AWS operation, or unrelated cluster mutation occurred.
- Re-ran the full validator with approved local Docker access: **55 PASS / 0 FAIL / 1 SKIP / 34 BLOCKED**. The separate network-disabled, read-only cached-image harness passed **323/323** against image `sha256:daac39b7f2c76cbb408ab80f11f7e4d56901baca220c0d5aad0c6b0459b91cda`; this is supplemental because pytest-asyncio 1.4.0 differs from the lock's 1.3.0. Exact-lock pytest remains blocked by uncached `botocore==1.44.20`; shipping Go tests/vet remain blocked by uncached modules. No image pull/build, dependency download, cluster mutation, or AWS operation occurred.
- Retried `scripts/build-local-images.ps1 -Context kind-quantumshield` with the dedicated kubeconfig and local Docker access. Its no-pull preflight still finds seven exact pinned bases absent (dotnet SDK/runtime-deps, Go 1.27.1 Alpine, Distroless static Debian 13, Alpine 3.24.1, Python 3.14.7 Alpine/slim); it stopped before build/load. The PVC restart-persistence probe was not run because its guard and operator guide require zero quarantined payment Pods; the live payment target remains quarantined. No payment or orchestrator Pod was restarted.
- Istio cryptography documentation review against the 1.32.1 release and current Istio PQC update: clarified that `COMPLIANCE_POLICY=pqc` is experimental and enforces the hybrid key exchange without fallback, but does not make Ambient workload certificates PQ (ztunnel currently uses P-256; ML-DSA certificate signatures are unsupported). Updated the Ambient component README and PQC spec; added assertions to `test_ambient_pqc.py` and readiness regressions that keep unverified HBONE/Go slots rejected. Ambient contract, Cloudflare proof contract, local validator fixtures, and whitespace checks pass. No runtime proof or cluster mutation was performed.
- Fresh full offline validator after adding the Cloudflare runtime proof contract: **55 PASS / 0 FAIL / 1 SKIP / 34 BLOCKED**. The supplemental cached-image current-source orchestrator suite passed **321/321**; the exact locked suite remains BLOCKED on uncached `botocore==1.44.20`. No dependency download, Kubernetes mutation, or AWS operation occurred. Remaining source/runtime gates are still tracked in WBS rows below.
- After tightening the Istio PQC documentation and adding regressions against unsupported HBONE/Go proof slots, the cached-image orchestrator suite passed **323/323** in the network-disabled, read-only harness. The Ambient component contract, Cloudflare probe contract, validator self-test, Python security suite (**72 passed, 3 skipped**), py_compile, and whitespace checks pass. This was a focused rerun, not a new full offline validator run.
- Fresh read-only inventory through `%TEMP%\quantumshield-kind-kubeconfig` and explicit `kind-quantumshield`: all three Kubernetes 1.35.0 nodes are Ready; `istio-system` and the Boutique `app=cloudflared` selector return no Pods. Payment target UID `a420550c-2c21-45e2-a811-8275b858fb23` remains Running/quarantined; active sibling UID `157c0da8-113c-4a48-99eb-22472e17f50e` is the sole Ready EndpointSlice target. No cluster resource or incident state changed. Ambient installation and Cloudflare live proof cannot be exercised against this current cluster state.
- AWS IaC offline recheck: `terraform fmt -check -recursive terraform/aws`, `python kustomize/overlays/aws-cloudflare/test_aws_cloudflare_overlay.py`, and Kustomize renders for both `aws` and `aws-cloudflare` pass. No Terraform provider validation/plan, AWS identity/API request, cluster apply, ECR operation, or cloud mutation ran.
- Fresh policy-runtime inventory using the dedicated kind kubeconfig: Cilium is running, but no Kyverno, Falco, or Istio Pods were present; the API has no Kyverno ClusterPolicy resource type. Quarantine deletion policy, Falco syscall detection, Ambient HBONE, and SPIFFE enforcement therefore remain source/render-only in this cluster. No policy or cluster resources were changed.
- T2.11 live MCP integration checkpoint: the guarded read-only probe initially failed before any MCP call because PowerShell omitted an empty optional Trivy digest and the in-Pod Python command unpacked exactly four arguments. Added optional-argument handling and safe stage/type-only failure diagnostics; a failing source-contract fixture was observed before the fix, then passed. Live probe now passes authenticated k8s-mcp exact quarantined UID plus endpoint-exclusion verification, GitHub MCP `PREVIEW/local_mock`, and Trivy MCP `local_report` for the exact runtime image digest matched to the ConfigMap report. The probe only inspected Kubernetes state and called read-only MCP tools; it did not read logs/events, mutate, or restart Pods. Post-probe reads still show the same quarantined payment UID `a420550c-2c21-45e2-a811-8275b858fb23`, active sibling UID `157c0da8-113c-4a48-99eb-22472e17f50e`, and orchestrator Pod Running. Probe fixture, validator fixture, PowerShell parse, and whitespace checks pass. Containment mutation and forensics capture were not run in this checkpoint.
- T1.2 offline image-builder hardening: extracted the ten-image source inventory and added a no-external-process `-SelfTest` for expected Boutique/orchestrator coverage, missing Dockerfile detection, all ten mocked builds before a single kind load, and a third-build failure that prevents kind load. Added `scripts/test-build-local-images.ps1`; it also verifies context/Docker/kind/input preflights precede the build helper, kind load is outside the build loop, and there is no GCP pull/push path. Wired it into local validation and `quantumshield-ci.yaml`. TDD RED was observed before the helper/self-test existed, then GREEN. Builder fixture and validator fixture pass; security suite **72 passed, 3 skipped**; workflow YAML, PowerShell AST, and whitespace checks pass. Real Docker/kind build and runtime remain unverified because this process cannot access Docker Desktop's engine pipe and the default kubeconfig lacks `kind-quantumshield`.
- T4.2 test-depth follow-up: extended the Ambient installer `-SelfTest` to invoke the actual guarded Helm and overlay helper functions with in-process mock executables. Each helper must refresh payment Pod data immediately before dispatch; active Ready state dispatches once, while quarantine, unknown, empty, not-ready, and malformed API responses dispatch neither Helm nor apply. `scripts/test-install-ambient-pqc.ps1` passes. The fixtures remain mock-based; the supplemental live refusal recorded below verifies only the currently quarantined denial path, not a healthy install, HBONE/SPIFFE behavior, or removal of the read-to-mutation race documented above.
- Correction and fresh local runtime evidence: the dedicated kubeconfig created at `%TEMP%\quantumshield-kind-kubeconfig` exists; the earlier missing-context result came from checking only the default kubeconfig. With this file explicitly selected, the context guard passed, all three Kubernetes 1.35.0 nodes were Ready, Cilium Pods were Running/Ready 3/3, and payment EndpointSlice contained only active sibling UID `157c0da8-113c-4a48-99eb-22472e17f50e`, excluding quarantined target UID `a420550c-2c21-45e2-a811-8275b858fb23`. A live guarded Ambient installer invocation refused on that quarantine label. Before/after payment and orchestrator Pod names, UIDs and states matched; no Helm or Kubernetes mutation ran. Ambient/HBONE runtime remains unverified.
- T4.2 Ambient safety follow-up: added `scripts/install-ambient-pqc.ps1` and replaced the guide's direct Helm/Kubernetes mutations with this wrapper. It requires the dedicated local context and Helm v4.3.3, rejects missing/malformed Pod data, quarantine, unknown network labels, or no active Running/Ready payment Pod, and refreshes payment Pod state immediately before each Helm release and overlay apply. Its fixtures cover active, quarantined, unknown, empty, not-ready, malformed, and wrong-selector data. The installer fixture and `scripts/test-validate-all-local.ps1` pass; `git diff --check` passes for touched files. Live install was not attempted: this process's kubeconfig has no `kind-quantumshield` entry (only `docker-desktop`, `gke_generated-mote-467410-b0_asia-southeast1-a_goshopx-lab`, and `kind-random-chat`), so the existing local-context guard refused before reading Pods or changing Helm/Kubernetes state. This does not establish the current cluster's incident state or Ambient runtime; no cloud context was used.
- Read-only review found no blocking issue. Residual safety limit: the API read and subsequent Helm/kubectl mutation are not atomic, so an external actor could start quarantine in that narrow interval; rechecking immediately before each action reduces but does not eliminate that race. Fixtures exercise the guard decisions and statically verify guarded mutation helpers; they do not invoke those helpers with mock executables.
- T4.5/T4.8 offline render checkpoint: `scripts/test-render-aws-deployment.ps1` PASS using stubbed AWS and Terraform responses; it validated all 22 publisher image digests/findings, rendered the generated AWS overlay with Kustomize, rejected a broken placeholder and left no stage/temp workspace. The AWS and opt-in Cloudflare overlays both render, and `test_aws_cloudflare_overlay.py` passes. No AWS identity/API, cluster mutation, ECR, Tunnel, or Argo sync was used; these results do not verify real account values or runtime.
- T3.5 follow-up: Falco values now explicitly select `modern_ebpf`, set the chart's least-privileged capability mode and disable the unused driver-loader. The four custom syscall rules now cover the canary marker, payment honey-secret, payment credential reads or suspicious child processes, and uncommon payment egress ports; outputs expose Pod identity only. Removed deprecated `evt.dir` filters and documented egress baseline tuning. TDD RED was observed for absent driver/rule contract, then GREEN. `python -m unittest discover -s security/tests`: **72 tests passed, 3 skipped**; on-prem security-ops contract passed. Full offline validator: **49 PASS / 0 FAIL / 1 SKIP / 35 BLOCKED**. Falco CLI/parser is absent, and local kernel probe/rule trigger/webhook receipt remain unverified; no cluster/AWS mutation.
- T3.4 follow-up: added Kyverno `protect-quarantined-pod-deletion`, which denies Pod DELETE admission while a Boutique Pod remains labeled `quarantined`; it allows deletion after the signed release path returns that Pod to `active`. Added Kyverno 1.20 CLI DELETE pass/fail fixtures and wired the policy into the Kustomize bundle. The source-contract test failed before the policy existed and passed afterward; `kubectl kustomize kustomize/security/kyverno` renders the policy. Full security suite: 71 tests, 3 skipped. Full local validator: 49 PASS / 0 FAIL / 1 SKIP / 35 BLOCKED. Kyverno CLI and live admission remain BLOCKED (CLI absent and Kyverno not installed in local kind). The local cluster therefore does not enforce this new policy yet. No cluster or AWS mutation.

- Hardened the local PVC restart acceptance after a read-only review found it could restart the orchestrator while payment was quarantined. It now requires at least one active payment Pod in Running/Ready state and checks for quarantine both before marker creation and immediately before restart; `-SelfTest` covers active, not-ready, quarantined, empty, unknown-state and malformed fixtures. Live execution with the dedicated kubeconfig refused at the quarantine check before writing a marker; before/after comparisons confirmed payment and orchestrator Pod UIDs/states were unchanged. Restart acceptance remains unrun while the incident is active.

- Read-only PVC status check: `security-ops/orchestrator-data` remains Bound to `qshield-kind` (256 MiB, RWO); the orchestrator is 2/2 Ready on `quantumshield-worker`, and the five MCP services are Ready. The existing acceptance script writes a marker to this production-in-demo PVC and restarts the active orchestrator; it explicitly warns against running during an active incident. Kept the restart gate unrun while the payment forensic target remains quarantined. No PVC contents or Pod state were changed.

- Offline cache audit: Terraform lock requires AWS provider `6.35.0`, absent from both root-local provider trees, the user plugin-cache paths checked, and Terraform's Go download cache. Go module directories for shippingservice's exact x/net `v0.59.0`, genproto API/RPC `20260526163538-3dc84a4a5aaa`, and otelgrpc `v0.63.0` are absent. uv has botocore `1.42.97`/`1.43.67` but not pinned `1.44.20`; it has extracted `aiohappyeyeballs 2.7.1` source, while the pip/BuildKit wheel cache lacks its hash-pinned wheel. Helm repository cache has no Istio chart. No dependency was fetched.

- Fresh read-only local status check after tests/scans: all three kind nodes Ready on Kubernetes 1.35.0, Cilium 3/3 Ready; both payment Pods Running/Ready, with target UID `a420550c-2c21-45e2-a811-8275b858fb23` still `network-state=quarantined`, and only sibling UID `157c0da8-113c-4a48-99eb-22472e17f50e` present in the ready Service EndpointSlice. No Pod, endpoint, cluster or AWS resource was changed.
- Supplemental Terraform config scan with the cached `ghcr.io/aquasecurity/trivy:0.77.0` image, network disabled, repository mounted read-only and scan cache in tmpfs: both AWS roots reported zero HIGH/CRITICAL findings. The Trivy policy cache was absent, so this used embedded checks only and is not the pinned 0.61.1 CI gate.
- Fresh rendered-manifest security scan: rendered all nine validator overlays (on-prem, PQC, Ambient, Cloudflare, MinIO, aggregate, AWS and security-ops) to a GUID-scoped temp directory and scanned with cached Trivy 0.77.0, `--skip-check-update`, offline network and read-only manifest mount. All nine reported zero misconfigurations. The policy cache was absent, so results use embedded checks only, not the pinned Trivy 0.61.1 CI gate. The temporary render directory was removed in `finally`; no cluster/AWS operation.
- Fresh offline validator after teaching it to use the cached Go 1.27.1 toolchain and adding the PVC quarantine guard fixture: **49 PASS / 0 FAIL / 1 SKIP / 35 BLOCKED**. Frontend, checkoutservice and productcatalogservice tests/vet PASS through the validator; shipping remains BLOCKED on inaccessible uncached module locks. The full orchestrator suite separately passed **313 tests in 24.74s** in the pinned app image using cached pytest 9.0.2 and pytest-asyncio 1.3.0, with network disabled, read-only mounts and tmpfs scratch. All 71 security contract tests and validator fixture/self-tests pass. Remaining blocks include `botocore==1.44.20`, missing scanners/linters, the exact Terraform AWS provider, Git Bash signal-pipe permission and sandbox Docker access; live AWS, Ambient HBONE, PVC restart and hosted CI remain unverified. No cluster or AWS operations were performed.

- Quantum Readiness consumer smoke against the current source package in the existing offline orchestrator image: a temporary ML-DSA-65 key signed a report with NGINX TLS and DFIR slots, and the metrics reader returned `(available=1, score=30.0, coverage=90.0, runtime_coverage=30.0)`, matching 20% infrastructure plus 10% DFIR. Changing the expected subject for either slot caused the signed report to fail closed as a whole: `(1, 0.0, 90.0, 0.0)`. Added regressions for this all-or-nothing trust behavior and for issuer validation of an independently signed synthetic DFIR receipt/keyring; both are included in the full **313-test PASS** run. The issuer test uses the in-memory `local_mock` WORM adapter. These are synthetic checks only; they do not use the owner key, actual live DFIR receipt/keyring, or applied trust ConfigMaps, and do not change the live score (still 0.0 with expired owner-pinned NGINX trust). Docker rebuild remains blocked because the exact `aiohappyeyeballs==2.7.1` wheel is absent from the pip/BuildKit cache; its extracted files in the uv cache are not a hash-matching wheel source for the locked Docker install. Tests ran against current source/test mounts in the existing image.

- Fresh live PQC NGINX deployment acceptance on kind: OpenSSL 3.5.4 verified the local CA and `localhost`, negotiated TLS 1.3 `X25519MLKEM768`, and rejected X25519-only. The read-only wrapper verified stable cluster/Deployment/ReplicaSet/Pod UID, runtime image digest, Service and EndpointSlice before/after; port-forward stopped and payment quarantine/sole sibling endpoint remained unchanged. Receipt `%TEMP%\qshield-pqc-runtime-c109e42b2bcd40e5b952aa6f58718a06.json`, SHA-256 `9814c9693a1f7382432e2936e32b0c8363eade9ce79aafa15220de775b4d319f`, observed `2026-12-13T00:03:45Z`, Pod UID `495a1278-a7d6-49f9-9c78-4197297e727f`, image `sha256:765d2821958d94b7b5162e8e8b566c1516e90de4027de35fd6245f59627284d4`. Also fixed the operator guide's OpenSSL group check: output is colon-delimited, so the old exact-line `Select-String` silently missed the supported group. Added a regression; fixture failed before the guide fix and passes after. This unsigned measurement does not update owner-pinned Quantum Readiness trust.


- Fresh real Cilium packet acceptance on the dedicated kind cluster: Cilium DaemonSet UID `44c1243e-fb98-4e5d-b151-f9a165c98263` Ready 3/3; 12 live TCP checks yielded **7 connected, 5 blocked, 0 mismatches**. Evidence `%TEMP%\qshield-cni-acceptance-9933bee24171444fa52b5b1a37aa5487.json`, SHA-256 `02181c07a2eb3539b3750bd7c46c1656cbc24f112dbadbf4a3ac6bacae5e62d4`, observed `2026-12-13T00:02:04Z`. It binds temporary namespace UID `156bbb53-a805-4645-a318-1bef8eedf8f9`, three disposable Pod identities, source/policy hashes, and the paymentservice endpoint. The owned smoke namespace is confirmed absent after cleanup. Read-only post-check confirms payment quarantine UID `a420550c-2c21-45e2-a811-8275b858fb23` remains quarantined and active sibling UID `157c0da8-113c-4a48-99eb-22472e17f50e` remains the sole Ready endpoint. No existing payment Pod, incident, or AWS resource was changed.


- Refreshed the full offline validator against the current tree with cached Go 1.27.1 and downloads disabled (`GOTOOLCHAIN=local`, `GOPROXY=off`, `GOSUMDB=off`): **48 PASS / 0 FAIL / 1 SKIP / 35 BLOCKED**. Frontend, checkoutservice and productcatalog Go tests/vet now pass. Shipping Go cache lock `Access is denied` had been misclassified as FAIL; added a regression, observed SelfTest fail before the classifier fix, then passed SelfTest and the validator fixture. It now reports this inaccessible cache as BLOCKED. Remaining blocks include missing botocore wheel, unavailable pinned scanners/linters, uncached Go shipping modules/permissions, missing Terraform provider cache, Docker access denial, and live gates. No package downloads or cloud calls occurred. The live orchestrator PVC restart acceptance was deliberately not run because the project still has an open payment forensic incident; its script warns against restarting during an active incident.

- Quantum Readiness DFIR signer slot implementation: added the `mldsa_forensic_signer_v1` proof for the fixed 0.10 `forensic manifest` weight. The operator issuer requires a recent bounded receipt, validates the receipt/target contract, independently verifies ML-DSA with a separate public keyring, and signs/pins the combined report using the operator readiness key. The optional disposable-canary probe export writes only the signed bounded receipt and explicitly labels `local_mock`; no WORM credit is implied. Added schema/weight regression and refreshed readiness contracts and operator guide. Red/green proof: the new model test failed before schema support and passes after. Full orchestrator pytest: 313 passed in the pinned image with current source/tests mounted read-only. The live receipt export was exercised on kind using the disposable pause canary and passed shape/status/provenance checks; UID-scoped cleanup and post-check confirmed the canary absent, quarantined payment Pod UID unchanged, and the active sibling remains the sole ready endpoint. Still unverified: issuer verification with the actual DFIR public keyring, owner-pinned readiness signature ingestion/metric, and applied trust ConfigMaps. No readiness report/trust ConfigMap was issued or applied; runtime score remains unchanged until owner review and trust pin.

- Source build and selective on-prem rollout 2026-12-13 superseded the earlier no-rollout image notes below. Invoked the cached Go 1.27.1 binary directly with `GOTOOLCHAIN=local`, `GOPROXY=off`, `GOSUMDB=off`, and a session-local `GOCACHE`; frontend, checkoutservice, and productcatalogservice `go test -mod=readonly ./...` and `go vet -mod=readonly ./...` passed. Shippingservice remains unverified because its exact x/net, genproto API/RPC, and otelgrpc modules are absent from the offline cache. Cross-built Linux/amd64 binaries from current source and packaged them with the pinned Distroless base using Docker `--network=none`; manifest/config digests: frontend `sha256:9326a9c450d09a240443a5ee7dc671c0e21adf23c118b549f771083017f078ce` / `sha256:870a0f2a17e7f75751e2db023b34b61f4e64bfe69c27aaa8b3adabc2c6d10bd5`, checkoutservice `sha256:4151965ce30282a61fada8eaca0bdfe92fd07384a59f40449ff8055e59649ec0` / `sha256:815936de7e7820b667b8df490aa4fb1018a733868a7a8b2a5d91ebf0dc89e19b`, productcatalogservice `sha256:1364b3607f53315718fc59f14bacb5d24a4d4c4af53e697cfa6601eaee60b0be` / `sha256:6504cad173277c2c302d8ee1366a562b8dcf99d43bdfd1c6a6e872e3556b24bb`. Loaded the new images into all three kind nodes and restarted only those Deployments, one at a time. New Ready Pod UIDs: frontend `3d147822-c60e-4074-9a6d-e466c11656a3`, checkoutservice `8cba57ab-6efc-4a63-a13d-1d479c0611ba`, productcatalogservice `fe536b43-6cb3-454a-884f-9171d4ed3ec6`; each has 0 restarts and its Pod config digest matches the build output. Boutique Deployments all Ready; Cilium is 3/3. Live frontend `/` and `/_healthz` returned 200; a synthetic session completed product lookup, cart, and checkout and received a tracking receipt. After every rollout and final check, payment quarantine UID `a420550c-2c21-45e2-a811-8275b858fb23` remained Running/Ready/quarantined; active sibling `157c0da8-113c-4a48-99eb-22472e17f50e` remained Running/Ready and the sole EndpointSlice target. Temporary source/rollback tags and port-forwards were removed. No AWS action, push, or aggregate overlay apply occurred.
- Offline rebuild attempts for the six other Boutique app images (cart, currency, email, payment, recommendation, shipping) all stopped without creating tags: NuGet service index unavailable; Alpine APK indexes/packages unavailable; and shipping Go modules absent. Used `--pull=false --network=none`; no dependency fetch, image load, Pod restart, or payment mutation occurred. These six remain on their existing local source-built images and must be rebuilt when their dependency caches are supplied.
- Read-only in-cluster MCP runtime smoke 2026-12-13: orchestrator and all five MCP Deployments were Ready with zero restarts; each Service had a Ready EndpointSlice on its expected port 8000â€“8004. From the orchestrator Pod, all five `/healthz` endpoints returned 200 and unauthenticated MCP `initialize` requests returned 401. No token/Secret was read and no provider or Kubernetes mutation tool was called. This verifies routing/health/auth gates, not an authenticated MCP session or tool invocation. Kyverno is not installed in the cluster (CRD and namespace absent), so live admission remains unverified.
- Authenticated MCP runtime calls 2026-12-13 through the deployed `IncidentWorkflow._tool()` client: `k8s-mcp.inspect_pod` matched payment UID `a420550c-2c21-45e2-a811-8275b858fb23`; `verify_isolation_target` confirmed that exact Pod is quarantined, absent from the Service, and active sibling UID `157c0da8-113c-4a48-99eb-22472e17f50e` is selected. `github-mcp.preview_remediation_pr` returned `PREVIEW/local_mock` for a synthetic UUID. `trivy-mcp.read_image_scan` returned `local_report` for exact digest `sha256:639f98b98332294cbdd08cff1aface85e1ffc0d346efb53ccdd4c3ff38c8d356`. MCP credentials were consumed inside the app process and never printed; calls were read-only/mock and changed no Kubernetes or provider state.
- Read-only operator API summary confirms two retained incidents: `1b7c83de-0dcc-4efe-bd00-76caa00a3c9d` is `ISOLATED_VERIFIED` with verified evidence and approval; `093d14cd-4747-47e3-b019-a74e2684d298` remains `WORKFLOW_FAILED` with verified evidence and no approval. Both reference the preserved quarantined payment UID; neither record was changed or retried.
- T2.8 authenticated runtime acceptance 2026-12-13: `scripts/probe-mcp-forensics-capture.ps1` created the named non-root pause canary with imagePullPolicy Never, captured evidence through the deployed orchestrator and forensics MCP, and verified the ML-DSA receipt/archive hash/version/retention in the same live `memory` adapter process (`local_mock`). UID/resourceVersion-scoped cleanup passed and now requires the current UID to equal the UID returned by create; post-check confirms the canary is absent and the payment forensic UID/sole sibling endpoint are unchanged. The pre-existing incident receipt was also checked read-only but predates the current forensics container start, so the process-local mock no longer holds its archive; no recapture or incident change was attempted.
- T2.9 negative runtime guard probe 2026-12-13: `scripts/probe-mcp-containment-guard.ps1` created an active non-root pause canary, generated a short-lived HMAC approval bound to its exact UID/resourceVersion, called the authenticated containment MCP tool, observed an MCP tool error, and verified the Pod UID/resourceVersion/state remained unchanged before UID/RV-scoped cleanup. Cleanup requires the current UID to equal the UID returned by create. Post-check confirms the canary is absent and the quarantined payment UID plus active sole endpoint remain unchanged. The MCP client response did not expose a stable structured rejection reason; this is evidence of a non-mutating rejected request only, not positive containment acceptance or proof of the exact server guard that rejected it.
- Independent cleanup review found the probes checked run annotations but did not bind the cleanup candidate to the UID returned by create. Added same-name replacement regressions, observed both fixtures fail before the fix, and now preserve any replacement UID. Both live capture/verify and signed containment-rejection probes were rerun; each cleaned the exact canary, and read-only post-check retained the payment quarantine and sole healthy endpoint. The restricted-sandbox validator now reports **42 PASS / 0 FAIL / 1 SKIP / 41 BLOCKED**; the Git Bash signal-pipe startup issue is BLOCKED and validator exit remains nonzero because other gates are unavailable. No AWS/cloud operation was performed.
- Live Quantum Readiness metrics after the app rollouts: `score=0.0`, `coverage=70.0`, `runtime_coverage=0.0`. This matches the selected 80% infrastructure / 20% applications-and-DFIR weighting: inventory references alone do not score, and no currently trusted runtime proof receives credit. The owner-pinned NGINX report/trust is expired; do not infer that the source rollouts themselves gained PQC runtime coverage.
- Fresh read-only PQC deployment probe at `2026-12-12T21:36:03Z` passed: verified TLS 1.3 certificate chain/`localhost`, hybrid `X25519MLKEM768`, classical-only X25519 rejection, and stable Deployment/ReplicaSet/Pod/image/Service/EndpointSlice identity before and after. Report `%TEMP%\qshield-pqc-runtime-f082a3bf251e4f05bfc0b14ac8fe69e8.json`, SHA-256 `e1c1e823c544a6e795c1ed8a035e6ca711be3f57116396894f9094e9e2eb3185`. No resource was mutated; the port-forward exited and port 8443 had no listener afterward. Follow-up read confirmed the original payment Pod UID `a420550c-2c21-45e2-a811-8275b858fb23` is still Running/Ready/quarantined; sibling UID `157c0da8-113c-4a48-99eb-22472e17f50e` is Running/Ready/active and remains the sole paymentservice EndpointSlice target. This unsigned operator receipt does not refresh the owner-pinned readiness trust or score.
- Earlier isolated-image trials before the current-source rollout below built and smoke-tested a frontend image and built checkoutservice/productcatalogservice images; their temporary tags were removed. Those trials were not loaded into kind. The subsequent source rebuild, kind load, and rollout are recorded in the first bullet above.
- An earlier cache-only attempt with `--network=none` failed at `go mod download` because BuildKit did not reuse the dependency layer and its builder could not reach proxy.golang.org; it created no image. A subsequent build reused the pinned dependency/build layers successfully; no Go modules were fetched during that build.
- Added `scripts/probe-mcp-runtime.ps1` and its contract fixture to `validate-all-local.ps1`. The guarded probe pins the dedicated kind context, exact quarantined payment Pod UID and healthy sibling UID, requires observed container readiness status, verifies the EndpointSlice excludes the target, then uses the orchestrator's existing credential loader and MCP client for read-only Kubernetes inspection/isolation verification, local-mock GitHub preview, and optional exact-digest Trivy report lookup. It never prints credentials or mutates Kubernetes/provider state. Self-test and contract fixture pass; authenticated live checks are recorded above.
- Latest verification checkpoint 2026-12-13: `scripts/validate-all-local.ps1` with cached Go 1.27.1 is **48 PASS / 0 FAIL / 1 SKIP / 34 BLOCKED**. The complete run, Git Bash syntax gate, all ten Kustomize/overlay contracts, and both forensics MCP probe fixtures passed outside the restricted sandbox. All three Go test suites whose dependencies are cached pass; frontend, checkoutservice, and productcatalogservice vet pass. Shippingservice tests/vet remain BLOCKED on uncached offline Go modules. The 70 security contracts, Kustomize/config fixtures, AWS renderer fixtures, and available local checks pass; pinned scanners, exact AWS provider, locked botocore wheel, and remaining live runtime gates remain unavailable or outside this validator. `git diff --check` found no whitespace errors; it emitted access-denied warnings for pre-existing `.qs-test-temp` directories and the README CRLF notice. Do not treat these results as hosted CI or deployment proof.
- Forensics smoke hardening follow-up 2026-12-13: added a regression requiring temp-manifest writes to be inside the cleanup `try/finally`; observed the fixture fail before the fix and pass afterward. Both forensic probe fixtures, local-validator fixture suite, and PowerShell AST checks pass. Re-ran the authenticated capture/verify on the dedicated kind kubeconfig after the fix; it passed with `local_mock`, cleaned the pause Pod by exact UID/resourceVersion, and a read-only post-check confirmed the canary absent, original payment UID still quarantined and unchanged, and its active sibling remains the sole ready EndpointSlice target. The first restricted-sandbox validator run reported **41 PASS / 1 FAIL / 1 SKIP / 40 BLOCKED** due Git Bash `couldn't create signal pipe`; added a regression, observed it fail first, and classified this launcher failure as `BLOCKED` while real Bash syntax errors remain `FAIL`. The follow-up run reports **41 PASS / 0 FAIL / 1 SKIP / 41 BLOCKED**. Validator exit remains nonzero because blocked gates are outstanding. The same Git Bash syntax gate passed in the earlier elevated run above. No AWS/cloud operation was performed.
- Added a preflighted local-validator gate for all ten offline Kustomize/overlay contract scripts, including the previously omitted on-prem image overlay test. All 10 pass; absent Python or kubectl is recorded as BLOCKED before invocation. No cluster mutation or cloud call.
- QuantumShield CI now executes `kustomize/overlays/onprem/test_overlay.py`, which was absent from its IaC/render stage. The workflow contract failed before the edit and passed afterward; YAML parsing passes. Hosted Actions execution remains unverified.
- The orchestrator current-source suite passed **309 tests** in the constrained cached-image harness documented below. Exact locked offline setup remains blocked on missing botocore 1.44.20. Fresh read-only PQC deployment probe passed at `2026-12-12T20:32:33Z`, hybrid `X25519MLKEM768` verified, classical-only X25519 rejected, and exact NGINX Deployment/Pod/image/Service/EndpointSlice identity stayed stable. Unsigned report: `%TEMP%\qshield-pqc-runtime-61291eb744d64ce3a1fa7b2f90efcec2.json`; cluster UID `f8dba4a5-b5f3-49d1-a1ee-54244eedf69d`, Pod UID `495a1278-a7d6-49f9-9c78-4197297e727f`, image `sha256:765d2821958d94b7b5162e8e8b566c1516e90de4027de35fd6245f59627284d4`. The report is not owner-reviewed or signed; readiness metric remains 0 (`/readyz` 200). Payment Pod `a420550c-2c21-45e2-a811-8275b858fb23` remains Running/quarantined in namespace `boutique`, and EndpointSlice serves only active sibling UID `157c0da8-113c-4a48-99eb-22472e17f50e`. No report/trust ConfigMap, Pod or other cluster resource was changed; no rollout or AWS mutation was attempted.
- Attempted an orchestrator Docker build under unique local tag `telemetry-hardening-20261212` with `--network=none --pull=false`; the pinned Python base and requirements-lock layer were cached, but the pip install layer was not. Build stopped at uncached `aiohappyeyeballs==2.7.1` because registry DNS/network is unavailable. A read-only filename scan of uv/pip caches found no `aiohappyeyeballs` or `botocore` wheels. Docker confirmed the unique tag was not created; no image was pushed and no cluster or registry was changed.
- AWS GitOps renderer failure-path hardening: added a `finally` cleanup scoped to its generated `.stage-*` directory so a failed placeholder transform or validation does not leave a partial workspace. An offline end-to-end fixture mocks Terraform/STS/ECR, renders all 22 image digests into a temp copy, confirms no YAML placeholders remain, runs `kubectl kustomize` on the generated AWS overlay, then forces a placeholder mismatch and verifies no partial stage remains. This exposed and fixed a real `Get-ChildItem -Include` filter bug that treated copied Python fixtures as YAML; the renderer now filters by file extension. Contract was observed fail-before/pass-after. PowerShell parser and all **70 security contract tests** pass outside the sandbox. Latest offline validator: **37 PASS / 0 FAIL / 1 SKIP / 41 BLOCKED**. Live renderer still needs owner AWS state and read-only STS/ECR access; it was not invoked.
- Fresh live CNI acceptance 2026-12-12T20:51Z on `kind-quantumshield`: Cilium DaemonSet `44c1243e-fb98-4e5d-b151-f9a165c98263` was ready; 12 real TCP checks produced **7 connected, 5 blocked, 0 mismatches**. The report binds the isolated smoke namespace UID `5b0c75aa-b2d0-44ff-8095-6bd0f3690f10`, three disposable Pod UIDs, and policy/image hashes; namespace deletion with UID precondition was verified. Evidence `%TEMP%\qshield-cni-acceptance-760347c6eddc4485af4801e3d045e048.json` SHA-256 `a0f93fa0b06e546750edda31a5f8cb92b80e153c1bc3913b40261dc4bad2ecaa`. Read-only post-check confirmed the original payment target UID remains Running/quarantined, the sibling UID remains active/Ready and is the sole Service EndpointSlice target, and the smoke namespace is absent. The existing Pod ephemeral-container lists were not changed by this test (all packet probes used `kubectl exec` in the disposable namespace). No other cluster resource or AWS state was mutated.
- OpenTelemetry privacy regression: the SDK's default context-manager behavior recorded exception events despite the app's generic status message. Disabled automatic `record_exception`/`set_status_on_exception` on HTTP and MCP spans; application code still records only generic failure statuses. Added HTTP and MCP regressions with secret/PII markers. All four telemetry privacy test functions (two success-path and two exception-path) pass against the current read-only source mount in the cached app runtime; source mount and container have no network, and the container is resource-limited. Full 309-test suite now passes in the supplemental cached-image harness; rollout is held while the payment forensic incident remains open. The production image does not contain pytest.
- The first supplemental full-suite run exposed unsafe concurrent use of the single SQLite `:memory:` connection: repeated `set_decision` calls produced `TypeError`/`InterfaceError` and broken barriers in 6/10 repetitions. `_connection()` now serializes in-memory operations under a repository `RLock` (including callers already holding the lock). The existing race case then passed 10/10 repetitions. Full orchestrator suite passes **309 tests** in the cached app image with current source staged read-only, network disabled, tmpfs scratch, and resource limits. This is supplemental: pytest 9.0.2 is cached, but pytest-asyncio 1.4.0 was used because the locked 1.3.0 wheel is unavailable; exact `uv --locked --offline` remains BLOCKED on botocore 1.44.20.

- Go 1.27.1 was present in the module cache even though the host `go` on PATH is 1.26.10. Updated frontend and checkout money helpers and their call sites to use `*pb.Money` instead of copying protobuf messages by value; `MultiplySlow` now returns an independent message, and `Sum` preserves its zero-value result on errors. Added regression coverage for result independence. TDD RED was observed when pointer-based tests failed to compile against the former value APIs. Follow-up RED tests exposed invalid nanoseconds incorrectly passing `IsPositive`/`IsNegative`; corrected both helpers and confirmed tests fail-before/pass-after. Additional RED tests showed nil money was accepted as valid zero; `IsValid` now rejects nil, `Sum` returns `ErrInvalidValue`, and `MultiplySlow` panics with that error so a missing price cannot silently become zero. Frontend and checkout tests/vet pass after all fixes. Product catalog tests/vet pass, and its Unix signal implementation cross-compiles for linux/amd64. Also fixed an external Referer open redirect, removed a dynamic gRPC format string, and made product catalog signal registration portable to Windows. Shippingservice remains blocked because the offline cache lacks `golang.org/x/net v0.59.0`, `google.golang.org/genproto/googleapis/rpc`, `google.golang.org/genproto/googleapis/api`, and `otelgrpc v0.63.0`. Full local validator with Go 1.27.1: **44 PASS / 0 FAIL / 1 SKIP / 34 BLOCKED**. No dependency fetch, cluster rollout, or AWS operation was performed.
- Read-only review of the Go changes found no initial findings. Follow-up review flagged nil `MultiplySlow` in the frontend; its explicit `ErrInvalidValue` guard and regression test are present in the current tree, then the reviewer confirmed the finding resolved. Frontend/checkout tests and vet passed after the guard. Ruling: leave nil behavior of unused convenience helpers (`IsZero`, `Negate`, equality/currency comparisons) as protobuf getter zero semantics; no production call sites use them, while financial `IsValid`/`Sum`/`MultiplySlow` fail closed. Cost if wrong: a future caller must not treat absent values as valid amounts. Existing non-nil overflow and product-catalog reload concurrency remain outside this scope. Latest validator rerun: **44 PASS / 0 FAIL / 1 SKIP / 34 BLOCKED**.
- Fresh read-only check 2026-12-13: Docker 28.5.1; explicit context `kind-quantumshield`; Kubernetes 1.35.0 with all three nodes Ready; Cilium 1.20.5 pinned image `sha256:aa72499f075ad729947ea91b026218aceba24f1a8e4534bf36b8368c7c561526` Ready 3/3; all 11 Boutique Pods (nine services, Redis and the second payment replica) and all six security-ops deployments Ready. Host kind is v0.33.0 and Cosign v3.1.6 is available through `cosign-windows-amd64.exe`; their versions were checked, but the installed chart signature was not rechecked. Host Helm is v3.22.1 while cluster bootstrap pins v4.3.3. OpenSSL 3.5.4 is available at Git for Windows `mingw64\bin\openssl.exe` and was used for the fresh PQC probe.
- Local CNI packet acceptance passed 12 real checks (7 connected positive controls, 5 blocked negative checks, zero mismatches), and its temporary smoke namespace was removed. Evidence: `%TEMP%\qshield-cni-acceptance-2056c972cd04430688e9de38e41da15c.json`, observed `2026-12-12T15:30:58Z`. A separate incident packet report has all eight checks true. On the live cluster, incident `1b7c83de-0dcc-4efe-bd00-76caa00a3c9d` still matches target UID `a420550c-2c21-45e2-a811-8275b858fb23`, its Pod remains Running/quarantined, and the payment Service EndpointSlice contains only its Ready sibling. Prior failed replay `093d14cd-4747-47e3-b019-a74e2684d298` remains `WORKFLOW_FAILED` as history and was not approved or isolated.
- Rebuilt `quantumshield/ai-agent-orchestrator:local-v1` from the current source (Docker image ID `sha256:daac39b7f2c76cbb408ab80f11f7e4d56901baca220c0d5aad0c6b0459b91cda`), loaded it into all three kind nodes, and rolled out all six security-ops deployments. Each rollout succeeded; all Pods are Ready with zero restarts after rollout. The updated Presidio no-op NLP configuration works with the pinned runtime.
- Orchestrator test suite: **307 passed** in the locked application image using read-only source/test mounts. Fixed test fixture defects exposed by the run and configured pytest asyncio auto mode so unmarked async tests run under the standard project configuration. `python -m unittest security.tests.test_controls`: **65 passed, 3 skipped (68 run)** at the latest run. PQC handshake, quarantine, demo, and local-validator fixture scripts pass.
- Revalidated the current orchestrator suite in `quantumshield/ai-agent-orchestrator:local-v1` (image `sha256:daac39b7f2c76cbb408ab80f11f7e4d56901baca220c0d5aad0c6b0459b91cda`): **307 tests passed** with no network, read-only source/fixture mounts, isolated tmpfs scratch, and CPU/memory/process limits. Runtime dependencies came from the pinned app image; exact pytest 9.0.2 and pytest-asyncio 1.3.0 were sourced read-only from local installs/cache, and httpx 0.28.1 was also pinned. The validator's `uv --locked --offline` setup still reports BLOCKED because its full lock environment cannot resolve the missing botocore 1.44.20 wheel.
- PQC NGINX runtime handshake previously passed hybrid X25519MLKEM768 negotiation and the classical-only negative check; evidence: `%TEMP%\qshield-pqc-runtime-d923396d9ab448d29c9bf51eae187224.json`. The retained CA file is public only; the temporary private key was removed. PVC restart acceptance previously passed with the signed marker preserved and restrictive file modes.
- Fresh PQC deployment probe 2026-12-13 passed using OpenSSL 3.5.4: verified certificate/hostname, negotiated hybrid `X25519MLKEM768`, rejected classical-only X25519, and confirmed deployment identity remained stable. Receipt: `%TEMP%\qshield-pqc-runtime-a78504ae616a429eb0294658c48305c8.json`; exact live Pod UID/image digest and one-endpoint Service checks are bound in the report.
- Issued and independently verified an ML-DSA-65 signed readiness report for the NGINX origin TLS slot only. Public report/trust ConfigMaps `qshield-readiness-report` and `qshield-readiness-trust` are applied in `security-ops`; in-pod verification confirmed the pinned hash, deployment ID, freshness, key and signature. Re-read at 2026-12-12 19:08 UTC: CBOM available `1`, readiness score `20.0`, inventory coverage `70.0`, runtime coverage `20.0`; both ConfigMaps were created at 18:52 UTC. The score credits only the fixed NGINX 0.20 slot; unsupported/missing slots remain zero. Trust expires after one hour and requires owner pin refresh. Local inventory remains unsigned and informational, not CI/in-toto provenance. Evidence files: `%TEMP%\qshield-readiness-report-08d2af8190e34abc917b9f025383d52a.json` and `%TEMP%\qshield-readiness-trust-08d2af8190e34abc917b9f025383d52a.json`.
- Added `build_local_system_cbom` and `scripts/build-local-system-cbom.py`; the CLI accepts a bounded CycloneDX SBOM, records an operator-supplied OCI manifest digest, refuses symlink input and output overwrite, and emits no provenance statement. It does not verify that the SBOM belongs to that digest. The maintained CLI generated an 8-entry local inventory for the supplied orchestrator digest `sha256:daac39b7f2c76cbb408ab80f11f7e4d56901baca220c0d5aad0c6b0459b91cda` with score 0, static coverage 70%, and runtime coverage 0%. Guide text distinguishes this local unsigned mode from CI-attested artifacts.
- AWS foundation IaC now rejects invalid or AWS-reserved general-purpose S3 bucket names before planning (length/charset/boundaries, IP literals, adjacent periods, reserved prefixes and suffixes). Added 15 `expect_failures` cases and a source contract; `terraform fmt -check -recursive`, 68 security tests (65 passed, 3 skipped), and the local-validator fixture pass. Added the AWS audit workflow to the validator's hardcoded workflow-coverage fixture. Terraform mock execution remains unrun because the exact AWS provider is not cached; no provider download was attempted.
- Fresh elevated `scripts/validate-all-local.ps1` run 2026-12-13: **36 PASS / 0 FAIL / 1 SKIP / 40 BLOCKED**. The security contract suite has since grown to 70 passing tests; all Kustomize renders including Cloudflare/MinIO/AWS and Terraform formatting pass. Orchestrator tests are BLOCKED in the validator because the exact uv environment cannot resolve the missing botocore wheel offline (a separate constrained run with locked runtime/test versions passed all 307 tests). Go tests/vet are BLOCKED by installed 1.26.10 vs required 1.27.1. Gitleaks, Semgrep, Falco, Trivy 0.61.1, Hadolint, Kyverno CLI, yamllint, ShellCheck, actionlint, TFLint, and the exact locked AWS Terraform provider are unavailable. Validator's image build check is intentionally not run; it confirms Docker daemon availability. Live CNI/PQC and cloud checks remain outside this offline validator. No dependency fetch or cloud operation was attempted.
- Fixed a stale observability-spec statement that described readiness as declared evidence despite the signed runtime verifier. The spec now distinguishes CBOM inventory coverage from runtime score, specifies the ML-DSA-65 signature/trust-pin requirement, zero score on missing proof, and the dashboard's non-enforcement role. Added a regression contract; RED was observed before the doc fix, and the full security suite now passes 70 tests.
- Supplemental AWS Terraform scan with the already-cached `ghcr.io/aquasecurity/trivy:0.77.0` image and `--pull=never`: Trivy used embedded checks because its policy cache is absent, recognized the two tracked narrow exceptions, and returned 0 HIGH/CRITICAL findings across both Terraform roots. This does not replace CI-pinned 0.61.1. An initial invocation used the wrong `aquasec/trivy` alias and caused Docker to query that registry before container start; the image digest matched the pre-existing GHCR image, the temporary alias was removed, and the clean follow-up explicitly used `--pull=never`. The initial invocation is not counted as offline verification.
- Supplemental Trivy 0.77.0 scan of nine rendered Kustomize overlays (cached GHCR image, `--pull=never`, no network) exposed HIGH KSV-0109: the harmless Honey-Secret marker was stored as a ConfigMap in eight overlays. Changed it to an immutable Opaque Secret and switched the payment Deployment volume to `secret.secretName`; the decoy value remains explicit and non-credential. The rendered on-prem regression was observed failing before the fix, then passed. A full rerender/rescan reports zero HIGH/CRITICAL findings in all nine overlays using embedded checks only; the pinned Trivy 0.61.1 CI gate remains unavailable.
- Repeated elevated offline validator after the Secret migration: **36 PASS / 0 FAIL / 1 SKIP / 40 BLOCKED**. The on-prem render assertion passes. The runtime ConfigMap-to-Secret change was not applied to the existing kind cluster because it changes the payment Deployment template and would roll its Pods, including the active quarantined forensic target; wait until that incident is safely closed before a rollout. No cluster mutation was performed.
- Read-only follow-up through the documented `%TEMP%\quantumshield-kind-kubeconfig` passed the local context guard. Payment Pods remain Ready: UID `a420550c-2c21-45e2-a811-8275b858fb23` is still Running/quarantined and sibling UID `157c0da8-113c-4a48-99eb-22472e17f50e` is Running/active. The default kubeconfig has no kind context; the dedicated local context is healthy. This confirms rollout remains deferred; no cluster mutation was performed.
- Latest direct security-suite run after adding the readiness documentation regression: **70 tests passed**. Sandboxed attempts hit Git for Windows Bash `Win32 error 5` while creating its signal pipe; the elevated run passed. `scripts/test-publish-aws-ecr-images.ps1`, `terraform fmt -check -recursive terraform/aws`, and `git diff --check` pass.
- Fixed the Windows security-contract fixture to select Git for Windows Bash (instead of the WSL shim) and use a repo-relative script path, preserving caller-provided environment variables. The isolated regression and full `python -m unittest discover -s security/tests` both pass; the issue had only appeared when the previously blocked Bash subprocess became available.
- T5.3 local checks passed 2026-12-13: both Cloudflare overlay contract scripts and on-prem/AWS base plus opt-in Kustomize renders exited 0; `scripts/test-validate-all-local.ps1` reported `Local validator fixture tests passed.` These checks render and inspect manifests only; no tunnel, deployment, cluster mutation or AWS operation was performed.
- Remaining gates: successful hosted CNI workflow; reproducible bootstrap with pinned Helm v4.3.3 (host has v3.22.1); optional Ambient HBONE/SPIFFE proof; Cloudflare tunnel runtime proof; managed MinIO/AWS WORM proof (no MinIO image is cached locally; no pull attempted); cached scanners, workflow lint and Terraform provider validation. Terraform AWS remains code-only: no AWS identity reads, plan, apply, destroy, cloud mutation or Git push. The quarantine target has two ephemeral-container entries from the accepted packet probe; do not recreate that Pod or repeat the mutating probe casually.

## Guard aggregate local rollout while forensic target is quarantined 2026-12-13

- Added `scripts/apply-onprem.ps1` as the documented entrypoint for the aggregate on-prem apply. It only accepts `kind-quantumshield`, runs the existing local-context guard, reads paymentservice Pods, fails closed on malformed/unexpected API output, and refuses apply while any paymentservice Pod is labeled quarantined. Added PowerShell self-tests for active, empty, quarantined, and malformed Pod lists; wired them into offline validation and updated the on-prem guide. The fixture passes. A live read-only preflight reported `paymentservice-64bbffbf7d-9qr8b` quarantined and stopped before apply.
- Full offline validator after this change: **37 PASS / 0 FAIL / 1 SKIP / 40 BLOCKED**. The new guarded-apply fixture passes. Remaining blocks include unavailable pinned scanners/linters, Go 1.27.1 vs installed 1.26.10, uncached botocore 1.44.20 and AWS Terraform provider, plus runtime checks outside this offline validator. No apply, cloud operation, or Git push was run; forensic evidence remains untouched.
- Follow-up read-only runtime check through the dedicated kind kubeconfig: `/readyz` returns `ready`; Prometheus metrics currently report readiness score `0.0`, inventory coverage `70.0`, runtime coverage `0.0`. The previous owner-pinned NGINX report is older than its one-hour trust window, so zero is the correct fail-closed score. Both payment Pods remain Ready, with the original target UID quarantined and excluded from deployment rollout.
- Tested whether the cached application image could run as the offline pytest fallback: its exact digest is present and contains runtime dependencies, but `pytest` is not installed in the production image. No image was pulled or modified; keep the validator's locked `uv` check BLOCKED until its missing test dependency/toolchain can be supplied from an approved local cache.

## Resume offline implementation and validation 2026-12-12

- Removed the inherited `make-release.yaml` GitHub Actions workflow because it could authenticate to Google Cloud and publish Online Boutique images to Google Artifact Registry, contradicting the GCP-independent deployment target. Updated workflow lint inventories, policy regression tests, verification/spec/guide text, and marked `docs/releasing/` as legacy upstream tooling. Added prominent README links to the local CNI and AWS guides and marked the GKE quickstart as upstream-only. `python -m unittest security.tests.test_controls` passes (65 tests, 3 sandbox skips); all 10 remaining workflow YAML files parse and contain no GCP auth/registry reference; `scripts/test-validate-all-local.ps1` passes. No release or cloud workflow was triggered.
- Re-ran `scripts/validate-all-local.ps1` after the final workflow contract change: **35 PASS / 0 FAIL / 1 SKIP / 41 BLOCKED**. Current blockers include the uncached `botocore==1.44.20` wheel, absent scanners/linters and Terraform provider, Go 1.26.10 vs pinned 1.27.1, and Docker Engine access denied. The GCP workflow removal did not alter local acceptance or assert runtime success.
- Re-ran the offline PowerShell fixtures: `test-probe-quarantine.ps1`, `test-local-context.ps1`, `test-local-cluster-bootstrap.ps1`, and `test-local-cni-enforcement.ps1 -SelfTest` all pass. These verify guards and probe contracts only; no packet was sent and no cluster was created. `uv run --cache-dir .uv-cache --locked --offline --extra dev python -m pytest` remains blocked because cached `botocore==1.44.20` wheel is missing; no network was used.
- Rechecked the security contract suite: `python -m unittest security.tests.test_controls` passes (64 tests, 3 sandbox-related skips). The orchestrator virtualenv exists but has no `pytest` module; its application dependencies are also incomplete, so this is not evidence that the orchestrator suite passes. Docker CLI still cannot access `dockerDesktopLinuxEngine` (`Access is denied`), and `kind`/Cosign plus the configured offline scanners are not installed. No cluster or AWS operations were attempted.
- Updated stale source-contract checks for multi-document Kubernetes YAML, YAML scalar typing, current observability config, CI workflow paths, and Terraform outputs. `python -m unittest security.tests.test_controls` passes: 64 tests, 3 conditional skips for sandbox-blocked temporary writes and Bash launch. No contract was weakened around AWS permissions, PR credentials, UID binding, signatures, or readiness scoring.
- Fixed the direct-success branch of `probe-quarantine.ps1` to validate ownership labels before returning a newly created probe Pod. The recovery branch already checked those labels. Tightened the accepted kind Pod CIDR to reject its network and broadcast addresses. Fixed the PowerShell self-test to select the actual packet probe source lines and parse a JSON Patch array without pipeline wrapping.
- Corrected the AWS EBS CSI egress renderer self-test's expected CIDR count and refreshed bootstrap/AWS CNI source contracts to match the current guard and operator guide.
- `scripts/validate-all-local.ps1`: **35 PASS / 0 FAIL / 1 SKIP / 41 BLOCKED**. CNI, quarantine, local bootstrap, AWS endpoint-egress and AWS strict-mode fixtures pass. Kustomize overlays render and Terraform formatting passes. The validator normalizes Bash launcher NUL output and classifies unavailable offline Python wheels as BLOCKED rather than FAIL.
- Remaining BLOCKED evidence: Docker Engine access denied, so no local image build or kind/Cilium cluster; orchestrator lock cannot be resolved offline because required wheels are absent; installed Go 1.26.10 does not match pinned 1.27.1; Terraform AWS provider cache and several offline scanners/linters/CLIs are absent. Live CNI traffic, PQC handshake, Ambient HBONE, PVC restart, and AWS plans/apply remain unverified. No AWS or cluster mutations were performed.

## Verify a pinned runtime Quantum Readiness proof 2026-12-12

- Added a separate ML-DSA-65 signed readiness report/trust contract. `/metrics` still rejects `runtime_verified` inside CI CBOM, verifies the signed report with a readiness-only keyring, pins its raw SHA-256, enforces a one-hour maximum age, and matches an independently configured deployment ID and NGINX subject digest before granting the fixed 0.20 NGINX slot. Unsupported slots and absent/invalid proof receive zero credit.
- Extended the read-only NGINX probe to record the `kube-system` namespace UID and require it unchanged across TLS probing. Added an operator-side issuer that validates the NGINX deployment/EndpointSlice and hybrid/classical-negative receipt, derives deployment and subject fingerprints from the live report, requires explicit review confirmation, and writes no-overwrite report/trust files. Its independent seed is generated locally and never mounted into Kubernetes.
- Mounted optional read-only readiness report/trust ConfigMaps in the orchestrator overlay; updated acceptance/source regressions and operational/spec documentation. Only NGINX has a supported collector; score remains 0 for every other slot.
- Python AST and whitespace checks only. API/issuer tests, PowerShell self-test, kind/Cilium, TLS probe and live metrics scrape were not run under the active security-audit execution boundary.

## Fail closed on unverified Quantum Readiness runtime claims 2026-12-10

- Locked `/metrics` to the fixed `quantumshield-system` scope and its eight component/primitive/weight slots (80% infrastructure, 20% application and DFIR). Invalid scope, missing/duplicate slots, and modified weights produce unavailable/zero metrics.
- The CBOM consumer rejects every `runtime_verified` claim until a purpose-specific proof verifier and independent readiness trust root exist. Added a valid static-profile API regression asserting score 0, inventory coverage 90%, and runtime coverage 0, alongside forgery/profile rejection cases.
- Hardened the shared strict JSON loader against recursion-depth failures and added an API regression for deeply nested CBOM input; malformed input now follows the documented unavailable/zero metrics path instead of escaping as an unhandled exception.
- Updated the PQC and interface specs, metrics HELP text, and verification boundary. Future runtime proof must bind exact slot, image digest, cluster incarnation, timestamp and receipt; the DFIR signing key is not reused as readiness authority.
- Python AST/source and whitespace checks only. The API/security test suites and live metrics scrape were not run under the active execution boundary.

## Make the local CNI gate reproducible and cleanup-compatible 2026-12-10

- The CNI workflow relied on the runner's ambient `kind`, while local bootstrap requires v0.33.0. It now installs that exact Linux binary with the upstream `.sha256sum` asset and verifies the checksum plus `kind version` output before cluster creation.
- Kubernetes delete handlers can return the deleted/terminating resource object rather than a generic `Status`. The CNI namespace cleanup and shared local UID-delete helper now rely on HTTP error handling plus exact-UID absence/replacement polling instead of assuming `status=Success`; namespace polling accepts only HTTP 404 from the existing loopback proxy, not an arbitrary kubectl error string. The DeleteOptions UID/resourceVersion preconditions remain.
- Added workflow/source regression assertions. Static YAML/Python/PowerShell parsing and whitespace review only; tests, CI, and the live kind/Cilium packet gate were not run.

## Bind local PQC handshake to a live Kubernetes deployment 2026-12-10

- Added `scripts/probe-pqc-deployment.ps1`, a read-only local-cluster wrapper that checks the current updated/available Deployment revision, matching Deployment/ReplicaSet/Pod image and template hash, runtime image digest, Service and single-address ready EndpointSlice, then compares Pod UID, restart count, deployment template hash, Service UID and endpoint identities before and after verified hybrid/classical TLS probes. It requires kubectl's exact loopback forwarding confirmation and a live port-forward process before and after the TLS probe, so an unrelated listener cannot satisfy readiness. A static review caught and closed the case where an older ReplicaSet could otherwise be accepted during rollout.
- The wrapper binds port-forward to loopback, writes a no-overwrite atomic report outside the repository, and labels it an unsigned operator attestation scoped only to the NGINX gateway. Added Contract 8, guide instructions, and source regression assertions. It does not update system CBOM score or prove HBONE/Cloudflare.
- PowerShell/Python AST and `git diff --check` passed. Tests and live Kubernetes/OpenSSL probes were not run under the active execution boundary.

## HoÃ n thiá»‡n threat model vÃ  ADR theo manifest hiá»‡n táº¡i 2026-12-10

- Má»Ÿ rá»™ng `docs/specs/01-system-architecture-and-threat-model.md` Ä‘á»§ bá»‘n sÆ¡ Ä‘á»“, báº£ng STRIDE + ATT&CK, resource inventory theo workload vÃ  giá»›i háº¡n ENI/maxPods. Äá»c láº¡i YAML base vÃ  ghi aggregate requests/limits Ä‘Ãºng cho profile hai replica payment; usage/runtime váº«n chÆ°a Ä‘o.
- HoÃ n thiá»‡n Ä‘á»§ tÃ¡m ADR theo Context â†’ Decision â†’ Alternatives â†’ Trade-offs â†’ tráº£ lá»i BGK. Äá»“ng bá»™ ADR containment vá»›i cÆ¡ cháº¿ thá»±c táº¿ lÃ  patch quarantine label cÃ³ UID/resourceVersion precondition, policy tÄ©nh vÃ  CNI probe.
- Thay tÃªn Pod giáº£ `paymentservice-...` trong guide báº±ng bÆ°á»›c truy váº¥n Pod quarantined cÃ³ selector, yÃªu cáº§u Ä‘Ãºng má»™t UID trÆ°á»›c probe.
- Review Ä‘á»™c láº­p yÃªu cáº§u sá»­a ba khÃ¡c biá»‡t source/doc: provenance memory lÃ  `local_mock`; GitHub MCP hiá»‡n chá»‰ tráº£ preview; packet probe cháº¡y báº±ng operator script vÃ  API/k8s-MCP xÃ¡c minh report. Cáº­p nháº­t cáº£ ADR, sÆ¡ Ä‘á»“ sequence vÃ  hÆ°á»›ng dáº«n credential.
- README cÃ³ cÃ¢y triá»ƒn khai vÃ  liÃªn káº¿t tÆ°á»ng minh tá»›i tá»«ng spec/guide; sequence LangGraph Ä‘Æ°á»£c Ä‘áº·t Ä‘Ãºng trÆ°á»›c operator packet probe vÃ  ghi rÃµ node live-verification váº«n `APPLIED_UNVERIFIED`.
- Cross-document review phÃ¡t hiá»‡n observability spec ghi 13 ECR repositories trong khi pipeline/deploy contract dÃ¹ng 22; Ä‘Ã£ Ä‘á»“ng bá»™ thÃ nh 22 vÃ  thÃªm observability spec ngoÃ i inventory gá»‘c vÃ o README index.
- LÃ m rÃµ CBOM thá»±c táº¿: CI hiá»‡n chá»‰ sinh signer-scope vá»›i ML-DSA-65/SHA-256, weight 0.50 má»—i entry vÃ  `verified=0` cho source evidence; khÃ´ng tuyÃªn bá»‘ Ä‘Ã¢y lÃ  Quantum Readiness Score toÃ n há»‡ thá»‘ng. Bá»• sung ma tráº­n 5 lá»›p vÃ  Ä‘iá»u kiá»‡n evidence riÃªng theo tá»«ng hop.
- Äá»“ng bá»™ `AgentState` vá»›i `graph.py`, thay danh sÃ¡ch pháº³ng cÅ© báº±ng TypedDict chÃ­nh xÃ¡c; AI spec ghi Ä‘á»§ báº£y node vÃ  tÃ¡ch LangGraph `APPLIED_UNVERIFIED` khá»i operator packet probe/API verification.
- HoÃ n chá»‰nh há»£p Ä‘á»“ng 07 theo source: Falco payload/status, TypedDict, má»i MCP input/output/error boundary, manifest/signature limits, RCA/API routes/metrics vÃ  CBOM schema/recomputed fields.
- Static Markdown/YAML/source inspection only; khÃ´ng cháº¡y test/build/script/cluster/AWS theo execution boundary Ä‘ang Ã¡p dá»¥ng. Äá»§ 18/18 file gá»‘c, 79 README local links tá»“n táº¡i, code fences cÃ¢n báº±ng, 4 Mermaid, 15 ATT&CK mappings vÃ  8 ADR headings theo template. CNI, resource usage thá»±c Ä‘o vÃ  AWS runtime váº«n chÆ°a verified.

## Record the forensics reader namespace trust boundary 2026-12-10

- The forensics Role is namespace-scoped and read-only, but `events:list` cannot be constrained to a Pod UID with native RBAC: `resourceNames`-restricted list calls require `metadata.name`. The capture path pins the Pod `resourceVersion` from its initial read, checks it on the post-collection reread, and filters Event UIDs; this protects normal calls but not a compromised ServiceAccount token. Documented that all workloads in `boutique` share this trust boundary and that lower-trust workloads need namespace isolation or a separately reviewed authorization broker. The existing overlay contract already locks the exact read-only verbs. Static source/spec review only; tests and Kubernetes runtime were not run.

## Verify the PQC DAST certificate hostname 2026-12-10

- The DAST workflow used `-servername localhost` for SNI but did not validate the certificate SAN/hostname. Added `-verify 3` and `-verify_hostname localhost` to the hybrid handshake, alongside the existing local CA and fail-on-verification-error options; the source contract now requires all four controls, matching the local probe and acceptance spec. Python AST/YAML parsing and whitespace checks only; security contracts and the DAST workflow were not run.

## Bind AWS GitHub OIDC to immutable repository IDs 2026-12-10

- GitHub.com now uses immutable OIDC subject claims with owner/repository IDs for repositories created after 2026-07-15 and for later renames/transfers; the prior Terraform role matched only `owner/repository` names. The persistent root now requires the exact numeric IDs in its trust subject and tests the read-only bucket policy. Added a manual workflow restricted to the configured branch and repository, using the pinned immutable AWS credentials action; it checks only versioning, Object Lock retention and SSE-KMS. Updated local/CI workflow inventories and operator setup. Python AST/source review only; actionlint, Terraform tests, GitHub workflow and AWS calls were not run.

## Give the EKS log group one Terraform state owner 2026-12-10

- Both AWS roots declared `/aws/eks/<cluster>/cluster`, creating duplicate Terraform ownership and conflicting teardown semantics. Removed the log group and retention test from the persistent root, kept the 30-day group in the ephemeral EKS root, corrected both root READMEs, and documented how to detach the old persistent state binding before importing an existing group into the EKS state. Added a source contract for single ownership and migration instructions. Static source/AST review only; Terraform tests, plans, state operations and AWS were not run.

## Bind completed release retries to the saved approval 2026-12-10

- `set_release_decision` and `complete_release` previously treated any valid release decision as an idempotent retry after the incident had reached `RELEASED_UNVERIFIED`. They now accept the retry only when both release status fields and the serialized saved decision match. Release-decision writes also compare-and-set the previously read status and approval, preventing concurrent orchestrator replicas from silently replacing a decision. Added regressions for identical and conflicting concurrent writers plus post-release retries. Python AST parsing passed; tests and runtime verification were not run under the active sandbox boundary.

## Harden Boutique browser cookies 2026-12-10

- Frontend session and currency cookies previously omitted `Secure`, `HttpOnly`, `SameSite`, and explicit `Path`, while logout reconstructed deletion cookies from request data and could miss the original path. Centralized cookie creation with secure-by-default attributes and consistent `/` path; logout expires only the two application cookies using matching attributes. The on-prem HTTP-only overlay explicitly disables only `Secure`; AWS retains the default. Added Go behavior tests and local/AWS overlay contracts plus spec/guide notes. Static Go/Python/PowerShell/YAML review only; Go tests, contract fixtures, and rendered overlays remain unrun under the active sandbox boundary.

## Prevent frontend currency open redirects 2026-12-10

- `setCurrencyHandler` previously copied the untrusted `Referer` header directly into `Location`. It now redirects only to a validated HTTP(S) request path, rejects external authorities, protocol-relative and encoded separator/backslash paths, and falls back to the application root. Added Go regression cases and an interface contract. Static formatting/source review only; Go tests and browser redirect behavior remain unrun under the active sandbox boundary.

## Render Shopping Assistant catalog content as text 2026-12-10

- Assistant responses select product IDs, then the browser inserts Product Catalog `name` and `description` into `innerHTML`; catalog strings could therefore execute markup in the shopper's browser. Replaced the HTML sink with a `<b>` node, `<br>` node, and text nodes, and added a source contract requiring text-only rendering. Static source/AST review only; no browser or test runtime was executed under the active sandbox boundary.

## Bound the frontend Shopping Assistant proxy 2026-12-10

- The frontend forwarded unbounded chat bodies, read unbounded upstream responses, had no request deadline, followed service redirects, and printed raw assistant response bytes to stdout. It now enforces 1 MiB request/response caps, a 30-second deadline, rejects redirects and non-success upstream statuses, returns bounded generic errors, and removes conversation-body logging. Added Go regressions and a source contract; documented the interface. Static formatting/AST/source review only; Go tests and service runtime were not executed under the active sandbox boundary.
- Replaced the default frontend listener with an explicit `http.Server` using 5s header, 15s request-read, 45s response-write, and 60s idle timeouts plus a 32 KiB header cap. The write timeout is longer than the assistant deadline. Added a source contract. Static formatting/AST review only; runtime slow-client behavior was not exercised.

## Run Python security contracts without a Bash prerequisite 2026-12-10

- The local validator incorrectly gated Python `unittest` security contracts on Bash availability. It now invokes the Python suite directly, letting the existing executable check report `BLOCKED` only when Python itself is unavailable. Updated both Python and PowerShell source contracts to prevent the Bash dependency from returning. Static AST and PowerShell parser checks only; fixture and test suites were not executed under the active execution-sandbox boundary.

## Preserve successful local CNI packet evidence 2026-12-10

- The real Cilium smoke previously emitted PASS lines only to the console. Live mode now requires an external report path and writes its JSON receipt atomically only after positive/blocked TCP checks and UID-preconditioned namespace cleanup succeed; it records probe/manifest SHA-256 hashes, fully updated/ready Cilium DaemonSet images, initial/final Pod and container identity, each source/listener UID and IP, outcomes, ClusterIP sibling endpoint, and cleanup. The isolated CI workflow uploads successful receipts for seven days; the on-prem guide documents retrieval and limits. PowerShell/Python AST, YAML parsing and whitespace review only; self-check, Docker/kind/Cilium traffic and GitHub Actions remain unrun.

## Render AWS GitOps manifests from verified release and Terraform outputs 2026-12-10

- Added `scripts/render-aws-deployment.ps1` to validate the publisher's exact 22 ECR digests and clean scan counts, recheck caller identity, release-tag mappings and current findings through read-only STS/ECR calls, bind the results to persistent/EKS Terraform outputs, and generate an account-specific GitOps tree externally. It changes placeholders only in staging, rejects unresolved values and refuses to overwrite output. Updated the AWS guide and source contracts. PowerShell/Python/YAML syntax and whitespace checks only; renderer, Terraform state reads, ECR, Kustomize, scanners, and Kubernetes were not run.

## Save a machine-readable AWS image publication report 2026-12-10

- The ECR publisher printed its successful scan result only to stdout, while the deploy guide later asked the operator to re-enter the release tag and manually map image references. Added optional `-OutputPath` that refuses repository paths, existing files and reparse-point parents, then atomically writes the completed JSON report only after every image scan passes. The AWS guide now reads the immutable tag from that report. Source contract and syntax parsing only; publisher/AWS/ECR execution and report round-trip were not run.

## Match the local CNI kubectl client to Kubernetes 1.35 2026-12-10

- The Ubuntu 24.04 GitHub runner's kubectl can advance independently of the kind image; current runner documentation lists kubectl 1.37.x while the local CNI cluster is Kubernetes 1.35.0, outside the supported one-minor skew. The CNI job now installs kubectl 1.35.11 into an isolated runner-temp directory and verifies the published SHA-256 before use. Local bootstrap rejects kubectl clients outside 1.34â€“1.36 before creating a cluster, and its source fixture locks that check before cluster creation. Added workflow/bootstrap source contracts and documented the compatible local client range. PowerShell/Python/YAML static parsing only; bootstrap, CNI workflow and packet traffic were not run.

## Verify the PQC gateway certificate during the handshake probe 2026-12-10

- The hybrid TLS probe previously checked the negotiated group but did not make OpenSSL reject an untrusted or wrong-host certificate. It now requires a local CA file and passes explicit chain verification, verification-error enforcement, and `localhost` hostname checking for the hybrid connection. The local guides pass the generated demo certificate and bind port-forward to loopback; the testing spec and source contract require these controls. Static PowerShell/source review only; the probe, certificate validation and cluster handshake were not run.

## Defang untrusted RCA formatting in approval notifications 2026-12-10

- Presidio-redacted RCA text was inserted into Slack/Discord messages with Markdown still active, allowing untrusted model output to create deceptive links or formatting. Notification summaries now strip Unicode control/format/surrogate characters and map Markdown/URL punctuation and mentions to inert full-width characters. Added a provider-boundary regression case and updated the notification security spec. Static Python AST/whitespace review only; tests and provider delivery were not run.

## Document the optional local PQC gateway deployment and handshake 2026-12-10

- The NGINX overlay required a local TLS Secret and built image, but the on-prem guide did not explain generating/importing them or running the actual hybrid/classical probe. Added local-only instructions using the ACL-protected secret directory, a short-lived self-signed demo certificate, loopback port-forward, and the TLS 1.3 hybrid-vs-classical probe; clarified that the certificate provides no public identity. Static Markdown/source review only; certificate generation, image build, overlay apply and handshake were not run.

## Allow CoreDNS to all active boutique Pods 2026-12-10

- On-prem NetworkPolicy had default-deny egress but granted DNS only to four callers; other active microservices such as payment, shipping, catalog, currency and email could not resolve in-cluster Service names. The DNS policy now selects every `network-state=active` Pod in the boutique namespace while leaving quarantined Pods without DNS. Added Kustomize/security contract assertions. Static YAML/Python AST and whitespace review only; Kustomize render, policy tests and packet acceptance were not run.

## Include the separately deployed security-ops overlay in config scans 2026-12-10

- The orchestrator and OTel collector overlay is deployed separately from the aggregate but was absent from CI and offline rendered-manifest Trivy scans. Added its exact Kustomize output to CI/local Trivy scans, a direct local render check, source contracts, and the DevSecOps spec. Static Python/PowerShell AST/source and whitespace review only; Kustomize, Trivy, and tests were not run.

## Require a live target Pod for isolation verification 2026-12-10

- The live Kubernetes verifier checked target identity, quarantine label, and EndpointSlice state, but could still accept a terminating or non-ready target Pod. It now requires the exact target Pod to remain Running, Ready, non-terminating, and quarantined both before and after sibling/EndpointSlice validation. Added MCP unit and source contract regression cases and updated the AI security spec and on-prem guide. Static Python AST/source and whitespace review only; tests and Kubernetes packet probes were not run.

## Require distinct Pod identity and addresses for CNI packet evidence 2026-12-10

- The CNI smoke verified each Pod UID and CIDR but did not reject duplicate Pod IPs or explicitly require all three UIDs to differ, allowing malformed API data to weaken packet attribution. It now requires three valid unique UIDs and three unique canonical IPv4 addresses before probing, with rejection fixtures and updated acceptance documentation. Static PowerShell/Python AST and whitespace review only; probe self-tests and live CNI traffic were not run.

## Reject terminating or rescheduled Pods in CNI evidence 2026-12-10

- Final probe rereads already checked Pod UID, IP, readiness and container identity but could accept a still-running Pod with a deletion timestamp or a changed node assignment. They now fail evidence validation for either state, and the verification spec records those invariants. Static PowerShell/Python AST and whitespace review only; probe fixtures and live CNI traffic were not run.

## Validate Falco rules in local offline checks 2026-12-10

- CI validates the Falco rule file with the pinned engine in an isolated container, but the offline validator omitted the syntax gate. It now calls Falco `--validate` when the CLI is installed and reports `BLOCKED` when unavailable; this validates rules without starting a driver. Added source contract and verification documentation. Static PowerShell/Python AST and whitespace review only; Falco and validator checks were not run.

## Scan source with local Semgrep gate 2026-12-10

- The offline validator ran the weak-crypto Semgrep fixtures but did not scan the current source tree, unlike the CI SAST stage. It now runs the same local rule with strict/error semantics and metrics disabled over `src/`, and the source contract and verification spec include the scan. Static PowerShell/source review only; Semgrep and validator checks were not run.

## Scan source dependencies with cached Trivy database 2026-12-10

- The eight-stage CI blocked HIGH/CRITICAL vulnerable source dependencies, but the offline validator omitted that gate. It now requires Trivy 0.61.1 to match CI and scans `src/` with `--offline-scan --skip-db-update --skip-java-db-update`, so it neither calls the network nor fetches vulnerability data; missing cached DB is classified `BLOCKED`. Added the source contract and verification note. Static PowerShell/Python AST and whitespace review only; Trivy and validator checks were not run.

## Scan Terraform misconfiguration with cached Trivy checks 2026-12-10

- CI scanned Terraform configuration for HIGH/CRITICAL misconfiguration, while the offline validator only ran Terraform fmt/provider checks. It now requires Trivy 0.61.1 and runs `trivy config` on `terraform/aws` with check updates disabled; missing cached check bundles are classified `BLOCKED`. Added source contracts and verification documentation. Static PowerShell/Python AST and whitespace review only; Trivy and validator checks were not run.

## Scan the rendered Kyverno Helm chart before ECR push 2026-12-13

- The Kyverno OCI chart is not a container image, so ECR image scan-on-push cannot scan it. The publisher now requires Trivy 0.61.1, renders the pinned package with CRDs after checking its official-release SHA-256 and chart metadata, and blocks the Helm OCI push on HIGH/CRITICAL misconfiguration. `ExistingTag` mode also renders and scans the hash-verified chart pulled from ECR. The uniquely named temporary render is deleted in `finally`. Updated the Terraform exception rationale and AWS handover guide. The source-contract test was observed failing before implementation, then passed; publisher fixtures pass. The exact chart render/Trivy 0.61.1 command and ECR path remain unrun because Trivy 0.61.1 and its cached checks are unavailable in the offline environment; no AWS request or publication was performed. Trivy 0.77.0 Terraform findings and EKS encryption exception were reviewed in the prior isolated scan, but this does not substitute for the pinned version or rendered chart scan.

## Scan rendered Kubernetes overlays with Trivy 2026-12-10

- CI scanned eight rendered Kustomize outputs for HIGH/CRITICAL misconfiguration, but local validation only rendered them individually and did not scan the generated manifests. The validator now requires Trivy 0.61.1, renders the same overlay set to a uniquely named, path-checked temporary directory, scans each file with cached Trivy checks, and removes the directory. This path invokes only `kubectl kustomize`; it does not use a cluster context or mutate resources. Added source contracts and verification documentation. Static PowerShell/Python AST and whitespace review only; renderer, Trivy, and validator checks were not run.

## Bind PR image evidence to source revision 2026-12-10

- PR statement (`pr-inventory:v2`) vÃ  Go image inventory (`go-image-inventory.v2`) giá» ghi GitHub repository cÃ¹ng full commit SHA; evidence generator fail-closed vá»›i repository/revision sai Ä‘á»‹nh dáº¡ng. Giá»¯ nguyÃªn scope key PR ephemeral vÃ  tÃ i liá»‡u nÃªu rÃµ source metadata khÃ´ng pháº£i trusted release provenance. ThÃªm regression assertions cho statement, input validation vÃ  workflow wiring. Python AST/whitespace review only; test, workflow, image build/scan/signing chÆ°a cháº¡y.

## Gate trusted release publication on owner-controlled repository 2026-12-10

- Read-only Git inspection confirms `origin` is `GoogleCloudPlatform/microservices-demo`, not an owner-controlled QuantumShield release repository. Do not add a GHCR publishing or trusted release-attestation workflow here because `${{ github.repository }}` would target the upstream namespace. The PR inventory remains explicitly untrusted; release publication requires an owner-controlled repository/registry and its tag-protection policy to be identified. No GitHub or registry mutation was performed.

## Run Semgrep crypto fixtures in local validator 2026-12-10

- T5.1 omitted the local weak-crypto Semgrep fixture gate already used by the eight-stage CI. The offline validator now runs the pinned local rule against its fixtures with metrics disabled and reports BLOCKED if Semgrep is absent; source contracts and the verification spec include the check. Static Python AST and whitespace review only; Semgrep fixture, PowerShell validator fixtures, and aggregate validation were not run.

## Add local secret and Dockerfile gates 2026-12-10

- T5.1 now runs Gitleaks over the worktree with `--redact` and Hadolint against only the six QuantumShield-maintained image Dockerfiles. Missing tools are reported as BLOCKED; source and PowerShell fixtures plus the verification spec lock the scope. Python/PowerShell AST and whitespace checks only; Gitleaks, Hadolint, validator fixtures and aggregate validation were not run.

## Scan the PQC gateway image in DAST CI 2026-12-10

- The standalone PQC workflow built its production NGINX image for handshake/Nuclei checks but did not run a vulnerability scan or produce an SBOM. It now saves the exact local image archive, emits a CycloneDX SBOM and checksum, runs the pinned Trivy 0.61.1 HIGH/CRITICAL gate before starting NGINX, records the archive SHA-256, and uploads SBOM/SARIF/checksums for seven days even on failure. Updated the DAST source contract and DevSecOps spec. Python AST/YAML/whitespace checks only; Trivy, Docker, workflow and handshake were not run.

## Bind AWS egress policy rendering to VPC endpoint ENIs 2026-12-09

- Terraform endpoint output now carries each endpoint's ID, service, VPC, subnets, and interface IDs. Before rendering /32 NetworkPolicies, the PowerShell renderer checks that each returned ENI is the requester-managed `vpc_endpoint` interface for the expected endpoint and belongs to the selected VPC/subnets with a private address; it also requires exactly one verified interface in each selected subnet. Added renderer self-check cases, Terraform output assertions, and a source contract. Static source review only; no PowerShell fixture, Terraform, AWS lookup, or Kubernetes policy apply was run.

## Verify LangGraph checkpoint privacy boundary 2026-12-09

- Confirmed `IncidentWorkflow.process` applies the checkpoint event allowlist before the initial `ainvoke`; LangGraph state therefore receives only validated source, priority, and output digest. Triage repeats the allowlist, evidence receipts are schema/binding validated before checkpoint admission, and RCA is constrained by `RCAReport`. Updated the data contract to distinguish checkpoint fields from the richer sanitized incident row. Python/source review only; no tests, SQLite/LangGraph runtime, or restart behavior were executed.

## Bootstrap AWS security-ops namespace before endpoint policy 2026-12-09

- The forensics `/32` NetworkPolicy targets `security-ops`, but the pre-strict bootstrap created only `kyverno`; the guide's policy apply would fail before the namespace existed. Added `security-ops` to the explicit system namespace bootstrap and ordered namespace creation, endpoint/DNS policy apply, and strict-mode preflight. PowerShell AST/source review only; no AWS or Kubernetes command was run.

## Apply AWS endpoint policies before strict-mode preflight 2026-12-09

- The AWS guide rendered CoreDNS, EBS CSI and forensics NetworkPolicies but did not apply them before preflight required exact server-side matches. Added explicit apply/get commands and source-order coverage before strict-mode setup. Markdown/PowerShell source review only; fixture and AWS/Kubernetes commands were not run.

## Restore AWS strict-mode guide command block 2026-12-09

- Repeated egress notes had been inserted inside the step 6 PowerShell fence, turning prose into copy-pasted commands; the same note also appeared redundantly at the end. Removed those duplicates so the renderer and policy-apply commands remain a valid block. Markdown/source review only; no AWS or Kubernetes command was run.

## Validate both AWS endpoint policies before writing either 2026-12-09

- The renderer wrote the S3/STS policy before validating the EC2/STS EBS policy, so malformed endpoint data could leave generated policy files at different revisions. It now constructs and validates both policies before either write. PowerShell AST/source review only; fixtures, AWS lookup and policy application were not run.

## Reject unidentified Trivy scan results 2026-12-09

- A non-empty `Results` list containing `{}` was accepted as a clean image scan. Summarization now requires every result to identify a non-empty target and scan type; regression fixtures and the DFIR contract cover it. Python AST/source review only; pytest and a live Trivy scan were not run.

## Preserve Trivy severity keys in RCA findings 2026-12-09

- The investigator used the aggregate lowercase RCA severity to index Trivy's uppercase per-severity counts, raising `KeyError` for non-empty reports and blocking RCA/approval. Finding labels now use each validated Trivy key; the regression fixture also checks both CRITICAL and HIGH counts. Python AST/source review only; pytest was not run.

## Clarify the generated AWS WORM egress gate 2026-12-09

- The AWS deployment guide repeated that forensics MCP could reach only the Kubernetes API, omitting its post-provisioning endpoint renderer. It now states that S3/WORM remains blocked until exact S3/STS ENI `/32` rules are rendered, reviewed, and applied before strict VPC CNI mode. Source/doc review only; Terraform, renderer AWS lookup, and policy application were not run.

## Probe PQC NGINX over its TLS listener 2026-12-09

- The PQC endpoint's startup/readiness/liveness checks only ran `nginx -t`, which validates configuration and certificates but does not confirm that the HTTPS listener accepts requests. All three now perform an HTTPS GET to `/healthz`, and the Ambient source contract checks the actual listener probe. Source review only; tests, render, and TLS runtime were not run.

## Require canonical ML-DSA-65 signature encoding in evidence receipts 2026-12-09

- A shared receipt-shape/binding validator now gates both LangGraph checkpointing and SQLite persistence. It requires the complete manifest and ML-DSA envelope, checks manifest digest and archive/object/version/signer/provenance/size/Pod bindings, and accepts only the canonical 3,309-byte ML-DSA-65 signature encoding. Shared size constants also keep approval notifications aligned. It allows forensics to bind the live resourceVersion when Falco's initial target has none. The forensics MCP remains responsible for cryptographic verification. Updated graph, repository, API, and notification fixtures plus rejection cases. Python AST and whitespace/source review only; pytest, signature verification, and MCP/WORM runtime behavior were not run.

## Disable raw request-target access logs for AI services 2026-12-09

- Uvicorn 0.55 access logging uses the raw request target, which can expose query parameters even though OpenTelemetry spans exclude them. Disabled access logs for the orchestrator and all five MCP servers; local and AWS overlay regressions lock the orchestrator flag, and documentation records the boundary. Python AST/YAML source and whitespace review only; tests, rendered manifests, and runtime log capture were not run.

## Enforce release approval expiry during ambiguous recovery 2026-12-09

- A retry after an ambiguous release RPC could mark an incident released when the Pod was active but the pending approval's five-minute window had expired. Recovery now validates the saved decision before completing and adds an expired-approval regression. The paired success fixture binds the HMAC to pre-patch resourceVersion 13 while Kubernetes reports post-patch version 14, which may advance normally. Python AST/source review only; pytest and Kubernetes release behavior were not run.

## Cover YAML and YML workflows in PR cloud-safety contracts 2026-12-09

- The PR permissions, immutable-action and pipeline documentation contracts inspected only `*.yaml`, although the actionlint inventory already includes both workflow extensions. They now share discovery for `.yaml` and `.yml`, with a temporary-directory regression fixture, so a future `.yml` PR workflow must also meet read-only permissions, immutable actions, no-cloud/no-deploy rules, and spec/actionlint coverage. Python AST and source review only; the security contract suite was not run.

## Restrict quarantine packet probes to the dedicated kind Pod network 2026-12-09

- `probe-quarantine.ps1` accepted any non-loopback Pod IP, so a malformed cluster response could route its TCP probe outside the local kind workload network. The acceptance script now requires `kind-quantumshield` and IPv4 destinations inside the configured `10.244.0.0/16` Pod CIDR; its self-check and security source contract cover public/wrong-CIDR, broadcast, loopback, and IPv6 addresses. Static PowerShell/source review only; probe fixtures and live CNI traffic were not run.

## Allow DNS for orchestrator MCP service discovery 2026-12-09

- The shared security-ops namespace enforced default-deny egress, but the orchestrator policy allowed only five MCP ports and omitted CoreDNS. The AWS overlay patched in DNS, leaving local LangGraph unable to resolve `*.security-ops.svc`. Moved the scoped TCP/UDP 53 allow rule into the shared policy, removed the AWS duplicate, and added an on-prem regression. Static YAML/Python AST/source review only; the policy tests and live CNI/DNS flow were not run.

## Document CNI runtime evidence boundaries 2026-12-09

- Added the missing CNI enforcement section to `security/verification.md`: bootstrap readiness is not packet proof, the disposable PR workflow runs real TCP controls, local deployment requires the same probe, and `ISOLATED_VERIFIED` combines operator attestation with live Kubernetes checks. Added a source contract for workflow permissions, probe, owned-cluster cleanup and guide ordering. Static AST/whitespace review only; workflow and packet tests were not run.

## Preflight forensics egress before AWS CNI strict mode 2026-12-09

- AWS strict-mode preflight omitted the rendered forensics S3/STS NetworkPolicy, so it could approve enforcement while the forensic evidence path lacked its required egress rule. Added that policy to the exact server-side diff list and locked the requirement in the AWS CNI source contract. PowerShell AST/whitespace review only; AWS, Kubernetes and policy preflight were not run.

## Require local Cilium packet acceptance before workload deployment 2026-12-09

- The on-prem guide bootstrapped kind with signed Cilium but moved on to renders without requiring the existing live packet smoke test. Added the real TCP policy gate before workload deployment and a source contract that locks the order. Static source/whitespace review only; the smoke test and cluster were not run.

## Reject ambiguous SBOM JSON before signing evidence 2026-12-09

- `security/image_evidence.py` used Python's permissive JSON parser before deriving and signing the scoped CBOM statement. It now rejects duplicate object keys, `NaN`/`Infinity`, and numeric overflow in SBOM input. Added regressions and documented the pipeline boundary. Python AST/source and whitespace checks only; the security tests, image builds, scans, and signing workflow were not run.

## Scan and inventory hardened Go OCI images in CI 2026-12-09

- The local overlay now consumes four custom Go images, but PR stage 7 built and scanned only the orchestrator. CI now builds each Go service as an OCI archive, verifies manifest-to-blob digest, applies the HIGH/CRITICAL Trivy gate, emits a CycloneDX SBOM, and signs a digest/SBOM-hash inventory alongside orchestrator evidence. Updated pipeline spec and verification note. YAML/shell/Python source review only; CI image builds, scans, SBOM generation, and Cosign runtime were not run.

## Deploy the hardened Go services in the local slice 2026-12-09

- The on-prem overlay replaced only `frontend`; `checkoutservice`, `productcatalogservice`, and `shippingservice` still resolved to upstream images despite local Go hardening. Added local image transforms and `Never` pull policy for all four Go services, extended the overlay regression, and updated the build/load guide to include every image. Python/YAML syntax and whitespace checks only; Kustomize render, image builds, kind loading, and tests were not run.

## Pin CI Go toolchain to module declarations 2026-12-09

- Both upstream Go CI workflows selected the floating `1.27` channel while all four Go modules declare toolchain `1.27.1`. Pinned setup-go to `1.27.1`, added a contract requiring both workflows to match the module declarations, and updated the pipeline spec. YAML/Python AST and source checks only; contract tests and GitHub Actions were not run.

## Lock OpenTelemetry request privacy contract 2026-12-09

- Added orchestrator telemetry regressions that check HTTP spans retain only method, route template, and response status, while MCP spans retain only server/tool identity. Query strings, authorization headers, request PII/body values, tool arguments, and results are absent; `/healthz`, `/readyz`, and `/metrics` remain untraced. Python AST/source review only; pytest and OTLP exporter/collector runtime were not run.

## Validate optional webhook before creating local credentials 2026-12-09

- The secret generator previously validated the optional Slack/Discord webhook only after creating its private directory and writing every credential, leaving an orphan credential set when the URL was invalid. It now validates the SecureString before filesystem changes, covers valid/invalid SecureString handling in the existing self-test, and has a source regression that locks validation before exclusive directory creation. PowerShell AST/source review only; the self-test and secret generation were not run.

## Reject cloud exec credentials behind loopback contexts 2026-12-09

- The local context guard now rejects kubeconfig `exec` plugins, external `auth-provider`, bearer token, tokenFile, and basic auth entries in addition to remote endpoints, closing ordinary AWS/GKE localhost-tunnel configurations. Its JSONPath checks return mechanism markers or entry names, not secret values. Added fake-kubectl fixtures for AWS exec, GCP auth-provider and static token paths. PowerShell AST and targeted added-line whitespace checks only; context fixtures, actual kind bootstrap and CNI packets were not run.

## Fail closed when Trivy reports no scanned targets 2026-12-09

- A digest-bound Trivy image report with `Results: []` was summarized as zero vulnerabilities, which could present an incomplete scan as clean. The summarizer now requires at least one scanned result entry while retaining valid `Vulnerabilities: null`; added regression coverage and documented the distinction. Python AST and targeted whitespace checks only; Trivy adapter tests and live scans were not run.

## Reject malformed Trivy vulnerability collections 2026-12-09

- The Trivy summarizer treated every falsey `Vulnerabilities` value as an empty list, so malformed `{}`, `""`, `0`, or `false` values could appear as a clean scan. It now accepts `null`/absent findings but rejects falsey non-lists; added regression fixtures. Python AST and targeted whitespace checks only; Trivy adapter tests and scans were not run.

## Reject non-finite numbers in signed canonical evidence JSON 2026-12-09

- Python's JSON encoder otherwise emits non-standard `NaN`/`Infinity` tokens in signed manifests. Canonical evidence serialization now sets `allow_nan=False`; added regressions for NaN and both infinities and clarified the contract. Python AST and targeted whitespace checks only; evidence tests and signing runtime were not run.

## Reject duplicate JSON keys in CBOM readiness input 2026-12-09

- Pydantic JSON validation keeps the last duplicate key, so a CBOM file could contain ambiguous scores/coverage and still pass as a valid readiness report. Added a metrics regression and shared UTF-8 parser that rejects duplicate keys and non-finite numbers; CBOM now validates the unambiguous parsed object. Updated the CBOM spec. Python AST and targeted whitespace checks only; tests, metrics runtime, and image scans were not run.

## Reject ambiguous duplicate keys in Trivy JSON reports 2026-12-09

- The Trivy report summarizer and MCP summary reader used Python's default JSON parser, which silently keeps the last duplicate object key. Added regressions for duplicate top-level and nested scan fields and non-finite values, then routed both through the shared strict UTF-8 JSON parser. Python AST and targeted whitespace checks only; adapter tests, CI scan, and Trivy execution were not run.

## Keep Argo Kyverno Application and credential Secret on one OCI namespace 2026-12-09

- Extended the AWS GitOps source contract to assert the repository Secret URL and Kyverno Application `repoURL` share the same namespace placeholder; `chart: kyverno` remains explicit. Python AST and targeted whitespace checks only; tests and Argo reconciliation were not run.

## Use the Argo CD Helm OCI namespace URL while retaining the ECR chart repository 2026-12-09

- Corrected the Kyverno Application and credential refresher to use Argo CD's Helm OCI form: registry namespace in `repoURL`/Secret `url`, with `chart: kyverno` appended by Argo CD. The artifact remains in ECR repository `quantumshield/kyverno`, preserving publisher and IAM paths. Updated the fixture, source contract, and AWS deployment guide. Official Argo CD docs confirm the namespace-plus-chart form; Python AST and whitespace checks only, tests, Terraform, ECR, Argo CD and Kubernetes were not run.

## Align AWS Argo bootstrap with Kyverno chart ECR repository 2026-12-09

- The AWS guide built the chart repository URL as `.../quantumshield`, but Terraform, the publisher, and the Argo credential refresher use the separate Helm chart repository `quantumshield/kyverno`. Corrected the guide and added a source-contract assertion for the bootstrap URL. Python AST and whitespace checks only; contract tests, ECR, Terraform, Argo CD and Kubernetes bootstrap were not run.

## Discover all GitHub workflows in CI coverage contracts 2026-12-09

- Replaced the hard-coded ten-workflow list in the security contract with discovery of every `.yaml`/`.yml` workflow file, requiring each path in the actionlint command and each name in the pipeline spec. Adding a workflow now fails the contract until both coverage and documentation are updated. Python AST and whitespace checks only; security tests and actionlint remain unrun.

## Enforce immutable GitHub Action references in source contracts 2026-12-09

- Added a repository-wide source-contract test requiring every external step action and reusable workflow reference in the current GitHub workflows to use a full 40-character commit SHA, while allowing local actions. A source scan showed the current workflow references are SHA-pinned; Python AST and whitespace checks only, security tests and actionlint were not run.

## Align Kyverno ECR credential refresher repository path 2026-12-09

- The refreshed Argo CD repository Secret used `.../quantumshield`, while Terraform and the chart publisher use the dedicated ECR repository `quantumshield/kyverno`. Updated the refresher's exact URL check and its unit fixture to the real repository path, pinned the source contract to that path, and documented the exact repository in the AWS GitOps spec. Python AST/source and whitespace checks only; pytest, Terraform, ECR, Argo CD and Kubernetes behavior remain unverified.

## Make mocked EKS plan fixture satisfy add-on validations 2026-12-09

- Replaced impossible placeholder add-on versions in the `cluster_defaults` mock fixture with compatible Kubernetes 1.35 versions; the previous EBS CSI `v1.0.0` violated the module's `>=1.58.0` validation before its plan assertion could run. Added a source contract for the fixture values. Python AST/whitespace only; Terraform test/plan and AWS were not run.

## Restrict unauthenticated MCP health checks to GET 2026-12-09

- Limited the MCP bearer-auth bypass to `GET /healthz` and added a regression for unauthenticated `POST /healthz`; extended the repository source contract and MCP spec. Static Python AST/whitespace review only; pytest and MCP runtime were not run under the active execution boundary.

## Pin the local CNI Helm client 2026-12-09

- Pinned local bootstrap and the disposable CNI CI job to Helm v4.3.3, failing closed on a different local version. Updated the Windows guide to verify the official archive SHA-256 and the CNI workflow to install the same version through SHA-pinned setup-helm. Also corrected the bootstrap fixture's PowerShell regex literals. Source/AST and whitespace checks only; CNI CI, Helm install/render and cluster probes were not run.

## Lock EKS bootstrap add-on contract 2026-12-09

- Extended the mocked EKS plan fixture to assert managed bootstrap add-ons are disabled and the pinned kube-proxy version is selected, alongside the node-group dependency source contract. Python AST and whitespace checks only; Terraform tests/plans and AWS provisioning were not run under the active execution boundary.

## Install kube-proxy before EKS worker registration 2026-12-09

- Added the managed `kube-proxy` add-on to the EKS node-group dependency set, alongside VPC CNI, so services have their proxy add-on installed before workers begin joining. Extended the existing source contract assertion. Terraform plans/tests and AWS provisioning were not run under the active execution boundary.

## Recover probe Pod identity after an ambiguous create response 2026-12-09

- `probe-quarantine.ps1` now polls the generated source Pod by exact name for up to ten seconds when `kubectl create` returns an ambiguous/non-JSON result, and validates its namespace/name/UID plus ownership labels before returning it to the caller. This lets the existing UID/resourceVersion-scoped `finally` cleanup run after a lost create response. Added a recovery self-test fixture. PowerShell AST/source inspection only; probe fixtures and Kubernetes were not run.

## Add bounded YAML lint coverage 2026-12-09

- Added a relaxed yamllint configuration that enforces indentation, duplicate-key rejection, final newline and trailing-space checks without imposing repo-wide line-length/document-start style. Wired the validator to lint GitHub workflows, Argo CD, Helm, Istio, Kubernetes manifests, Kustomize, release, Skaffold, Cloud Build and both Terraform roots; the source-contract fixture checks both the invocation and selected rules. Static review only; the validator and yamllint were not run.

## Render the Helm chart in offline validation 2026-12-09

- Added `helm template` for the Online Boutique chart to `validate-all-local.ps1`, with NetworkPolicy generation enabled, and added a source-contract assertion so the offline acceptance inventory cannot silently omit the chart. The validator will report `BLOCKED` if Helm is unavailable. Static review only; validator fixture and Helm rendering were not run under the active execution boundary.

## Verify and scan the Argo CD bootstrap image 2026-12-09

- Added a dedicated immutable, scan-on-push Argo CD ECR repository and included it in the exact worker image-pull ARN set. Publisher now preflights Docker Buildx, verifies the v3.6.4 keyless Cosign workflow identity, extracts the signed manifest digest, selects linux/amd64, copies with Docker Buildx imagetools, compares the ECR digest, and includes it in the 22-image exact-digest scan gate; ExistingTag repeats source-signature and digest checks. Updated Terraform fixtures, source contracts, and the AWS handover. Sources: [official Argo CD artifact verification docs](https://argo-cd.readthedocs.io/en/stable/operator-manual/signed-release-assets/) and [Docker Buildx imagetools docs](https://docs.docker.com/reference/cli/docker/buildx/imagetools/create/). Static review only; tests, publisher, Terraform, ECR, Helm, EKS and AWS remain unrun.

## Use the scanned Redis release in Argo bootstrap 2026-12-09

- Removed the separate mutable Redis pull/push from the AWS guide. Bootstrap now reuses the publisher's pinned Redis image at the same immutable `qs-*` tag, with the publisher's exact-digest ECR scan gate, and passes that tag to Helm. Added a source contract assertion. Static review only; no tests, image publication, Helm, EKS or AWS calls were run.

## Verify Argo CD bootstrap chart package 2026-12-09

- AWS bootstrap now downloads chart `argo-cd` 10.20.4 to a unique temporary directory, checks the package SHA-256 from the official Argo Helm index, and installs the local verified archive instead of resolving the repository chart directly during install. Added a guide contract assertion. The digest was cross-checked against the official `argoproj/argo-helm` index; static source review only, no Helm download or EKS install was run.

## Pin Cosign bundle signing and local cluster tool versions 2026-12-09

- Updated both QuantumShield workflows to the SHA-pinned Cosign installer v4.1.4 and Cosign v3.1.6; PR evidence now uses a Sigstore bundle and still includes a tamper-verification control. The signed statement contains only public package/digest/hash metadata and is uploaded to Rekor by default, which is documented as a permanent public record. A statement regression now locks the top-level, subject, digest and predicate fields to this bounded schema. Local bootstrap now fails closed unless kind v0.33.0 and Cosign v3.1.6 are installed; the on-prem guide includes pinned WinGet commands. Updated source-contract assertions and pipeline spec. Static source/AST review only; tests, workflow, local cluster and Rekor behavior remain unverified.

## Remove static GCP release credentials 2026-12-09

- The manual upstream release workflow now requires a complete Google Workload Identity Federation provider/service-account pair and has no JSON service-account-key fallback. Updated the workflow contract regression and operator note; validated the change by source inspection only. The security contract test and GitHub Actions run remain unexecuted under the active execution boundary.

## Recheck AWS IAM and offline acceptance inventory 2026-12-09

- Re-read both AWS Terraform layers, the EKS IAM/security-group contract tests, the AWS operator handover, local CNI probes, and `validate-all-local.ps1`. S3/KMS evidence-prefix scope, project ECR scope, regional EKS add-on pulls, and CNI probe safeguards match the current specs; no source fix was justified. Dynamic Terraform/Kustomize/test/cluster/AWS gates remain unverified under the active execution boundary.

## Ban direct cloud CLI and deploy commands in PR workflows 2026-12-09

- The PR workflow contract now rejects AWS, GCP, and Azure CLI invocations, Helm install/upgrade, and Terraform apply/destroy in addition to cloud-auth actions and Kubernetes apply/delete. Existing workflows remain read-only; this prevents a future PR workflow edit from relying only on token permissions as its safety boundary. Python AST/source inspection only; security contract tests and GitHub Actions remain unrun.

## Protect SQLite files before first open 2026-12-09

- Incident DB and LangGraph checkpoint paths are now created/opened with POSIX `O_NOFOLLOW` and mode `0600` before SQLite initialization; missing parents, non-regular files, symlinks, and hard links fail startup, and WAL/SHM files are resecured afterward. Added regressions for private creation, missing parents, and symlink rejection; updated the AI storage spec and on-prem guide. Python AST/source review only; pytest and POSIX SQLite/LangGraph runtime remain unrun.

## Pin evidence signatures with an overlapping ML-DSA keyring 2026-12-09

- Forensics signing and verification now require the active key to be present in the bounded public-only ring; each verification rereads the ring so removing a key revokes it even in an old Pod during rollout. Added a helper to export the active public key and preserve prior keys for overlap; Kustomize requires the ring Secret entry, and local/AWS docs describe rotation and revocation. Added keyring and pre-snapshot revocation regressions. Python AST/YAML/source review only; pytest, Kustomize rendering, and live rotation/revocation remain unrun.

## Keep the evidence signer stable per process 2026-12-09

- Forensics MCP caches its ML-DSA signer for the process lifetime so a projected Secret update cannot switch signing keys between capture and verification requests. Added a focused regression. Public-key overlap/revocation was implemented in the following keyring task. Python AST/source review only; pytest and MCP/Kubernetes runtime remain unrun.

## Confirm AI service dependency lock offline 2026-12-09

- `uv lock --check --offline --project src/ai-agent-orchestrator` passed with the repository-local cache; no dependency download or lock update occurred. The default user cache was inaccessible to this process, so local validation must point `UV_CACHE_DIR` to the repository cache or report `BLOCKED`.

## Wait for positive CNI probe listeners 2026-12-09

- Positive TCP controls now wait for the destination's wildcard listener, avoiding a race with the smoke server reopening after its previous accepted connection. Extended the CNI source contract. PowerShell/Python AST and source-order checks only; CNI self-tests, Cilium traffic, and the contract suite remain unrun.

## Reject ambiguous cryptography SBOM versions 2026-12-09

- The PR CBOM now reports `cryptography` as unknown if CycloneDX components are malformed or contain conflicting/missing versions, rather than selecting the first record. Added a regression for conflicting versions. Python AST/source review only; the security contract suite and CI image pipeline remain unrun.

## Scope AWS strict-mode environment update 2026-12-09

- The strict-mode setup now changes `NETWORK_POLICY_ENFORCING_MODE` only in the `aws-node` container, leaving the NetworkPolicy agent container untouched. Updated the setup source contract. PowerShell AST/source review only; fixtures and EKS behavior remain unrun.

## Fail closed on local containment patch errors 2026-12-09

- Containment now uses the shared Kubernetes transport classifier when a JSON Patch raises: timeouts, connections, retryable API statuses and recognized urllib3 failures remain `APPLY_OUTCOME_UNKNOWN`; local permission/missing-file errors fail permanently instead of encouraging retries. Added regression cases. Python AST/source review only; pytest and live MCP/API failure injection remain unrun.

## Keep temporary ECR registry credentials out of user config 2026-12-09

- The AWS publisher now redirects Docker and Helm registry auth files to a unique temporary config root with owner-only Unix mode or a Windows ACL for the current user, restores the caller's environment, and removes that root in `finally` on success or failure. Added publisher source-contract assertions. Abrupt process termination may leave the temporary directory. PowerShell AST/source review only; publisher and AWS/ECR flows remain unrun.

## Distinguish Docker permission errors in offline validation 2026-12-09

- The local validator now reports daemon access denial separately from an unavailable Docker Engine instead of dropping stderr; no image build is attempted in either case. Added a validator source-contract assertion. PowerShell AST/source review only; the aggregate validator and Docker build remain unrun.

## Record the remaining Kyverno chart source egress dependency 2026-12-09

- The AWS handover now distinguishes the seven ECR-mirrored Kyverno controller images from the still-public Helm chart source. It prevents claiming empty worker HTTPS egress or switching self-managed Argo CD to private ECR OCI without renewable IAM-based registry authentication. Documentation/source inspection only; Argo/EKS runtime and repository authentication were not exercised.

## Surface decision transport failures as retryable HTTP 503 2026-12-09

- Approval decisions now return 503 for retryable transport errors after preserving the saved approval and marking workflow execution failed, so the operator can retry the same decision. Added a timeout API regression test that asserts the saved binding remains intact and updated the MCP contract. Python AST parse and whitespace checks only; pytest and containment MCP failure injection were not run under the active execution boundary.

## Return retryable release transport failures as HTTP 503 2026-12-09

- Release route now uses the shared transport classifier to return 503 for retryable MCP/Kubernetes failures, preserving other unexpected failures as 502. Added a timeout regression test. Python AST parse and `git diff --check` only; pytest and live MCP/Kubernetes release were not run under the active execution boundary.

## Mirror verified Kyverno chart images into AWS ECR 2026-12-09

- Added seven immutable/scanned Kyverno ECR repos, exact EKS image-pull ARNs, ArgoCD registry-prefix and pinned readiness-hook tags, and publisher Cosign verification/pull-by-verified-digest with immutable version-tag reuse checks. The publisher records verified upstream digests and compares exact ECR manifest digests when reusing Kyverno version tags. Updated Terraform fixtures, source contracts, and AWS operator guidance from 14 to 21 repositories. Static source and syntax checks only; PowerShell publisher, Terraform mock plans, Argo rendering and AWS pulls remain unrun under the active execution boundary.

## Do not retry local Kubernetes client OS errors 2026-12-09

- The Kubernetes MCP adapter no longer wraps every `OSError` as retryable transport, so local permission and missing-file failures fail immediately while timeouts, connections, retryable API statuses, and recognized urllib3 transport errors remain retryable. Added lookup regression cases for `PermissionError` and `FileNotFoundError`. Python AST/source review only; pytest and Kubernetes/MCP runtime were not run under the active execution boundary.

## Retry only LangGraph transport failures 2026-12-09

- The LangGraph retry classifier no longer treats every `OSError` as transient transport; local permission and missing-file errors fail immediately while timeout, connection and recognized HTTP transport exceptions remain retryable. Added negative fixtures. Python AST/source review only; pytest and MCP runtime were not run under the active execution boundary.

## Redact named private keys and seeds before LLM boundary 2026-12-09

- Extended the common credential-field masker to cover `private_key`, `evidence_seed`, and `signing_seed`, including opaque non-PEM values. Added regression fixtures and aligned the AI/MCP privacy contract and T2.3 task. Python AST/source review only; pytest and Presidio runtime were not run under the active execution boundary.

## Validate evidence metadata before immutable storage 2026-12-09

- `capture_and_sign` now normalizes and validates manifest item metadata before calling the WORM adapter, preventing malformed metadata from leaving an unreferenced immutable archive. Enum fields reject unhashable JSON values with schema errors. Added regressions for both conditions. Python AST/source review only; pytest and live WORM backends were not run under the active execution boundary.

## Recover ambiguous CNI probe Pod creation 2026-12-09

- If the Kubernetes API persisted the disposable source Pod but `kubectl create` lost its response, the probe now re-reads that generated Pod name, checks namespace/UID/ownership, and continues through the existing UID-scoped cleanup. Added a source-contract regression. Tests and local CNI traffic remain unrun under the active execution boundary.

## Add opt-in AWS Cloudflare Tunnel path and private ECR mirror 2026-12-09

- Added a protected immutable scan-on-push ECR mirror for cloudflared, expanded the exact EKS image-read contract to 14 repos, and taught the publisher to mirror and scan the pinned multi-architecture image. Added an AWS-specific Kustomize path with the tunnel deployment and zero-digest placeholder; Terraform keeps worker egress disabled by default and only enables UDP/7844 to the 20 exact global Cloudflare Tunnel IPv4 endpoints by explicit opt-in. Added static source contracts, Terraform mock-plan cases, CI render/scan coverage, GitOps path-switch and token/Access handover notes. The default AWS overlay remains without the tunnel. Python AST/YAML and Terraform formatting only; no tests, Kustomize render, Terraform test/plan, ECR publish/scan or AWS deployment were run under the current execution boundary.

## Add opt-in post-quantum Cloudflare Tunnel for on-prem 2026-12-09

- Added a separate on-prem overlay with a digest-pinned cloudflared connector requiring QUIC and post-quantum key agreement, token from an external Kubernetes Secret, health readiness, non-root/no-ServiceAccount-token hardening, DNS plus Cloudflare UDP/7844 egress allowlist, and connector-only frontend ingress. Added source contracts and CI rendering, plus setup and Access-policy guidance. AWS and the default local overlay stay private. Python/YAML and source review only; contract tests, Kustomize rendering, Cloudflare connectivity and cluster/CNI probes were not run under the current execution boundary.

## Include monitoring in AWS ECR, overlay, and GitOps path 2026-12-09

- Added protected immutable scan-on-push ECR repositories for Grafana and Prometheus, exposed both URLs and ARNs in Terraform outputs, expanded exact worker pull IAM validation from 11 to 13 repositories, and extended the publisher to mirror amd64 images from pinned upstream digests and scan them with the rest of the release. AWS Kustomize now includes monitoring with ECR digest placeholders, default-deny namespace policies, and the external Grafana auth Secret documented for Argo handover. Updated Terraform/Kustomize/source contract coverage and AWS/on-prem docs. Static source review only; Terraform tests/plan, publisher execution, image pulls/scans, Kustomize render and EKS/Argo sync were not run.

## Persist the verified forensics metric and dashboard panel 2026-12-09

- Added `quantumshield_forensics_signed_total` from the SQLite count of incidents with evidence admitted by the verified-evidence repository boundary; a partial index keeps repeated metrics scrapes bounded to evidence rows. Added API/repository regression cases, Prometheus allowlist coverage, and a Grafana signature-count panel; updated the data contract. Python AST/source and dashboard JSON parsing only; pytest and Prometheus/Grafana runtime were not run.

## Add local Prometheus and Quantum Readiness dashboard 2026-12-09

- Replaced the orphaned Prometheus Operator `ScrapeConfig` with a local-only monitoring overlay: digest-pinned Prometheus/Grafana, bounded ephemeral retention/storage, metric allowlist, namespace default-deny policies, and provisioned readiness/incident panels. Extended local secret generation with a unique Grafana password, guide instructions, aggregate Kustomize assertions, and CI's offline source-contract entry. AWS remains intentionally excluded until ECR mirroring and GitOps integration are implemented. YAML/JSON/source checks only; no Kustomize render, tests, image pull, cluster deployment, or dashboard runtime was performed.

## Redact named AWS secret credentials before LLM boundary 2026-12-09

- Privacy masking now detects AWS secret access keys and session tokens in common environment and SDK key/value forms, in both the deterministic fallback and custom Presidio recognizers. Added regression coverage and clarified the privacy spec/T2.3 contract. Python AST and diff checks only; privacy tests and provider-bound runtime remain unrun under the active execution boundary.

## Use configured AWS evidence retention end to end 2026-12-09

- The persistent Terraform output now exposes `retention_days`; EKS validates and accepts that foundation field, the AWS overlay passes it to forensics-mcp, and deployment docs identify the placeholder. The service validates 1â€“36500 days and signs evidence for the configured horizon. S3 writes now rely on bucket default COMPLIANCE retention instead of overriding it with the former one-day object setting; exact-version read-back still verifies retention, and a retry can extend a short existing lock. Added fake-S3, service, Terraform mock-plan and AWS overlay contract coverage. Static source review only; pytest, Terraform plan/tests, Kustomize render, S3 and IRSA were not run under the active execution boundary.

## Validate private operator security group input 2026-12-09

- Terraform now accepts only valid legacy/current AWS security group ID shapes for the optional private operator API rule; added a negative mock-plan case and source contract. Python AST/whitespace only; Terraform fmt, validate, tests and AWS APIs were not run under the current execution boundary.

## Require explicit evidence-store mode 2026-12-09

- Removed the implicit in-memory WORM fallback: `forensics-mcp` now requires `QS_WORM_MODE=memory|s3` at startup. The on-prem manifest explicitly chooses `memory`; AWS continues to override it with `s3`. Added missing-mode and explicit-memory regressions plus manifest/source contracts. Python AST and YAML parsing only; tests, service startup and S3/IRSA runtime were not run.

## Guard AWS CNI strict-mode rollout 2026-12-09

- Replaced direct `kubectl set env` instructions with a wrapper that reuses the account/region/context and policy preflight, applies strict mode only after preflight passes, waits for the aws-node rollout, and runs the full verifier. Added source-order and guide-usage contract to CI and the offline validator. PowerShell AST/static inspection only; no AWS identity, kubeconfig, API, mutation, or rollout command was run.

## Return retryable status for live isolation verification transport failures 2026-12-09

- The operator isolation-verification API now maps retryable Kubernetes/MCP transport failures to sanitized HTTP 503 while keeping incident state `APPLIED_UNVERIFIED`; deterministic report/state mismatches remain HTTP 409. Added API regression and updated the DFIR contract. Python AST/source review only; API tests and live Kubernetes failure injection were not run.

## Bind local orchestrator state to a kind worker PV 2026-12-09

- The local aggregate overlay includes a Retain `local` PV pinned to `quantumshield-worker`; bootstrap creates its mode-0700, UID/GID-10001 directory after cluster creation and before Cilium installation, and the orchestrator PVC binds to its explicit storage class. The manifest contract ties the node pin to the kind cluster config. Added a local-only acceptance script that checks binding/permissions, restarts the single orchestrator, verifies a private marker survives, and cleans it up; CI source contract parses the embedded Python commands. AWS remains on EBS gp3. YAML/Python/PowerShell AST review only; Kustomize render, fixtures, cluster scheduling, PVC binding, and persistence check were not run.

## Preserve transient S3 failures across forensics MCP 2026-12-09

- The forensics MCP now converts S3 throttling, request timeout, HTTP 429/5xx, and known botocore connection timeouts to the shared retryable MCP status for both capture and receipt verification. Access denied, configuration, and malformed receipt errors remain fail-closed; raw AWS response details are hidden. Added capture and verification regressions and updated the interface spec. Python AST/whitespace only; tests and S3/IRSA calls were not run.

## Protect orchestrator SQLite state files 2026-12-09

- The orchestrator container now starts with `umask 077` so new SQLite WAL and LangGraph checkpoints use owner-only permissions. A shared helper applies mode `0600` to existing POSIX incident/checkpoint databases and journals at startup. Added file-mode regressions and updated the deployment contract/spec. Python AST/source only; tests, Kustomize assertions, and runtime file permissions were not checked.

## Keep EKS control-plane log retention bounded 2026-12-09

- Added an offline Terraform plan assertion that the persistent EKS control-plane log group keeps its stable name and 30-day retention. Terraform tests were not run because provider-plan execution is outside the current verification boundary.

## Reject symlinked local cluster output files 2026-12-09

- Extended the kind bootstrap path guard to inspect the kubeconfig/ownership-marker leaf itself, including dangling reparse-point links, before writing. Added a bootstrap source-contract assertion. PowerShell AST and fixture execution were not run.
- The output-path guard now applies the reparse-point check to existing ancestors even when `Test-Path` treats a dangling link as absent. Bootstrap also creates and verifies the marker parent before cluster creation so a late marker-write error cannot leave CI without its ownership cleanup handle. PowerShell AST/source inspection only; the fixture and Windows link behavior were not executed.
- Bootstrap rejects overlapping kubeconfig and ownership-marker paths before resource creation; otherwise writing the marker could overwrite the kubeconfig or fail after cluster creation. Source contract and PowerShell AST only.

## Restrict temporary PQC private key permissions 2026-12-09

- The local DAST workflow now keeps its temporary TLS private key owner-readable (`0400`) while the public certificate remains readable (`0444`). Added the workflow source contract. YAML parse/AST only; Docker handshake was not run.

## Pin the Nuclei DAST executable checksum 2026-12-09

- The workflow now requires the exact SHA-256 of the Nuclei 3.11.1 Linux amd64 archive after verifying the signed release checksum list. This aligns with the existing security source contract and narrows accepted release assets. YAML/source inspection only; no download or DAST execution.
- The DAST source contract now also requires Nuclei `-vv`, which prints loaded templates and makes the no-findings scan's template-ID log check meaningful.

## Bind uploaded PR evidence artifact to the image digest 2026-12-09

- Extended the QuantumShield CI contract to distinguish the always-on scan reports artifact from the digest-named evidence artifact, require `evidence/` as its upload path, and require it to follow successful attestation. Python AST only; contract tests and GitHub Actions were not run.

## Keep Terraform CI cloud-read-only 2026-12-09

- The Terraform workflow source contract now rejects AWS credential setup, secrets references, and apply/destroy commands while retaining backend-disabled init and mocked plan tests. Python AST only; contract tests and CI were not run.

## Isolate operator rate limits from Falco webhook bursts 2026-12-09

- Split rate accounting between authenticated event intake and operator replay/decision/release/verification. A flood of valid Falco alerts can no longer consume the operator action window. Added API regression and interface documentation. Python AST/source review only; API tests were not run.

## Preserve Kubernetes provider failure class across MCP 2026-12-09

- Kubernetes API 408/429/5xx and urllib3 transport failures now become `RetryableMcpError`; read, event/log, and EndpointSlice callers sanitize response details. The MCP boundary emits a typed retryable status and the orchestrator maps it back to `ConnectionError`, allowing LangGraph recovery/retry. Authorization, stale target, and other contract failures remain permanent. Added classification, MCP-boundary, and orchestrator regressions; updated the interface spec. Python AST/whitespace only; tests and live Kubernetes API failures were not exercised.

## Idempotent local WORM retries 2026-12-09

- Both WORM adapters now avoid duplicate versions for identical content-addressed retries. S3 uses `If-None-Match: *`; a 412 path reads and verifies the exact current object/KMS key, extends COMPLIANCE retention and returns the same version. Added prefix-scoped `s3:GetObject` to the IRSA policy and a bucket-level `s3:DeleteObject` deny so delete markers cannot expose a locked historical version as absent; policy contract asserts this. Added the lost-success-response fixture. Terraform fmt-check passes; official S3 docs confirm conditional writes check the current version and return 412 when it exists. Terraform/provider tests and AWS verification remain unrun.

## Atomic evidence and approval persistence 2026-12-09

- Runtime previously committed verified evidence and RCA in separate SQLite transactions; a crash between them could strand an incident at `EVIDENCE_VERIFIED`. Added one repository transaction that records target/evidence/RCA and transitions directly to `NEEDS_APPROVAL` (or `WORKFLOW_FAILED` when RCA is absent). Updated the runtime fake and added repository regression. Python AST/whitespace only; tests and restart integration were not run.

## Preserve recovery after forensics transport failure 2026-12-09

- Forensics now rethrows recognized transport failures so LangGraph retains the unfinished checkpoint. The API leaves the durable incident `NEW` for a later startup drain or deduplicated webhook instead of terminalizing it as `WORKFLOW_FAILED`; deterministic evidence/contract failures remain terminal. Startup pages in `(created_at, id)` order and attempts each incident once, so a flaky older item cannot starve newer incidents or trigger repeated capture in one pass. Added graph, API, and pagination regressions and documented the recovery boundary. Python AST and whitespace checks only; pytest and live WORM/MCP recovery were not run.

## AI/MCP fault handling review 2026-12-09

- Decision replay now uses the saved server expiry when the logical approval fields match, even when a retry repeats the original request or omits `expires_at`; approval TTL is not renewed. Kubernetes patch timeouts/5xx cross the MCP boundary as `APPLY_OUTCOME_UNKNOWN`, become a resumable transport error, and allow an explicit operator retry without replaying the human interrupt. The containment MCP remains idempotent against live UID/state.
- Startup drains durable `NEW` incidents and repeated deduplicated webhooks can recover them; a per-process claim prevents duplicate concurrent processing. LangGraph checkpoint recovery reuses a pending approval state without recollecting evidence. Deployment remains single Uvicorn worker.
- Forensics verifies the signed manifest before reading the referenced WORM object. Trivy MCP requires the report hash to be a JSON string, preventing a 64-digit integer from passing textual validation. Updated the EndpointSlice test's expected diagnostic to match the implementation.
- Added regressions for original/missing-expiry replay, lost containment response followed by operator retry, invalid signature avoiding storage access, numeric Trivy digest rejection, and the EndpointSlice diagnostic. Static source/AST review only; pytest and MCP/Kubernetes runtime were not run.

- Follow-up: containment patch HTTP 429 now returns `APPLY_OUTCOME_UNKNOWN`, matching timeout/5xx handling. A same-approval retry re-reads the exact Pod and either observes the quarantine or safely retries the UID/resourceVersion-preconditioned patch. Added a regression and clarified the interface contract; Python AST/whitespace checks only, pytest and Kubernetes API behavior remain unverified.

## CNI listener positive control 2026-12-09

- The quarantine probe verifies the target socket through its current Pod IP from an ephemeral container in the target network namespace before and after ingress testing. This confirms local listener availability; it is not an external ingress positive control. The live report remains operator attestation and the disposable CNI smoke owns external-path acceptance. Existing cleanup helpers use a fresh source resourceVersion. Python AST/PowerShell AST and source inspection only; no CNI traffic ran.
- Corrected disposable kind/Cilium acceptance to prove the ingress path from the source Pod: a dedicated temporary NetworkPolicy allows sourceâ†”quarantined target, the script proves both directions connect, removes the policy and waits for both directions to fail, restores the policy for positive controls, then removes it and confirms the blocks again. This replaces a target self-IP check that could bypass the CNI ingress path. Added exact-policy and ordering contracts. PowerShell/Python AST and YAML parse only; fixture, Docker, kind/Cilium and packet traffic were not run.

## Manually rerun AWS Terraform static gates 2026-12-09

- Added a no-input `workflow_dispatch` trigger to Terraform validation so operators can rerun both mocked root checks before infrastructure review without cloud credentials. The source contract requires manual, push and pull-request triggers and read-only `contents` permission; the AWS guide documents that it uses no remote state or AWS identity. YAML/source inspection only; CI was not triggered and Terraform commands remain unrun.
- Tightened the EKS mock-plan contract: worker-to-control-plane and peer ingress must remain SG-referenced without CIDRs, with exact protocols/ports; private operator access is limited to TCP/443 from the supplied SG, while optional public access retains private access and only the explicit IPv4 /32 allowlist. Source review only; Terraform tests and AWS API reachability remain unverified.
- Added a negative contract case for public operator `/24` input alongside the world-CIDR rejection, matching the existing `/32` validation rule. Static format/source checks only; mock planning remains unverified.

## Local cluster kubeconfig path guard 2026-12-09

- `setup-local-cluster.ps1` now refuses kubeconfig and ownership-marker paths inside the repository and refuses existing reparse-point ancestors before writing. Added bootstrap source-contract assertions. PowerShell AST/source review only; no kind or Kubernetes command ran.
- Added `workflow_dispatch` to the isolated kind/Cilium CI so maintainers can request the real packet gate without opening a code change; the workflow retains `contents: read`, runner-local kubeconfig and ownership-gated cleanup. YAML/Python AST only; no workflow run was triggered.

## Local secret provisioning 2026-12-09

- Added a Windows-only generator for ten independent local secret files; it refuses existing targets, canonical repository paths and reparse points, validates path-parent replacement permissions, creates the leaf exclusively with its protected ACL, and prints no secret values. Added an in-memory self-check of the production file encoder to the offline validator and QuantumShield CI, and wired generated paths into the on-prem and credential guides. PowerShell AST/YAML parsing and whitespace review only; self-check, Windows ACL behavior and Secret creation were not run. Keep files protected during import; do not make unencrypted backups.

## MCP service authentication 2026-12-09

- Static gates after recent CI/IaC edits: `terraform fmt -check -recursive terraform/aws` passed; all 10 active GitHub workflow YAML files parsed. No tests, providers, Docker, cluster, or cloud calls were run.
- ThÃªm bearer auth per-service cho cáº£ nÄƒm MCP `/mcp`, health-only exemption, giá»›i háº¡n body 64 KiB Ä‘Æ°á»£c giá»¯ nguyÃªn vÃ  client orchestrator gá»­i Ä‘Ãºng credential tá»« Secret; bá»• sung regression cases cÃ¹ng manifest/source contract. Cáº­p nháº­t hÆ°á»›ng dáº«n Secret local, rotation vÃ  MCP spec. Chá»‰ static inspection; tests/runtime/kind vÃ  kiá»ƒm tra live CNI chÆ°a cháº¡y theo execution boundary hiá»‡n táº¡i.
- Orchestrator fail-fast khi startup náº¿u thiáº¿u/sai Ä‘á»‹nh dáº¡ng bearer token MCP, cÃ³ token trÃ¹ng giá»¯a service hoáº·c trÃ¹ng token operator/Falco. Regression tests vÃ  source contract Ä‘Ã£ Ä‘Æ°á»£c thÃªm; chÆ°a cháº¡y suite/runtime theo execution boundary.
- Bá»• sung prerequisite Secret MCP cho AWS Argo handover vÃ  má»Ÿ rá»™ng contract kiá»ƒm tra AWS render giá»¯ Ä‘Ãºng secretKeyRef tá»«ng service. `kubectl kustomize` render thuáº§n tÄ©nh Ä‘áº¡t cho AWS (85 resources) vÃ  local aggregate (83 resources); test suite vÃ  EKS sync chÆ°a cháº¡y.
- Má»Ÿ rá»™ng contract bearer-secret mapping sang hai overlay PQC/Ambient dÃ¹ng chung security-ops; render tÄ©nh trÆ°á»›c Ä‘Ã³ xÃ¡c nháº­n 88/91 resources cÃ¹ng Ä‘á»§ sÃ¡u security deployments. AST/YAML parser chá»‰; fixture vÃ  runtime chÆ°a cháº¡y.
- Cáº­p nháº­t MCP spec ghi startup token validation/uniqueness fail-closed vÃ  khÃ³a wording nÃ y trong security source contract. AST/whitespace checks only; pytest chÆ°a cháº¡y.
- Fail-fast khi MCP bearer trÃ¹ng approval HMAC/evidence seed, hoáº·c operator/Falco credential trÃ¹ng approval key; so sÃ¡nh raw bytes vÃ  biá»ƒu diá»…n hex. Regression/source contracts Ä‘Ã£ thÃªm; AST only, chÆ°a cháº¡y suite hay MCP process.

## Guarded AWS ECR image publishing 2026-12-09

- Added `scripts/publish-aws-ecr-images.ps1` and replaced the duplicated AWS guide build/push commands with it. The operator must pass `-Publish` and the expected 12-digit account ID; before push, the script validates the exact 11 Terraform repository URLs, account/region/repository names, and AWS caller account. It publishes nine deployed Boutique images, the pinned Redis source and the orchestrator, then gates output on completed ECR scans with zero HIGH/CRITICAL findings. A read-only `-ExistingTag` mode resumes a timed-out scan without rebuilding immutable images.
- Added scan-gate self-tests to the offline validator and QuantumShield CI, updated the ECR operator permissions and retry steps. Terraform now applies lifecycle retention to the orchestrator and nine Boutique repositories: five newest `qs-*` images and untagged images older than one day; Redis is excluded because it shares a repository with a fixed upstream tag. PowerShell AST and Terraform `fmt -check` passed; self-tests, Terraform validate/test/plan, AWS state reads, Docker/Skaffold builds, ECR pushes/scans and overlay deployment were not run. Real-account publisher and lifecycle behavior remain unverified.

## Bind CNI Service endpoint to current Pod IP 2026-12-09

- The disposable CNI packet probe now requires the sole ready EndpointSlice address to equal the post-probe revalidated active sibling Pod IP as well as its exact UID. Added self-test fixtures for stale UID, stale IP, and not-ready endpoints, and a source contract. PowerShell AST only; self-test and real Cilium packet traffic remain unrun.
- Extended the same live-address binding to the production isolation verifier and incident probe. The MCP combines EndpointSlice addresses across IPv4/IPv6 slices and requires an exact match with the sibling Pod's current `podIP`/`podIPs`; the incident probe checks its current sibling IP after packet tests. Fixtures cover dual-stack equality and stale endpoint IPs. Static syntax/source checks only; tests and CNI packet traffic remain unrun.
- The disposable CNI probe now waits for the exact live, ready sibling EndpointSlice before testing the Service ClusterIP; it no longer treats the deprecated Endpoints resource as the readiness gate. The final post-traffic EndpointSlice assertion remains in place. Static AST/source checks only; no self-test or CNI traffic run.

## Keep offline Python checks inside the workspace cache 2026-12-09

- The local validator now points `uv` at the orchestrator's project-local `.uv-cache` for its locked offline check and restores the caller's `UV_CACHE_DIR` afterward. This avoids a denied per-user cache path while keeping the check offline and repeatable. Python/PowerShell AST only; the validator and orchestrator tests were not run.

## Enforce EBS CSI minimum for cluster tags 2026-12-09

- Terraform now rejects EBS CSI versions below 1.58.0, matching the documented cluster-scoped volume/snapshot tag requirement. Added a plan fixture for 1.57.9 and a source contract. Terraform `fmt -check` and Python AST passed; Terraform plan/tests and AWS provisioning remain unrun.

## Lock manual release cloud destinations 2026-12-09

- Removed caller-controlled GCP project and Artifact Registry inputs from the privileged manual release workflow. The job and validator now pin the upstream release project/repository; only version remains operator-supplied. Updated release instructions and source-contract regression for rejected alternate projects/repos. YAML structure, Python AST, and whitespace checks only; release workflow, shell validator, and cloud authentication were not run.

## Lint every active workflow 2026-12-09

- Extended the pinned actionlint command in CI and the offline validator to all ten active workflow YAML files, including the GCP release workflow and Helm/Kustomize/Kubevious workflows. Updated the validator/security contracts and corrected the CNI fixture command indentation in the shell block. Static source checks only; actionlint, CI and local validator were not run.

## Serialize duplicate manual releases 2026-12-09

- Added per-version GitHub Actions concurrency to the privileged release workflow so simultaneous dispatches cannot race while creating the same release branch and tag. Both the workflow and manually invoked release script now reject an existing branch/tag before cloud authentication or image builds. Duplicate pending dispatches may be superseded by GitHub's concurrency queue behavior. Added source contracts; YAML parse, source tests, shell syntax, and a live release were not run.

## Bind evidence provenance to the verified store 2026-12-09

- The orchestrator now accepts only `local_mock` or `aws_s3_object_lock` provenance and requires the independently verified receipt to report the same configured store. Added matching/mismatch/unknown provenance regressions and a source contract, preserving the distinction between cryptographic evidence verification and real S3 Object Lock. AST/source review only; pytest and S3 runtime were not run.

## Fail fast on missing signing keys 2026-12-09

- Added one shared approval-key loader with a 32-byte minimum; orchestrator validates it before opening its workflow, containment validates it before serving, and forensics loads the ML-DSA signer before serving. Added startup regressions for absent and short approval keys plus source contracts. Python AST/source review only; pytest, Pod readiness and key rotation were not exercised.

## Guard AWS overlay against local-only Cilium resources 2026-12-09

- Confirmed Cilium control-plane policy belongs to the local aggregate overlay, not the nested AWS resources. Added a rendered AWS overlay assertion so future recursive Kustomize changes cannot introduce a Cilium-only CRD into EKS VPC CNI deployment. Python AST/source review only; Kustomize render test was not run.

## Lint every workflow changed by QuantumShield 2026-12-09

- Added the inherited PR/main Go workflows to the pinned actionlint invocation in CI and the offline validator, and updated validator/security contracts to retain that set. YAML/Python AST/source checks only; actionlint and CI were not run.

## Cover the frontend module in Go CI 2026-12-09

- PR and main/release CI now run `go test ./...` from `src/frontend`, covering its root package plus `money` and `validator`; removed the duplicate validator-only invocation from the PR loop. The security contract now locks that coverage in both workflows. YAML/source review only; tests and GitHub Actions were not run.

## Align local CNI acceptance target across docs 2026-12-09

- README, architecture diagram and the on-prem guide now identify the same pinned kind Kubernetes 1.35.0 + Cilium 1.20.5 target used by the plan and bootstrap script. Other local distributions are not represented as passing this packet-probe gate. Static text/config review only; cluster bootstrap and packet acceptance remain unrun.

## Make the AWS Argo CD bootstrap reproducible 2026-12-09

- Added pinned Argo CD chart/image versions and bootstrap Helm values pointing to private ECR mirrors, then documented the explicit EKS-context install and root Application bootstrap. The guide fails before installation if repository, registry or zero-digest placeholders remain and checks native-command exit codes after Helm/kubectl. The bootstrap Argo policy allows same-namespace ingress and DNS/HTTPS egress; a security contract locks that ingress boundary, while chart NetworkPolicies are disabled to keep the pre-installed policy in control. Static YAML/source review only; tests, Helm rendering, image mirroring/scanning and EKS installation were not run.

## Allow CoreDNS upstream DNS in AWS strict mode 2026-12-09

- Added an AWS-only egress policy for kube-system CoreDNS. Under VPC CNI strict mode, CoreDNS can reach the configured Route 53 Resolver addresses (`10.42.0.2` and `169.254.169.253`) over UDP/TCP 53 and the Kubernetes API Service (`10.96.0.1`) over TCP/443; the latter is required by CoreDNS's Kubernetes service-discovery plugin. The existing forensics policy continues to allow application DNS to CoreDNS. VPC and Service CIDRs are fixed in Terraform; update this policy if either changes. Source/YAML review only; no Kustomize render, tests, cluster probe, or AWS call was run.

## Allow EBS CSI controller AWS calls in strict mode 2026-12-09

- Added a kube-system EBS CSI NetworkPolicy for CoreDNS, Kubernetes API, and only EC2/STS private interface endpoint addresses. Extended the existing endpoint renderer to resolve the EC2 endpoint ENIs from Terraform state and write the policy alongside the forensics S3/STS policy; its self-check covers the exact selector, API route, private endpoint range, and rejects public IPs. The managed controller uses `app=ebs-csi-controller` and calls EC2; without this policy strict mode blocks volume provisioning and mounting. Source/YAML review only; renderer self-tests, Kustomize, Terraform, and EKS acceptance were not run.

## Define the AWS gp3 StorageClass in Git 2026-12-09

- Added the missing `gp3` EBS CSI StorageClass to the AWS overlay. It enforces encryption, uses `WaitForFirstConsumer` for zonal scheduling, and permits expansion, matching the existing PVC patch and AWS handover. Static YAML/source checks only; no Kustomize render or EKS volume provisioning was run.

## Bootstrap Argo CD and Kyverno under strict CNI mode 2026-12-09

- Added ordered namespace and egress manifests for `argocd` and `kyverno` before their Applications. Argo CD can reach same-namespace services, CoreDNS and HTTPS Git/chart sources; Kyverno can reach CoreDNS and the Kubernetes API. The guide applies these manifests before enabling VPC CNI strict mode, and documents that the worker security-group CIDR allowlist still governs Argo HTTPS destinations. Source/YAML review only; no Argo/Kyverno install or EKS policy enforcement was run.
- Kept the `argocd` Namespace outside the root Application's `argocd/apps` directory so deleting or pruning the root app cannot delete its own namespace. The operator creates it from `argocd/bootstrap/argocd-namespace.yaml` before applying the egress policy and installing Argo CD.

## Verify the AWS Network Policy node agent 2026-12-09

- The EKS strict-mode verifier now requires exactly one `aws-eks-nodeagent` container with exactly one `--enable-network-policy=true` argument, in addition to the strict startup mode, active add-on configuration/version and ready DaemonSet. Self-test cases reject a disabled or missing agent; the AWS overlay source contract covers both checks. AWS documents the agent as the node-side policy enforcer; static AST/source checks only, no PowerShell self-test or AWS query executed.

## Fix Endpoint readiness probe argument 2026-12-09

- Removed shell-only quotes from the PowerShell `kubectl wait --for=jsonpath` argument. PowerShell passes embedded quotes literally, so kubectl could reject the expression before CNI Service checks. Updated the security contract to require the actual argument shape; AST/whitespace checks only, no fixture or CNI probe executed.

## Fail closed during AWS Pod startup 2026-12-09

- AWS VPC CNI network policy was enabled, but its documented standard mode allows traffic while a new Pod's policy is being installed. Added the operator handover step to set `NETWORK_POLICY_ENFORCING_MODE=strict` before syncing workloads. A read-only verifier matches the selected kubeconfig endpoint to AWS, checks active add-on version `>=1.21.0`, add-on `enableNetworkPolicy`, strict mode, Ready/available status on all desired nodes, and zero unavailable or misscheduled `aws-node` Pods; self-test fixtures are wired into both the offline validator and CI. The add-on configuration schema does not expose the strict-mode variable, so it is not sent as unsupported Terraform configuration. The guide creates an explicit EKS context alias before mutation. AST/source checks only; PowerShell and AWS runtime remain unverified.

## Enforce short-lived HITL approvals 2026-12-09

- Enforced an absolute five-minute maximum for isolate and release approvals in the shared contract, repository write path, and HMAC signing path; this matches the dashboard/runtime TTL and prevents authenticated callers from persisting year-long approval windows. Added contract, repository, and release-model regression cases; updated the AI/MCP spec. Python tests and runtime checks remain unrun under the active security-audit execution boundary.
- The decision API now assigns new approval expiry using server time and the dashboard no longer depends on browser clock. `WORKFLOW_FAILED` retries retain the original stored expiry. API regressions cover a missing or year-long client timestamp being normalized and a retry retaining expiry; AST/static checks only, pytest remains unrun.

## Keep AWS S3 WORM reachable in us-east-1 2026-12-09

- Configured Botocore's S3 client for regional endpoint resolution so `us-east-1` uses the PrivateLink-compatible regional hostname rather than the legacy global endpoint. Added a client configuration regression. AWS documents that the default is legacy for this region and that S3 interface endpoints reject legacy global endpoints; no AWS calls or tests were run.

## Align AWS overlay contract with rendered endpoint rules 2026-12-09

- AWS overlay contracts now accept DNS-only source policy and renderer-generated S3/STS HTTPS rules, while requiring any endpoint peers to be private IPv4 `/32` addresses on TCP/443. This avoids CI failing after the operator renders real endpoint ENI addresses. AST/static checks only; no Terraform state or AWS endpoint query was used.

## Make CNI probe cleanup cross-platform and current 2026-12-09

- CNI workflow and shared UID cleanup helper now pass `WindowStyle=Hidden` only on Windows, so Linux PowerShell can start the loopback kubectl proxy. The quarantine probe now verifies the target listener before and after the negative ingress probe and re-reads the source Pod by exact UID to obtain a current resourceVersion before cleanup. Static source contracts were added; PowerShell/CNI execution remains unrun.

## Run QuantumShield gates after main merges 2026-12-09

- Security, local CNI packet, and PQC handshake workflows now run on relevant pushes to `main` as well as their PR/manual events. Push jobs retain read-only permissions and do not deploy or request cloud identity. Added trigger contracts. Static checks only; GitHub Actions remain unrun.

## Remove checkout token persistence from CI workflows 2026-12-09

- Non-release workflows now disable checkout credential persistence; the main test job has no Git write step and only needs read access. The source contract enforces this across all workflow checkouts, except the explicit release builder. Static checks only; workflow execution remains unrun.

## Bind AWS forensics SDK region to Terraform foundation 2026-12-09

- Replaced the AWS overlay's hard-coded `AWS_REGION` with an explicit foundation-region placeholder and documented the exact Terraform output to use. Added an AWS overlay contract assertion. Static checks only; Kustomize/AWS runtime remain unverified.

## Bind probe reports to the pinned packet image 2026-12-09

- The isolation report schema now accepts only the BusyBox digest used by the local packet probe; previously any 64-character hex value could be recorded as provenance. Updated report fixtures, added an unpinned-image rejection regression, and documented the contract. Static checks only; pytest and CNI packet acceptance remain unrun.

## Reject unproven verified-release status 2026-12-09

- Removed `RELEASED_VERIFIED` from the generic containment status allowlist; release is recorded only by the dedicated flow as `RELEASED_UNVERIFIED` because network restoration has no live probe. Added a repository regression. Static checks only; pytest and live CNI release verification remain unrun.

## Require core AI/MCP/PQC smoke dependencies 2026-12-09

- Removed skip-on-missing gates for core LangGraph, MCP streamable HTTP and ML-DSA dependencies, so the CI suite fails if the lock cannot provide required functionality. The ML-DSA fail-closed case now simulates a missing import while normal signature tests require the real backend. AST/static checks only; pytest remains unrun.

## Bind AWS incidents to EKS cluster identity 2026-12-09

- AWS overlay now supplies the same `QS_CLUSTER_ID` placeholder to the orchestrator and the three Kubernetes MCP services; the handover binds it to Terraform's `cluster_name` output. Static Kustomize render shows all four values, and the rendered-overlay contract checks them. AWS identity/runtime acceptance remains unrun.

## Live Pod state in MCP response 2026-12-09

- Fixed release rejection caused by `k8s-mcp.inspect_pod` reading but not returning the live `network_state` required by `runtime.release`. Added a focused regression and documented that the returned state is bound to the inspected Pod UID. Python AST/static checks only; pytest and local Kubernetes release remain unrun.

## WORM bucket policy contract 2026-12-09

- Terraform plan assertions now lock the evidence bucket's TLS-only denial, exact actions/resources, and the `aws:kms` plus evidence key ARN headers required on object writes. A source contract ties those assertions to the bucket policy. Terraform tests and live S3 acceptance remain unrun.

## EKS IRSA trust contract 2026-12-09

- Terraform plan assertions now bind the three IRSA roles to the exact CNI, EBS CSI and forensics service-account subjects and STS audience, and retain the operator's explicit cluster access policy/scope. Source contracts cover those trust boundaries. Terraform tests and live AWS identity checks remain unrun.

## EKS Kubernetes API service route 2026-12-09

- Fixed the EKS Kubernetes Service CIDR at `10.96.0.0/12`, matching the inherited security-ops API egress rule for `10.96.0.1:443`; without this, EKS could choose a default service CIDR that the policy blocks. Added Terraform plan and AWS overlay contracts plus operator documentation. Terraform formatting passes; AWS Kustomize render has 82 resources and retains the exact API egress rule. Terraform test/validate and live EKS API reachability remain unrun.

## EKS managed add-on image pull scope 2026-12-09

- Fixed the EKS worker role's ECR scope: it still reads only the 11 project repositories and now also has pull-only actions against the selected region's AWS EKS image publisher account, required for managed add-on images. The persistent root exposes a region-specific registry account input/output, defaulting to Singapore; the AWS guide points operators to the official region mapping. Terraform and security contract assertions cover the separate publisher scope. Terraform tests/plan and EKS runtime remain unrun.

## CNI allow-selector invariant 2026-12-09

- Packet-probe egress targets only active payment Pods. Its temporary listener deliberately accepts either payment state so a quarantined target-to-listener probe measures the target's egress policy instead of being denied by the sink's ingress policy. Contracts lock this single probe-sink exception. YAML parse and Kustomize renders pass (43 on-prem, 39 security-ops resources); contract tests and real Cilium packet probes remain unrun.

## Ambient SPIFFE client enrollment 2026-12-09

- The optional Ambient overlay includes the existing security-ops resources and enrolls only the orchestrator Pod, which needs a mesh SPIFFE identity to satisfy the PQC edge AuthorizationPolicy. Other MCPs and the security-ops namespace remain outside Ambient. The contract checks per-Pod enrollment, the matching ServiceAccount/principal, and exact egress. Kustomize rendered 91 resources and the output parsed; Python AST/source YAML parse passed. The contract test and live HBONE/SPIFFE verification remain unrun.

## UID-preconditioned local cleanup 2026-12-09

- Replaced reset-demo and quarantine-probe cleanup that used `kubectl delete` with unsupported `--preconditions` flags. Both now send Kubernetes DeleteOptions through a loopback-only `kubectl proxy`, restricted to the exact resource path, with UID and resourceVersion preconditions; replacement resources are preserved. Added contract assertions and a pure DeleteOptions fixture. PowerShell parser, Python AST and whitespace checks pass; fixture execution and live local-cluster cleanup remain unrun.

## Local DAST and PQC acceptance gate 2026-12-09

- Added a read-only GitHub Actions workflow that validates a pinned Nuclei template, scans only its ephemeral loopback NGINX endpoint, verifies TLS 1.3 `X25519MLKEM768` negotiation, and requires a classical-only handshake refusal. Nuclei 3.11.1 and its checksum file are pinned by SHA-256; the generated certificate/key are temporary and the container/image are cleaned on exit.
- Fixed the contract-test boundary so CNI workflow/manifest assertions run against the CNI workflow and DAST assertions run against the DAST workflow. Static AST/YAML checks only; actionlint, workflow execution, Docker build, Nuclei scan, and live handshake remain unrun.

## CNI smoke ownership cleanup 2026-12-08

- CNI packet smoke now uses a per-run namespace, atomically creates it and records the returned UID. Cleanup sends Kubernetes `DeleteOptions` with that UID precondition through a loopback-only `kubectl proxy`, then waits for deletion; a replaced namespace cannot be removed. Added a contract assertion for namespace ownership and precondition cleanup. PowerShell/Python AST parsing passes; live CNI and script fixtures remain unrun.
- kubectl stderr is now captured separately in the packet smoke helper, so warnings cannot corrupt `-o json` stdout before namespace/pod/service parsing; failures retain both stderr and stdout context. A security contract checks stream separation. PowerShell/Python AST parsing only; execution and packet probes remain unrun.

## Python dependency lock 2026-12-08

- Resolved the orchestrator dependency conflict: Presidio Anonymizer 2.2.366 requires `cryptography <51`, so the project now pins 50.0.2, which retains the required ML-DSA API. Generated `uv.lock` with hashes for the full Python 3.14 dependency graph and verified `uv lock --check --offline`. CI now uses the lock (`uv run --locked`) and matching uv 0.11.13; security contract checks lock/project/CI alignment. Tests and image build remain unrun.
- Runtime image installs the hash-pinned `requirements.lock` exported from `uv.lock`; CI re-exports and compares the dependency body before tests. This closes the container's prior transitive dependency drift. Contract and image build remain unrun.
- Updated the image-evidence fixture to report the locked `cryptography` version, preventing the CBOM contract example from drifting back to the incompatible package version.

## Strict JSON numeric values 2026-12-08

- HTTP JSON parsing now rejects Python's non-standard `NaN`/`Infinity` constants and valid-looking exponents that overflow to non-finite floats. Webhook, approval, and probe-report routes return client errors consistently; regression cases cover all three ingress paths. AST/static checks only; pytest remains unrun under the active repository-execution boundary.

## Local onboarding order 2026-12-08

- The on-prem guide now creates `security-ops` before the optional CBOM ConfigMap, so first-time cluster setup follows the documented command order. Added a contract assertion for namespace-before-ConfigMap ordering; test suite remains unrun.

## AWS admission-policy delivery 2026-12-08

- Added manual Argo CD Applications for the Kyverno 3.10.0 chart (Kyverno 1.20.0) and the QuantumShield ValidatingPolicies, with sync waves before AWS workloads. Updated AWS handover to require controller/CRD readiness, then policy sync, then workload sync; no automated sync was enabled. Added an Argo ordering contract. Static YAML/AST checks only; Helm/Argo runtime remains unverified.
- Corrected the AWS handover repository replacement list to include the new policy Application's repository placeholder; the Argo contract now checks that operator step.

## Terraform formatting 2026-12-08

- Re-ran `terraform fmt -check -recursive terraform/aws`; it found `02-ephemeral-eks/main.tf` out of format despite an older pass note. Applied `terraform fmt -recursive terraform/aws` and the read-only check now passes. No Terraform validate, plan, provider, or AWS operation was run.

## Isolation verification race 2026-12-08

- Kubernetes MCP now rereads the exact quarantined Pod after checking the EndpointSlice and healthy sibling, binding the final read to the first resourceVersion. Added a regression case for reopening quarantine during verification. Python AST and whitespace checks pass; pytest and live CNI verification remain unrun.

## Falco forwarder wiring 2026-12-08

- Added a dedicated token-authenticated `/webhook/falcosidekick` route while keeping `/webhook/falco` body-HMAC verification unchanged. The orchestrator reads `QS_FALCO_FORWARDER_TOKEN`; the local chart values mount a separate Kubernetes Secret file into Falcosidekick and send runtime events to the API.
- Added pinned local Falco/Falcosidekick Helm values and canary instructions. Python AST and YAML parsing pass. Pytest, Helm rendering/install, supported-kernel driver startup, and a real Falco-to-API event remain unverified; the Docker Desktop Linux engine currently returns Access denied.

## Falco credential separation 2026-12-08

- Orchestrator startup now rejects forwarder tokens shorter than 32 random bytes encoded as hex, malformed hex, or reuse of the Falco HMAC secret. Added configuration regression cases; Python AST parsing passes, but pytest was not run under the source-execution sandbox restriction.

## Falco sensor image digest 2026-12-08

- Pinned Falco 0.45.2, driver-loader 0.45.2, falcoctl 0.14.3, Falcosidekick 3.0.0-beta.1-slim, and the curl Helm-test image to verified multi-architecture OCI index digests; contract assertions cover all five images. Helm rendering/install and CNI runtime checks remain unverified.
- Corrected the Falcosidekick v3 core key from legacy `runtime` to `runtime_defaults`, matching the versioned upstream schema; contract now asserts the supported key. Static YAML/AST checks only; Helm render and live event delivery remain unverified.
- Verified the v3 webhook output contract against its versioned docs: events are posted as direct JSON, endpoint is a separate path, and secret headers read from mounted files. Updated the on-prem guide to explain these config boundaries; no runtime claim added.

## AWS contract test entrypoint 2026-12-08

- Connected the existing private AWS service-endpoint contract to the AWS overlay script entrypoint used by both local validation and CI; the test body already checked Terraform endpoint and security-group assertions but had not been invoked. Static AST/whitespace checks only; the AWS contract script and Terraform tests were not run.

## Strict HTTP JSON encoding 2026-12-08

- Falco/replay webhooks and operator decision/report routes now decode request bytes as strict UTF-8 before JSON parsing. Added a regression case for UTF-16 JSON so alternate encodings fail with a client error. Python AST and whitespace checks pass; pytest remains unrun under the active restriction.

## CNI CI diagnostics 2026-12-08

- The disposable Cilium packet workflow now prints bounded node/Pod, NetworkPolicy/EndpointSlice, event, and Cilium-agent diagnostics on probe failure before its ownership-checked cleanup. Security contract assertions preserve diagnostic-before-cleanup ordering. YAML/Python AST checks pass; hosted workflow and real packet probes remain unrun.

## CI action integrity 2026-12-08

- All external Actions in the repository workflows now use immutable 40-character commit references, including the inherited microservice/manifests workflows and the manually triggered upstream release builder. The security contract rejects mutable tags. Release SHAs were checked against their upstream release commits. Python AST parsing passed; workflow tests/actionlint/CI were not run.
- Manual release inputs now pass a shared validator before cloud authentication and again in the release script. Registry hosts are restricted to Artifact Registry, project IDs must match, and versions use a strict release format; a subprocess regression test covers malformed/external inputs. YAML and Python AST checks pass; behavior tests and the Bash syntax parser could not run locally because the installed Bash launcher is denied by the Windows environment.
- The credentialed manual release job is now restricted to `refs/heads/main`, with a contract assertion and operator documentation, preventing alternate-branch workflow code from receiving write/OIDC permissions.

## Terraform EKS input guard 2026-12-08

- Root EKS rejects malformed VPC/subnet identifiers, duplicate or non-pair subnet input, invalid evidence bucket ARNs, and KMS key ARNs from a different region. Negative Terraform plan cases and a security contract assertion were added. `terraform fmt -check` and Python AST parsing pass; `terraform test/validate/plan` and AWS calls remain unrun.

## Tiáº¿n Ä‘á»™ kiá»ƒm soÃ¡t HITL 2026-12-08

- Approval vÃ  containment trong SQLite nay dÃ¹ng compare-and-set theo status Ä‘á»ƒ ngÄƒn request Ä‘á»“ng thá»i ghi Ä‘Ã¨ káº¿t quáº£; retry cÃ¹ng approve/reject idempotent. ÄÃ£ thÃªm concurrent regression tests cho quyáº¿t Ä‘á»‹nh cáº¡nh tranh/trÃ¹ng vÃ  containment; chÆ°a cháº¡y pytest.
- `IncidentWorkflow.decide` tuáº§n tá»± hÃ³a resume báº±ng `asyncio.Lock`, Ä‘á»ƒ request retry Ä‘á»c checkpoint sau láº§n resume Ä‘áº§u thay vÃ¬ gá»i láº¡i graph. ThÃªm regression test cho hai request Ä‘á»“ng thá»i; báº£o Ä‘áº£m nÃ y theo má»™t process/worker, phÃ¹ há»£p Deployment hiá»‡n táº¡i má»™t replica vÃ  Uvicorn máº·c Ä‘á»‹nh má»™t worker; chÆ°a cháº¡y pytest.
- API operator/runtime tráº£ tráº¡ng thÃ¡i Ä‘Ã£ lÆ°u `APPROVED`/`REJECTED` khi workflow táº¯t; workflow Ä‘ang cháº¡y cÃ³ thá»ƒ tráº£ tráº¡ng thÃ¡i containment cuá»‘i. Retry trÃ¹ng giá»¯ nguyÃªn tráº¡ng thÃ¡i mÃ  khÃ´ng resume graph láº§n hai. ThÃªm API/repository/runtime regression cases vÃ  cáº­p nháº­t interface spec. Python AST parse Ä‘áº¡t; pytest chÆ°a cháº¡y.

## Tiáº¿n Ä‘á»™ webhook trust boundary 2026-12-08

- Incident dedup giá» phÃ¢n biá»‡t `falco`, `synthetic_replay` vÃ  `local_canary`, trÃ¡nh replay gá»™p/mask event runtime cÃ¹ng rule/Pod trong cá»­a sá»• 60 giÃ¢y. Startup migration SQLite v2 re-key cÃ¡c row hiá»‡n há»¯u; thÃªm tests cho cross-provenance vÃ  nÃ¢ng DB v1. Python AST parse Ä‘áº¡t; pytest chÆ°a cháº¡y.

## Tiáº¿n Ä‘á»™ cÃ´ láº­p CNI CI 2026-12-08

- Cleanup cá»§a CNI workflow chá»‰ xÃ³a kind cluster khi setup script Ä‘Ã£ ghi marker sau `kind create cluster` thÃ nh cÃ´ng, vá»›i context vÃ  `run_id/attempt` cá»§a workflow hiá»‡n táº¡i; preflight tá»« chá»‘i marker cÃ³ sáºµn. ThÃªm PowerShell/Python contract assertions; chÆ°a cháº¡y workflow hoáº·c packet probes.

## Tiáº¿n Ä‘á»™ build reproducibility 2026-12-08

- Sá»­a thá»© tá»± Terraform EKS: vÃ¬ cluster táº¯t bootstrap add-ons, managed node group giá» phá»¥ thuá»™c VPC CNI add-on; static contract khÃ³a dependency nÃ y trÆ°á»›c khi nodes bootstrap. ChÆ°a cháº¡y `terraform test/validate/plan`.
- KhÃ³a contract SG EKS: worker/PrivateLink endpoint chá»‰ dÃ¹ng standalone ingress/egress rules, outbound giá»¯ Ä‘Ãºng cÃ¡c rule giá»›i háº¡n; assertion ngÄƒn thÃªm inline allow-all. XÃ¡c nháº­n default egress behavior theo provider docs; Terraform plan chÆ°a cháº¡y.
- Má»Ÿ rá»™ng CNI packet smoke CI Ä‘á»ƒ probe Service ClusterIP sau quarantine, chá» legacy Endpoint Ä‘Ãºng UID khá»e rá»“i kiá»ƒm tra láº¡i EndpointSlice. YAML/Python AST, PowerShell AST vÃ  whitespace parse tÄ©nh Ä‘áº¡t; chÆ°a cháº¡y workflow hoáº·c gá»­i packet tháº­t.
- Thá»­ táº¡o `uv.lock` online báº±ng cache trong workspace; registry PyPI bá»‹ tá»« chá»‘i káº¿t ná»‘i (`tcp connect error 10061`), vÃ¬ váº­y khÃ´ng cÃ³ lock má»›i. CI hiá»‡n chá»‰ ghim direct dependencies; transitive versions vÃ  offline pytest cÃ²n chÆ°a reproducible.
- Äá»“ng bá»™ builder image cá»§a `frontend`, `checkoutservice`, `productcatalogservice`, vÃ  `shippingservice` lÃªn Go 1.27.1 theo toolchain trong `go.mod`, pin manifest Ä‘a kiáº¿n trÃºc tá»« Docker Official Image. ChÆ°a build image vÃ¬ Docker Engine chÆ°a truy cáº­p Ä‘Æ°á»£c.
- ThÃªm `src/ai-agent-orchestrator/.dockerignore` Ä‘á»ƒ loáº¡i tests/cache/venv vÃ  file secret/key/signature/database khá»i build context; giá»¯ láº¡i `pyproject.toml` vÃ  package `qshield` cáº§n cho Dockerfile. ChÆ°a build image vÃ¬ Docker Engine chÆ°a truy cáº­p Ä‘Æ°á»£c.
- CBOM CI inventory tÃ­nh `verified_score`, `coverage`, vÃ  `runtime_coverage` tá»« weighted entries; thiáº¿u component giáº£m coverage, cÃ²n static source reference khÃ´ng nháº­n runtime credit. Regression assertions Ä‘Ã£ thÃªm; security tests chÆ°a cháº¡y trong mÃ´i trÆ°á»ng nÃ y.
- Ná»‘i optional CBOM ConfigMap read-only vÃ o `/metrics`: parser giá»›i háº¡n 64 KiB, strict schema/state/weight validation; score dÃ¹ng verified fraction, coverage dÃ¹ng inventory evidence, runtime coverage dÃ¹ng trá»ng sá»‘ entry runtime-verified; sai/thiáº¿u file tráº£ unavailable vÃ  0. Prometheus allowlist chá»‰ giá»¯ cÃ¡c aggregate má»›i vÃ  giá»¯ nhÃ£n `result` cáº§n cho incident counters; exporter khÃ´ng xÃ¡c minh chá»¯ kÃ½ nÃªn metric chá»‰ mang tÃ­nh thÃ´ng tin. ThÃªm API/YAML assertions, chÆ°a cháº¡y test hoáº·c render.
- AWS EKS scaffold thÃªm PrivateLink cho EC2, ECR API/Docker, EKS, S3 vÃ  STS; worker egress tá»›i endpoints Æ°u tiÃªn private routes. Giá»¯ general HTTPS egress vÃ¬ Argo CD repository/bootstrap sources chÆ°a Ä‘Æ°á»£c mirror hoáº·c Ä‘Æ°a qua private endpoints. Bá» egress TCP/UDP 7844 vÃ¬ AWS overlay hiá»‡n khÃ´ng cÃ³ cloudflared. AWS workload images cáº§n mirror vÃ o ECR theo digest trÆ°á»›c deploy. Terraform fmt-check pass; plan/static assertions Ä‘Ã£ thÃªm; chÆ°a cháº¡y `terraform test/validate/plan` hay AWS.
- ThÃªm 11 ECR repositories immutable, scan-on-push vÃ  prevent-destroy: 9 Boutique image Ä‘ang deploy, Redis vÃ  AI orchestrator; AWS Kustomize overlay cÃ³ digest placeholders cho Ä‘á»§ 11. Terraform foundation test khÃ³a chÃ­nh xÃ¡c 10 tÃªn Boutique/Redis repository vÃ  output khÃ³a tá»•ng 11 ARN; AWS guide ghi build/push 9 artifact Boutique cÃ¹ng Redis mirror vÃ  AI orchestrator riÃªng. ChÆ°a build/push/scan image, render Kustomize hay gá»i AWS; placeholder pháº£i thay báº±ng repository/digest tháº­t trÆ°á»›c sync.

## Tiáº¿n Ä‘á»™ kiá»ƒm chá»©ng bá»• sung 2026-12-08

- CI kÃ½ evidence báº±ng ephemeral key nay xÃ³a private key vÃ  password env trong shell `EXIT` trap, ká»ƒ cáº£ khi verify fail; contract assertion báº£o Ä‘áº£m key khÃ´ng náº±m trong artifact. YAML/Python AST tÄ©nh Ä‘áº¡t; workflow chÆ°a cháº¡y.
- Semgrep vÃ  Trivy source/Kustomize/Terraform/image scans nay xuáº¥t SARIF vÃ o artifact ngáº¯n háº¡n; report upload cháº¡y cáº£ khi security gate fail vÃ  chá»‰ chá»©a report Ä‘Ã£ sinh tá»›i stage dá»«ng. Gitleaks output váº«n chá»‰ á»Ÿ log Ä‘á»ƒ trÃ¡nh Ä‘Ã³ng gÃ³i vá»‹ trÃ­/chuá»—i secret. Spec mÃ´ táº£ Ä‘Ãºng 8 stage thá»±c táº¿ vÃ  giá»›i háº¡n PR; YAML/Python AST Ä‘áº¡t; actionlint/workflow chÆ°a cháº¡y, `bash -n` khÃ´ng khá»Ÿi Ä‘á»™ng Ä‘Æ°á»£c do Windows `E_ACCESSDENIED`.
- Thu háº¹p quyá»n k8s-mcp: `inspect_pod` chá»‰ láº¥y metadata, image ID vÃ  exact-UID double-read; khÃ´ng cÃ²n gá»i events/log API. Forensics-mcp giá»¯ quyá»n `pods/log` vÃ  `events:list`; k8s-mcp chá»‰ cÃ³ `pods:get` vÃ  `endpointslices:list`. ÄÃ£ cáº­p nháº­t manifest/contract/test/spec; AST/YAML static only, suite chÆ°a cháº¡y.
- ÄÃ³ng race trÆ°á»›c khi ghi `ISOLATED_VERIFIED`: API nay yÃªu cáº§u live read-only check tá»« k8s-mcp, Ä‘á»‘i chiáº¿u UID/resourceVersion hiá»‡n táº¡i, xÃ¡c minh Pod váº«n quarantined, EndpointSlice khÃ´ng cÃ²n chá»n target vÃ  sibling váº«n Ready/active; RBAC `endpointslices:list` chá»‰ cáº¥p cho k8s-mcp. Giá»›i háº¡n táº§n suáº¥t report dÃ¹ng ingress limiter hiá»‡n cÃ³. ThÃªm regression tests cho Pod má»Ÿ láº¡i, Service endpoint, MCP unavailable vÃ  rate limit. Chá»‰ Python AST/static review; test suite vÃ  CNI runtime chÆ°a cháº¡y.

- Completed the local image handoff instructions: the on-prem overlay needs both the locally rebuilt frontend and the shared AI Agent/MCP image because the frontend tag is rewritten and service images use local loading. Added exact Docker build contexts, kind image load command and failure checks. Current check: Docker CLI exists but Docker Engine returns access denied for `dockerDesktopLinuxEngine`, and `kind` is absent from PATH; build/load were not run.
- Added a local-only CiliumNetworkPolicy for the Kubernetes API because the control plane is represented by Cilium's `kube-apiserver` entity; the existing standard NetworkPolicy fallback remains in the shared security-ops bundle and the AWS overlay does not include the Cilium CRD object. Added static assertions for selector, ports, and local/AWS inclusion. YAML/render/runtime checks were not run.
- Tightened LangGraph evidence intake to reject unknown receipt/manifest/target/signature fields and validate item descriptors before checkpointing; added regression assertions and updated DFIR spec. Python AST/whitespace checks pass. Pytest was not run under the active security-audit restriction on executing repository-controlled tests outside an isolated sandbox.
- Hardened the real CNI probe so a failed `kubectl exec`, missing result sentinel, or invalid command status cannot be mistaken for a blocked packet; only `nc` exit 1 is accepted as a negative packet result. Added fixture assertions and documented the evidence boundary; PowerShell AST and whitespace checks pass, live CNI still requires the local cluster.
- Bound probe source-Pod cleanup to the exact UID returned by successful `kubectl create -o json`; a name collision no longer causes cleanup to delete an unrelated pod. Cleanup now waits for deletion and its argument builder has synthetic assertions. Script parser/AST check passes; synthetic/live probe was not executed.
- Added the existing Kyverno admission test suite to `validate-all-local.ps1`; it reports `BLOCKED` when the Kyverno CLI is unavailable. PowerShell AST and diff checks pass; the validator and Kyverno suite were not executed.
- Added a CI security-contract assertion for the packet probe's create-result UID, generated-name boundary, UID-precondition deletion, wait behavior and post-cleanup PASS output. The Python test AST parses; suite execution remains restricted.
- Pinned Gitleaks 8.24.2, Trivy 0.61.1, and Semgrep 1.188.0 image indexes by digest, plus actionlint 1.7.7 by the digest used in an upstream Cilium workflow. CI downloads Kyverno CLI v1.20.0 and verifies both the official release checksum manifest and Linux binary archive. Workflow execution and test suite remain unverified.
- Updated the Semgrep scanner image from 1.120.0 to the current upstream 1.188.0 release; the Docker Hub publisher marks tags immutable. Semgrep/CI execution and workflow contract checks were not run.
- Extended the Go Semgrep crypto rules and fixtures to reject both literal and assigned `InsecureSkipVerify=true` while accepting `false`; documented the CI gate. Semgrep fixture execution remains pending in CI.
- Mounted an immutable, read-only non-credential honey-secret marker into the real `paymentservice` workdir and added a Falco syscall rule keyed to its Pod label/path; retained the standalone synthetic canary and added render/rule assertions. Manifest/Falco tests and live event delivery have not been run.
- Tightened the EKS mock-provider plan assertions for exact worker peer egress, TCP/443-only public and PrivateLink egress, and worker-only TCP/443 ingress on endpoint security groups. Terraform plan tests were not run.
- Migrated admission controls from legacy `ClusterPolicy` to Kyverno CEL `ValidatingPolicy`, retained default-deny lookup using a mocked resource context, and moved the owner-blocked signature template to `ImageValidatingPolicy`. Added CLI fixtures for allowed ArgoCD NetworkPolicy changes, rejected untrusted authors, and rejection of selectors that can include quarantined Pods. CI and its contract now use Kyverno CLI 1.20.0. Eighteen YAML files and the Python contract AST parse; policy tests and cluster admission were not run.
- Retried `uv lock --offline` with a cache directory under the permitted temporary root to avoid the denied global cache path. Resolution still fails because `boto3==1.44.20` is absent from offline cache; no lock file or package was created/installed.
- Connected successful CNI packet-probe output to an authenticated, loopback-only operator report endpoint. The API validates a closed report schema, freshness, approved incident/Pod UID binding, distinct source/sibling UIDs, persists the attestation, and only then promotes `APPLIED_UNVERIFIED` to `ISOLATED_VERIFIED`; repeat submissions are idempotent. Added API/repository/PowerShell fixture assertions and updated the on-prem guide/spec. Python and PowerShell AST/static contracts pass; runtime probe and test suite remain unverified.
- Strengthened the `security-ops` manifest contract to verify the already-present ingress allowance for the active paymentservice positive control to reach only the packet-probe Pod on TCP 15005. Python AST parses; manifest test execution remains restricted.
- Restricted the CNI probe image to the repository-pinned BusyBox 1.38.0 digest already used by the Boutique base, while allowing a registry mirror with the same digest. Updated the on-prem command and added self-check cases for the trusted digest, mirror, and rejected digest. PowerShell AST parses; probe self-test and live CNI run were not executed.
- Corrected the packet probe listener to use BusyBox `nc -l -p` and an exec readiness check for the listening TCP socket. The single-accept source listener is now tested for blocked target egress before the active sibling positive ingress control consumes it. Added self-checks for the listener manifest and check order; PowerShell AST parses, but no self-test or live CNI run was executed.
- Extended the AWS Terraform plan assertions to lock the evidence bucket's KMS algorithm/key and bucket-key-off invariant, plus the forensics role's exact KMS context/`ViaService` conditions and private S3/STS interface endpoints. Terraform formatting/tests were not run under the current execution restriction.
- Required Amazon VPC CNI 1.21.0 or newer in the EKS Terraform input because current AWS documentation requires that minimum for NetworkPolicy support; added a plan-test rejection case for 1.20.9 and documented the operator's remaining EKS/region compatibility selection. Terraform tests/formatting were not run.
- Hardened the S3 Object Lock adapter against `VersionId="null"`: put, read, and retention verification now reject a mutable null version; added a fake-S3 regression case. Python AST/whitespace checks remain pending; tests were not run under the active execution restriction.
- Preserved the created probe Pod UID before validating admission-mutated ownership labels, so a rejected Pod can still be removed by UID precondition in `finally`; added a synthetic assertion for this path. PowerShell AST/whitespace checks pending; live Kubernetes probe not run.

- ÄÃ£ ná»‘i forensics MCP vá»›i AWS S3 Object Lock adapter tÃ¹y chá»n: key theo SHA-256, ghi/read chÃ­nh xÃ¡c version, COMPLIANCE retention, SSE-KMS vÃ  checksum; boto3 dÃ¹ng AWS credential chain/IRSA, khÃ´ng fallback sang memory khi mode S3 lá»—i. AWS overlay cÃ³ placeholder IRSA/bucket/KMS vÃ  policy egress riÃªng. Unit/static tests qua; chÆ°a cháº¡y báº±ng tÃ i khoáº£n AWS tháº­t.
- Review tÃ¬m tháº¥y thiáº¿u DNS egress cho forensics khi namespace default-deny; test RED xÃ¡c nháº­n, Ä‘Ã£ thÃªm UDP/TCP 53 chá»‰ tá»›i CoreDNS rá»“i GREEN. HTTPS máº·c Ä‘á»‹nh Ä‘Ã³ng; renderer láº¥y S3/STS endpoint ENI tá»« Terraform/AWS CLI vÃ  chá»‰ má»Ÿ tá»›i private IP /32. Renderer fixture kiá»ƒm tra YAML vÃ  tá»« chá»‘i IP public.
- GKE staging deploy/cleanup workflow files were removed; remaining pull-request checkout steps disable persisted Git credentials. Security contract assertions enforce removed workflows, read-only permissions, and no privileged triggers; test execution is pending an isolated sandbox.
- `scripts/validate-all-local.ps1` vÃ  fixture Ä‘Ã£ cháº¡y: 16 PASS, 0 FAIL, 1 SKIP, 8 BLOCKED. Go tests BLOCKED vÃ¬ local Go 1.26.10 tháº¥p hÆ¡n toolchain 1.27.1 trong `src/frontend/go.mod`; actionlint, Terraform provider cache, Docker Engine, CNI packets, live PQC handshake vÃ  Ambient HBONE chÆ°a sáºµn sÃ ng.
- Replay/reset fixture vÃ  test API opt-in qua. Synthetic replay chá»‰ báº­t khi `QS_ALLOW_SYNTHETIC_REPLAY=true`; máº·c Ä‘á»‹nh vÃ  giÃ¡ trá»‹ sai Ä‘á»u giá»¯ route táº¯t. ChÆ°a gá»i endpoint local cÃ³ service tháº­t.
- Láº§n cháº¡y suite báº±ng Python há»‡ thá»‘ng sau thay Ä‘á»•i replay: 45 passed, 8 skipped; cÃ¡c skip hiá»‡n táº¡i gá»“m LangGraph, ML-DSA vÃ  MCP SDK v2 khÃ´ng cÃ³ trong runtime nÃ y.
- Bá»• sung HITL cases cho reject, approval háº¿t háº¡n vÃ  má»Ÿ láº¡i SQLite checkpoint sau khi restart graph; bá» `importorskip` cho LangGraph vÃ¬ Ä‘Ã¢y lÃ  dependency cá»‘t lÃµi Ä‘á»ƒ validator phÃ¢n loáº¡i thiáº¿u package thÃ nh BLOCKED thay vÃ¬ PASS vá»›i skip. Báº­t `LANGGRAPH_STRICT_MSGPACK=true` trong deployment vÃ  assertion cá»§a cáº£ hai overlay. Runtime hiá»‡n khÃ´ng cÃ³ LangGraph. `uv.lock` váº«n chÆ°a táº¡o Ä‘Æ°á»£c: cache bá»‹ cháº·n quyá»n vÃ  offline cache khÃ´ng cÃ³ `boto3==1.44.20`.

## Tráº¡ng thÃ¡i triá»ƒn khai Ä‘áº¿n 2026-12-08

- ThÃªm cluster bootstrap local tÃ¡i láº­p: kind Kubernetes 1.35.0 theo image digest, kindnet táº¯t, Cilium 1.20.5 cÃ i báº±ng chart OCI pin version; kubeconfig riÃªng, tá»« chá»‘i cluster/config trÃ¹ng tÃªn vÃ  khÃ´ng cÃ³ Ä‘Æ°á»ng xÃ³a. ThÃªm fixture vÃ o validator vÃ  hÆ°á»›ng dáº«n on-prem. PowerShell AST parse pass; fixture chÆ°a cháº¡y. `kind` chÆ°a cÃ³ trong PATH; `docker info` xÃ¡c nháº­n daemon tá»« chá»‘i quyá»n `dockerDesktopLinuxEngine`, nÃªn cluster/CNI/packet probe chÆ°a cháº¡y.
- QuantumShield PR workflow Ä‘Ã£ ghim cáº£ 5 GitHub Actions vÃ o commit SHA Ä‘áº§y Ä‘á»§, kÃ¨m release tag vÃ  assertion trong security contract tests. SHA Ä‘Æ°á»£c láº¥y tá»« release/tag chÃ­nh thá»©c; test suite/actionlint/workflow chÆ°a cháº¡y.
- API review bá»• sung giá»›i háº¡n 1 MiB trÆ°á»›c khi tÃ­ch lÅ©y chunk cho webhook vÃ  quyáº¿t Ä‘á»‹nh HITL; JSON/UTF-8 lá»—i tráº£ `400`. ÄÃ£ thÃªm regression cases oversize/malformed/invalid UTF-8 vÃ  cáº­p nháº­t contract. AST parse pass; pytest cá»‘ Ã½ chÆ°a cháº¡y vÃ¬ mÃ´i trÆ°á»ng chÆ°a Ä‘Ã¡p á»©ng sandbox thá»±c thi target theo security-audit.
- Cáº­p nháº­t probe CNI sau láº§n cháº¡y suite gáº§n nháº¥t: ephemeral container Ä‘Æ°á»£c patch qua subresource vá»›i JSON Patch precondition UID/resourceVersion; má»i `exec` xÃ¡c minh UID trÆ°á»›c vÃ  sau; PASS cuá»‘i xÃ¡c minh láº¡i quarantined UID, EndpointSlice vÃ  sibling UID. Chá»‰ rÃ  soÃ¡t tÄ©nh trong láº§n cáº­p nháº­t nÃ y; fixture probe cáº§n cháº¡y láº¡i trong sandbox cÃ´ láº­p trÆ°á»›c khi cháº¥p nháº­n.
- Dashboard review: bá» Ä‘á»‹nh nghÄ©a HTML tiáº¿ng Viá»‡t trÃ¹ng láº·p bá»‹ ghi Ä‘Ã¨, dÃ¹ng báº£n tiáº¿ng Viá»‡t cÃ³ nÃºt duyá»‡t/tá»« chá»‘i vÃ  assertion locale; chá»‰ parse AST trong láº§n sá»­a nÃ y, API tests chÆ°a cháº¡y láº¡i.
- Sau containment, LangGraph gá»i GitHub MCP mock Ä‘á»ƒ láº¥y PR preview gáº¯n incident; receipt Ä‘Æ°á»£c lÆ°u idempotent trong SQLite vÃ  hiá»ƒn thá»‹ á»Ÿ dashboard. CÃ³ migration cho SQLite hiá»‡n há»¯u vÃ  chá»‰ lÆ°u allowlist preview Ä‘Ã£ giá»›i háº¡n Ä‘á»™ dÃ i. Unit assertions Ä‘Ã£ thÃªm; chÆ°a cháº¡y test do sandbox cÃ´ láº­p chÆ°a sáºµn.
- Investigation gá»i k8s-mcp theo exact Pod UID, láº¥y image digest tá»« API rá»“i gá»i trivy-mcp theo tá»«ng digest duy nháº¥t; report/identity mismatch hoáº·c container thiáº¿u digest sáº½ cháº·n RCA/approval. ThÃªm fixtures cho same-name UID khÃ¡c vÃ  digest report lá»‡ch; chá»‰ kiá»ƒm tra AST tÄ©nh, MCP/runtime tests chÆ°a cháº¡y.
- Trivy MCP chuyá»ƒn sang file summary 16 KiB: renderer xÃ¡c thá»±c RepoDigest, táº¡o SHA-256 nguá»“n vÃ  loáº¡i mÃ´ táº£ finding khá»i ConfigMap. Guide bootstrap hiá»‡n apply overlay trÆ°á»›c Ä‘á»ƒ láº¥y imageID payment, sau Ä‘Ã³ táº¡o ConfigMap summary; chÆ°a cháº¡y Kustomize/Trivy.
- CI image stage dÃ¹ng OCI archive nháº¥t quÃ¡n tá»« Buildx Ä‘áº¿n Trivy; manifest digest Ä‘Æ°á»£c trÃ­ch tá»« `index.json` trong archive vÃ  Ä‘á»‘i chiáº¿u blob trÆ°á»›c scan. Contract assertion Ä‘Ã£ thÃªm; chÆ°a cháº¡y workflow hoáº·c test fixture.

- **Láº§n cháº¡y gáº§n nháº¥t trÆ°á»›c cÃ¡c cáº­p nháº­t dashboard/GitHub/Trivy chÆ°a rerun:** 48 orchestrator tests qua; 4 test bá»‹ skip (3 LangGraph tests do dependency chÆ°a cÃ³ á»Ÿ Python hiá»‡n táº¡i; 1 test backend-absence vÃ¬ ML-DSA cÃ³ sáºµn). Suite dÃ¹ng Python 3.14.0, MCP 2.3.0 vÃ  cryptography 50.0.2.
- **PASS offline trÆ°á»›c cáº­p nháº­t probe UID má»›i:** Kustomize overlay/namespace/RBAC/NetworkPolicy assertions, local-context guard fixtures, quarantine-probe self-tests, Python compile vÃ  `terraform fmt -check`.
- **BLOCKED reproducibility at that checkpoint:** `uv.lock` chÆ°a táº¡o Ä‘Æ°á»£c vÃ¬ cache thiáº¿u package exact; CI hiá»‡n resolve direct pins nhÆ°ng chÆ°a khÃ³a toÃ n bá»™ transitive dependencies. ChÆ°a build Docker image. LangGraph/SQLite chÃ­nh xÃ¡c chÆ°a xÃ¡c minh á»Ÿ local runtime.
- **RESOLVED 2026-12-09:** `uv.lock` and `requirements.lock` now pin the complete Python dependency graph; `uv lock --check --offline --project src/ai-agent-orchestrator` resolves 129 packages and passes with the project-local cache. Docker image and target LangGraph/SQLite runtime remain unverified.
- **NOT RUN:** cluster/CNI packets, Falco kernel runtime, browser E2E, `terraform validate/test/plan`, AWS calls. Docker daemon khÃ´ng truy cáº­p Ä‘Æ°á»£c vÃ  context hiá»‡n táº¡i lÃ  GKE; khÃ´ng dÃ¹ng cÃ¡c context Ä‘Ã³ cho mutation. The inherited GCP release workflow is removed; its upstream helper files are marked legacy and excluded from QuantumShield Actions.
- **Chá»‰ `APPLIED_UNVERIFIED`:** API graph khÃ´ng kháº³ng Ä‘á»‹nh isolation khi chÆ°a cÃ³ probe CNI; script probe tháº­t cáº§n local cluster, image digest cÃ³ `nc`, vÃ  quyá»n táº¡o/xÃ³a probe Pod + ephemeral containers.

Má»—i hÃ ng lÃ  má»™t deliverable cÃ³ ranh giá»›i kiá»ƒm tra. Lá»‡nh chá»‰ cháº¡y vá»›i dependency Ä‘Ã£ cÃ³ sáºµn, khÃ´ng tá»± táº£i package, khÃ´ng gá»i cloud. `kubectl`/Helm chá»‰ render hoáº·c cháº¡y sau bÆ°á»›c guard context local.

| ID | File chÃ­nh xÃ¡c | Depends on | Ná»™i dung | RÃ ng buá»™c báº£o máº­t | Validation offline | DoD |
|---|---|---|---|---|---|---|
| T1.1 | `scripts/check-local-context.ps1` | â€” | Báº¯t buá»™c nháº­n `-Context`; xÃ¡c minh tÃªn allowlist local, server HTTPS loopback vÃ  credential mechanism trÆ°á»›c má»i lá»‡nh ghi. | Tá»« chá»‘i endpoint cloud cÃ¹ng kubeconfig exec/auth-provider/token/tokenFile/basic auth; khÃ´ng Ä‘á»c current-context lÃ m Ä‘Ã­ch; khÃ´ng ghi config kube. | Pester náº¿u cÃ³; kiá»ƒm PowerShell AST; gá»i fixture context khÃ´ng network. | Local context há»£p lá»‡ Ä‘Æ°á»£c in; cloud/credential-plugin/thiáº¿u context exit nonzero trÆ°á»›c lá»‡nh ghi. |
| T1.2 | `kustomize/overlays/onprem/kustomization.yaml`, `scripts/build-local-images.ps1`, `kustomize/overlays/onprem/test_overlay.py` | â€” | Patch namespace/profile Boutique, bá» loadgenerator/adservice; giá»¯ luá»“ng checkout vÃ  build chÃ­n service app tá»« source, khÃ´ng pull first-party image tá»« Google Artifact Registry. | KhÃ´ng patch trá»±c tiáº¿p base; app images dÃ¹ng tag local + `imagePullPolicy: Never`; script chá»‰ load vÃ o context kind allowlist, khÃ´ng push; Redis bÃªn thá»© ba váº«n ghim digest. | `kubectl kustomize kustomize/overlays/onprem`; overlay source contract; PowerShell AST | Local render/source contracts pass. Three earlier Go images had partial build/load smoke evidence. Current guarded builder verifies all ten Dockerfile/context pairs and exact pinned bases before build; the live preflight stopped safely because seven pinned dotnet/Go/Distroless/Alpine/Python bases are absent from the Docker cache. No pull/build/load occurred in this checkpoint. Full ten-image build/load and runtime remain incomplete. |
| T1.3 | `kustomize/overlays/onprem/paymentservice-replicas.yaml` | T1.2 | Äáº·t replicas=2 cho payment Deployment. | Selector Deployment báº¥t biáº¿n vÃ  khÃ´ng chá»©a quarantine state. | `kubectl kustomize ...` + test YAML selector. | Hai Pod cÃ¹ng owner Ä‘Æ°á»£c sinh sau khi cluster cháº¡y. |
| T1.4 | `kustomize/overlays/onprem/network-policies.yaml` | T1.2 | Namespace-scoped policy `default-deny`, allow tá»‘i thiá»ƒu, quarantine selector deny semantics báº±ng isolation selectors. | Táº¥t cáº£ allow policy loáº¡i quarantine; khÃ´ng `{}` allow-all. | Kustomize render + test selector policy. | Má»i ingress/egress allow cÃ³ peer/port rÃµ vÃ  Pod quarantine khÃ´ng match allow selector. |
| T1.5 | `kustomize/overlays/onprem/service-selectors.yaml` | T1.2 | Patch Service payment selectors Ä‘á»ƒ chá»‰ chá»n Pod `network-state=active`. | KhÃ´ng Ä‘á»•i selector Deployment; khÃ´ng cho Service chá»n quarantined Pod. | Kustomize render + assertion trÃªn selector. | EndpointSlice ká»³ vá»ng chá»‰ active UID sau acceptance. |
| T1.6 | `src/frontend/main.go`, `src/frontend/main_test.go` | T1.2 | Cho phÃ©p táº¯t adservice báº±ng cá» cáº¥u hÃ¬nh máº·c Ä‘á»‹nh báº­t; app khÃ´ng má»Ÿ client/RPC khi táº¯t. | KhÃ´ng táº¯t recommendation/checkout; giÃ¡ trá»‹ env chá»‰ parse bool tÆ°á»ng minh. | `go test ./...` trong `src/frontend` | Test máº·c Ä‘á»‹nh giá»¯ tÆ°Æ¡ng thÃ­ch; test disabled khÃ´ng cáº§n adservice. |
| T2.1 | `src/ai-agent-orchestrator/pyproject.toml`, `src/ai-agent-orchestrator/uv.lock` | â€” | KhÃ³a Python 3.14.7, LangGraph, MCP SDK, SQLite checkpoint, Pydantic, Presidio, cryptography vÃ  pytest. | Exact versions; khÃ´ng secrets; lock cÃ³ hash náº¿u uv cache cho phÃ©p. | `uv lock --check --offline` hoáº·c BLOCKED náº¿u uv/cache thiáº¿u | Install reproducible offline khi wheels cÃ³ trong cache. |
| T2.2 | `src/ai-agent-orchestrator/qshield/contracts.py`, `tests/test_contracts.py` | T2.1 | Typed schema event, target UID, evidence, approval, RCA vÃ  status enum. | Body size, string length, namespace, UUID vÃ  severity Ä‘Æ°á»£c kiá»ƒm trÆ°á»›c trust boundary. | `uv run --offline pytest tests/test_contracts.py` | Valid payload parse; malformed/oversize/unknown fields reject. |
| T2.3 | `src/ai-agent-orchestrator/qshield/privacy.py`, `tests/test_privacy.py` | T2.2 | Redact email, phone, card, AWS access-key ID, named secret-access-key/session-token/private-key/seed values, JWT, bearer token; allowlist RCA fields, delimiter logs untrusted. | Fail-closed: náº¿u engine/redaction lá»—i khÃ´ng gá»i LLM; khÃ´ng log raw source. | `uv run --offline pytest tests/test_privacy.py` | Fixture PII/credentials Ä‘Æ°á»£c mask; oversized vÃ  lá»—i redactor khÃ´ng rÃ² raw input. |
| T2.4 | `src/ai-agent-orchestrator/qshield/evidence.py`, `tests/test_evidence.py` | T2.2 | Canonical JSON, SHA-256 archive, ML-DSA-65 manifest signer/verifier vÃ  adapter WORM local version/retention. | KhÃ´ng lÆ°u private key trong repo/checkpoint; verify bytes/hash/signature/retention trÆ°á»›c VERIFIED; reject signature envelope láº¡ hoáº·c quÃ¡ lá»›n trÆ°á»›c decode. | `uv run --offline pytest tests/test_evidence.py` | Mutated bytes, sai key, háº¿t retention, thiáº¿u signer vÃ  malformed/oversized envelope cÃ³ regression coverage; runtime suite cÃ²n chÆ°a cháº¡y. |
| T2.5 | `src/ai-agent-orchestrator/qshield/graph.py`, `tests/test_graph_hitl.py` | T2.2â€“T2.4 | LangGraph triageâ†’forensicsâ†’investigateâ†’interrupt approvalâ†’remediate; SQLite checkpoint má»™t replica. | LLM khÃ´ng sá»Ÿ há»¯u write tool; checkpoint chá»‰ giá»¯ redacted fields/reference; receipt/manifest allowlist vÃ  item schema Ä‘Æ°á»£c kiá»ƒm tra trÆ°á»›c checkpoint; strict msgpack deserialization; approval bind UID+digest+action+expiry. | `uv run --offline pytest tests/test_graph_hitl.py` | Supplemental current-source suite Ä‘Ã£ PASS 313 tests trong app image harness. Read-only operator API hiá»‡n cho tháº¥y incident `1b7c83de-0dcc-4efe-bd00-76caa00a3c9d` Ä‘áº¡t `ISOLATED_VERIFIED` vá»›i evidence Ä‘Ã£ verify vÃ  approval Ä‘Ã£ ghi; replay lá»—i cÅ© váº«n giá»¯ nguyÃªn `WORKFLOW_FAILED`. KhÃ´ng suy diá»…n thÃ nh live external LLM/provider. Current-source harness run 2026-12-13: all 313 tests passed, network disabled, repository and pytest tools mounted read-only, tmpfs-only scratch, cached image sha256:daac39b7f2c76cbb408ab80f11f7e4d56901baca220c0d5aad0c6b0459b91cda. Pytest 9.0.2 used the available pytest-asyncio 1.4.0; project lock requires 1.3.0, so this supplements but does not replace exact-lock offline validation (still blocked by missing botocore 1.44.20). |
| T2.6 | `src/ai-agent-orchestrator/qshield/api.py`, `qshield/notifications.py`, `tests/test_api.py`, `tests/test_notifications.py` | T2.2â€“T2.5 | Falco body-HMAC/Falcosidekick-token webhook, dedup 60s, incident list/detail, approve/reject, health, metrics, local dashboard and optional approved Slack/Discord notification; LangGraph resumes after operator decision. | Operator, Falco HMAC and Falcosidekick credentials are independent 32-byte-random hex values; bounded body/rate; webhook message is Presidio-redacted and excludes raw evidence; exact provider host/path, HTTPS and no redirects; notification failure does not alter incident state. | `python -m pytest tests/test_api.py tests/test_notifications.py` | API and URL/redaction regressions added; delivery remains best-effort and real provider/runtime checks are not run. |
| T2.7 | `src/ai-agent-orchestrator/qshield/mcp/k8s_server.py`, `kustomize/overlays/security-ops/security-ops.yaml`, `tests/test_k8s_mcp.py` | T1.2,T2.2 | MCP read-only Ä‘á»c Pod metadata/image theo UID vÃ  EndpointSlice; forensics MCP sá»Ÿ há»¯u truy cáº­p events/logs. | k8s-mcp chá»‰ `pods:get`/`endpointslices:list`; forensics má»›i Ä‘á»c logs/events; khÃ´ng Secrets, exec, patch/delete. | `python -m pytest tests/test_k8s_mcp.py`; schema lint YAML | Contract giá»¯ Ä‘Ãºng scope read-only; authenticated live `inspect_pod` + `verify_isolation_target` matched exact quarantined payment UID and sole Ready sibling EndpointSlice. No logs/events, secrets, exec, patch, or delete through k8s-mcp. |
| T2.8 | `src/ai-agent-orchestrator/qshield/mcp/forensics_server.py`, `kustomize/overlays/security-ops/security-ops.yaml`, `tests/test_forensics_mcp.py` | T2.4,T2.7 | MCP thu API evidence, kÃ½, ghi local WORM adapter vÃ  verify receipt. | Log/event cap; no exec distroless; approval chá»‰ khi evidence verified. | `python -m pytest tests/test_forensics_mcp.py` | Live authenticated forensics MCP capture and separate verify call PASS on a disposable pause canary. Receipt contains a real ML-DSA-65 signature and exact UID/archive/version binding; storage provenance is local_mock, not WORM. Receipt `%TEMP%\\qshield-forensics-receipt-97323d35a1db40e0ba30b20a84ac1bd7.json`, SHA-256 `C5E8C6F2ED4DD2533DC877453C93DD859E7968DE58B1BA51883708170960889D`; canary UID `9aa6bc09-618b-4f7a-a425-cb6b3e3cecf5` was removed with UID/RV preconditions. No payment or incident mutation. |
| T2.9 | `src/ai-agent-orchestrator/qshield/mcp/containment_server.py`, `qshield/runtime.py`, `qshield/api.py`, dashboard, `tests/test_containment_mcp.py`, `tests/test_api.py` | T1.4,T1.5,T2.5 | MCP patch tráº¡ng thÃ¡i Ä‘Ãºng Pod `paymentservice` báº±ng JSON Patch test UID/resourceVersion; release riÃªng qua operator API, approval HMAC-bound theo live UID/RV vÃ  evidence. | Chá»‰ patch Pod `paymentservice` trong namespace allowlist; khÃ´ng táº¡o policy, YAML, exec, delete; release chá»‰ tá»« `ISOLATED_VERIFIED`; káº¿t quáº£ `RELEASED_UNVERIFIED`. Packet attestation chá»‰ Ä‘Æ°á»£c táº¡o náº¿u target, sibling vÃ  source giá»¯ nguyÃªn container ID/start time/restart count trong lÃºc probe. | containment/API/runtime tests | Live incident `1b7c83de-0dcc-4efe-bd00-76caa00a3c9d` hiá»‡n `ISOLATED_VERIFIED`; authenticated read-only MCP verifier xÃ¡c nháº­n Ä‘Ãºng target UID quarantined vÃ  EndpointSlice duy nháº¥t thuá»™c active sibling. CNI packet acceptance trÆ°á»›c Ä‘Ã³: 12 checks, 0 mismatch. KhÃ´ng release hoáº·c mutate thÃªm target trong checkpoint nÃ y. |
| T2.10 | `src/ai-agent-orchestrator/qshield/mcp/github_server.py`, `qshield/trivy_report.py`, `qshield/mcp/trivy_server.py`, `tests/test_provider_adapters.py` | T2.2 | Adapter mock táº¡o PR preview; renderer chuyá»ƒn Trivy JSON sang ConfigMap summary giá»›i háº¡n theo digest. | KhÃ´ng token tháº­t, khÃ´ng merge/push; source report khá»›p exact digest; khÃ´ng lÆ°u mÃ´ táº£ CVE trong ConfigMap. | `uv run --offline pytest tests/test_provider_adapters.py` | Mock/local provenance rÃµ; digest mismatch, report lá»›n/khÃ´ng há»£p lá»‡ vÃ  remote mode fail-closed. Authenticated runtime smoke PASS: GitHub returned only `PREVIEW/local_mock`; Trivy MCP returned the configured count-only `local_report` for the exact requested digest. No remote GitHub/Trivy call was made. |
| T2.11 | `src/ai-agent-orchestrator/Dockerfile`, `kustomize/overlays/security-ops/security-ops.yaml` | T2.1â€“T2.10 | Image non-root; orchestrator vÃ  má»—i MCP cháº¡y deployment/service riÃªng trÃªn ports 8080, 8000â€“8004. | ServiceAccount riÃªng; API token chá»‰ cho MCP cáº§n gá»i Kubernetes; read-only FS; secret volume chá»‰ tá»›i workload cáº§n dÃ¹ng. | Hadolint náº¿u cÃ³; `kubectl kustomize kustomize` | Render, Deployment/Service/EndpointSlice health, and all five MCP health/auth boundaries pass. Live read-only k8s/GitHub local_mock/Trivy local_report integration passes. Forensics capture/sign/verify passes on disposable canary. Live negative containment authorization probe passes: signed UID/RV-bound request for a non-payment target is rejected without state change. Successful approved payment-Pod isolation was not repeated; existing incident and target remain unchanged. Hadolint unavailable. |
| T2.12 | `src/ai-agent-orchestrator/qshield/telemetry.py`, `qshield/runtime.py`, `tests/test_telemetry_privacy.py`, `docs/specs/06-ai-agent-observability.md` | T2.6 | HTTP/MCP spans chá»‰ mang route/tool metadata vÃ  lá»—i tá»•ng quÃ¡t; khÃ´ng ghi exception message hoáº·c stack. | `record_exception`/`set_status_on_exception` tá»± Ä‘á»™ng bá»‹ táº¯t; request body/header/query vÃ  MCP arguments/results khÃ´ng Ä‘Æ°á»£c gáº¯n vÃ o span. | `pytest tests/test_telemetry_privacy.py` | Cáº£ bá»‘n success/error privacy cases pass trong offline app image; staged-source full suite cÅ©ng pass. |
| T2.13 | `src/ai-agent-orchestrator/qshield/repository.py`, `tests/test_repository.py` | T2.6 | Serialize operations trÃªn SQLite `:memory:` connection dÃ¹ng chung; giá»¯ compare-and-set tráº¡ng thÃ¡i incident khi quyáº¿t Ä‘á»‹nh HITL Ä‘á»“ng thá»i. | KhÃ´ng dÃ¹ng connection SQLite cÃ¹ng lÃºc tá»« nhiá»u thread; giá»¯ idempotent retry vÃ  chá»‰ má»™t quyáº¿t Ä‘á»‹nh khÃ¡c biá»‡t Ä‘Æ°á»£c ghi nháº­n. | `pytest tests/test_repository.py` | Concurrent reject case pass 10/10 repetitions; supplemental full orchestrator suite **309 passed**. |
| T3.1 | `.github/workflows/ci-main.yaml`, `.github/workflows/ci-pr.yaml`, `.github/workflows/cleanup.yaml`, `.github/workflows/deploy-pr.yaml`, `.github/workflows/make-release.yaml` | â€” | GKE staging deploy/cleanup and GCP release workflows removed; main retains code tests only; PR workflows are read-only and do not persist checkout credentials. | Fork/PR has no cloud secrets, id-token, or unnecessary write permission; no privileged workflow_run path. | Static workflow policy tests; actionlint if installed; owner review of repository Actions/branch-protection settings | Source assertions cover removed GKE/GCP workflows, main job inventory, PR permissions, token persistence, and forbidden cloud/deploy steps. Repository default token permission and branch protection/bypass settings still require owner-side verification. AWS image publication remains a reviewed local operator command pending an owner-configured AWS identity and Terraform state.
| T3.2 | `.github/workflows/quantumshield-ci.yaml` | T2,T3.1 | Pipeline 8 stage: secret, lint, unit, SAST, SCA, IaC, image/SBOM, sign/attest; SARIF reports lÃ  artifact ngáº¯n háº¡n. | PR stage khÃ´ng cloud creds; hard-fail ngÆ°á»¡ng Ä‘Æ°á»£c Ä‘á»‹nh nghÄ©a; evidence kÃ½ theo digest, key táº¡m Ä‘Æ°á»£c dá»n. | `actionlint`; local script dry-run/contract tests | Workflow source contract and YAML parse PASS 2026-12-13 after adding the omitted on-prem image-builder test; hosted Actions execution and SARIF upload remain unverified. |
| T3.3 | `security/semgrep/weak-crypto.yaml`, `security/semgrep/tests/` | T3.2 | Rule phÃ¡t hiá»‡n TLS yáº¿u/crypto legacy trong Go vÃ  fixture pass/fail. | KhÃ´ng rule trá»«u tÆ°á»£ng lÃ m cháº·n vÃ´ cÄƒn cá»©; allowlist cÃ³ lÃ½ do cá»¥ thá»ƒ. | `semgrep --test` náº¿u cÃ i | Vulnerable fixture fail, secure fixture pass. |
| T3.4 | `kustomize/security/kyverno/`, `security/release/`, `security/tests/test_controls.py` | T1.4,T1.5,T2.9,T3.2 | Kyverno CEL admission kiá»ƒm tra non-root, image digest, default-deny, quarantine state, selector vÃ  ownership cá»§a NetworkPolicy; riÃªng image signature admission chá»‰ báº­t sau khi owner cáº¥p first-party pattern vÃ  trust key. | Fail closed khi policy lá»—i; chá»‰ Argo CD application controller quáº£n lÃ½ policy; containment-MCP chá»‰ Ä‘Æ°á»£c Ä‘á»•i Ä‘Ãºng network-state label trÃªn paymentservice; khÃ´ng coi upstream image lÃ  first-party. | `kyverno test kustomize/security/kyverno/tests`; `python -m unittest discover -s security/tests` | RED source-contract regression observed missing policy, then passed after implementation; Kustomize render includes the new policy. Kyverno 1.20 CLI DELETE pass/fail fixtures are committed; CLI suite and live admission remain BLOCKED because CLI is not cached and Kyverno is absent from local kind. |
| T3.5 | `kustomize/security/falco/`, `kustomize/base/paymentservice-honey-secret.yaml`, `kustomize/security/monitoring/` | T1,T3.2 | Falco/Falcosidekick local Helm setup forwards canary and honey-secret detections to the orchestrator. | Marker khÃ´ng chá»©a credential; dedicated token; no secret literal; khÃ´ng thá»±c sá»± Ä‘á»c secret/exploit; bá» PII khá»i labels/log lines. | YAML/schema lint, pinned Helm render, local event-to-API probe | 2026-12-13 static contract and overlay tests PASS for explicit Modern eBPF least-privileged config and exactly four bounded detection rules (canary, honey-secret, credential/process, uncommon egress); removed deprecated evt.dir filters. Falco 0.45.2 parser validation is BLOCKED because the CLI is absent; Modern eBPF kernel probe, real rule trigger and authenticated webhook receipt remain unverified. |
| T4.1 | `kustomize/components/pqc-nginx/`, `scripts/probe-pqc-handshake.ps1`, `scripts/probe-pqc-deployment.ps1`, `scripts/issue_readiness_report.py` | T3 | NGINX TLS 1.3 endpoint enforces `X25519MLKEM768`; classical-only handshake must fail. Deployment receipt binds the handshake to a stable Deployment/ReplicaSet/Pod UID, image digest, Service and EndpointSlice. | Secret-backed certificate; ClusterIP/default-deny; receipt is an unsigned operator attestation. Host OpenSSL 3.5+ is preferred; if absent, use only the cached QuantumShield PQC client image pinned to immutable image ID, non-root/read-only/resource-limited, with no pull/build. | Component render, YAML and source contracts, probe fixtures, structured DAST receipt, live deployment receipt, issuer parser verification. | Latest live receipt PASS 2026-12-13: `%TEMP%\qshield-pqc-runtime-25eb8060710b455caf02beedc28047cd.json`, SHA-256 `d795a7455eb093dfcd86c6461af4dc952cd4a4169275013cd44e08be14fb3c22`; Pod UID `495a1278-a7d6-49f9-9c78-4197297e727f`; runtime image `sha256:765d2821958d94b7b5162e8e8b566c1516e90de4027de35fd6245f59627284d4`; TLS client image `sha256:3ee752589b0c7dd66be792c48991a608094e82b5cd07c90c2f77db037d5f4b21`. Verified certificate/hostname, hybrid negotiation and classical-only rejection; exact receipt passed the readiness issuer parser in a network-disabled, read-only cached-image run. No readiness seed was read and no trust/report ConfigMap was signed or applied. Cloudflare strict-PQ proof code is now supported as an optional 0.20 slot, with source contracts passing; no Cloudflare runtime was available or probed. Owner trust and one-hour freshness gates remain outstanding. Trivy/Nuclei hosted DAST scan remains unrun. |
| T4.2 | `kustomize/components/istio-ambient-pqc/`, `kustomize/overlays/ambient-pqc-nginx/`, `kustomize/components/test_ambient_pqc.py` | T1,T2.11,T4.1 | Ambient PQC pilot opt-in; enroll orchestrator vÃ  edge namespace, enforce strict mesh mTLS cÃ¹ng SPIFFE AuthorizationPolicy. | Chá»‰ cluster local disposable; khÃ´ng cÃ i vÃ o GKE/EKS/shared cluster; khÃ´ng coi `COMPLIANCE_POLICY=pqc` hay render lÃ  báº±ng chá»©ng negotiated HBONE; tÃ¡ch gate nÃ y khá»i Cilium NetworkPolicy acceptance. | `python kustomize/components/test_ambient_pqc.py`; `kubectl kustomize kustomize/overlays/ambient-pqc-nginx` | Offline component Python contract and Kustomize render PASS 2026-12-13; live chart installation, HBONE negotiation, and SPIFFE allow/deny probes remain unverified.  Kustomize/component checks pass. Guarded installer now refuses live while a payment Pod is quarantined; before/after Pod identity/state snapshots matched. Healthy install, Ambient HBONE negotiation, and SPIFFE allow/deny probes remain unverified. |
| T4.3 | `terraform/aws/01-persistent/versions.tf`, `main.tf`, `variables.tf`, `outputs.tf` | T2.4 | VPC, KMS, S3 versioning/Object Lock, log/account budget with actual-cost email alerts at $5 and $10. | KhÃ´ng account ID/secret; encryption, public access block, retention explicit; no apply. | `terraform fmt -check`; `terraform init -backend=false` cache; `validate` | Budget contract asserts both absolute thresholds; AWS apply/notification delivery not run. |
| T4.4 | `terraform/aws/02-ephemeral-eks/versions.tf`, `main.tf`, `variables.tf`, `outputs.tf` | T4.3 | EKS, Spot node groups, OIDC, IRSA, VPC CNI NetworkPolicy settings vÃ  bounded IAM; worker pulls from exact project repos plus the region's EKS publisher registry for managed add-ons; control-plane logs use a Terraform-managed 30-day retention group. | Wildcards limited to the required ECR auth token and publisher registry account; private/control-plane ingress bounded; no credentials in state samples. | Terraform contract tests; signed TFLint AWS ruleset; Trivy config HIGH/CRITICAL scan; Checkov náº¿u cÃ³ | EKS publisher image pulls are explicitly scoped and Terraform IAM/SG contract assertions exist; worker IMDS/disk and CloudWatch retention assertions added; AWS-specific TFLint and Trivy are configured but not run here; AWS runtime remains unverified; no AWS operation. |
| T4.5 | `kustomize/overlays/aws/kustomization.yaml`, `argocd/app-of-apps.yaml` | T2.11,T3,T4 | AWS overlay EKS dÃ¹ng gp3, image digest ECR placeholder vÃ  Argo app sync thá»§ cÃ´ng. | Repo URL/image pháº£i thay placeholder trÆ°á»›c sync; khÃ´ng secret; khÃ´ng auto-sync/cloud write. | Kustomize render, YAML assertions, Terraform fmt | Mock AWS/Terraform renderer fixture PASS: validated 22 reported ECR digest/scan entries, rendered generated AWS overlay with `kubectl kustomize`, then forced placeholder mismatch and confirmed failed output/stage cleanup. Direct AWS and Cloudflare overlay renders pass; actual account values, registry digests and Argo sync remain unverified. No cloud or cluster operation. |
| T4.6 | `qshield/evidence.py`, `qshield/mcp/forensics_server.py`, `terraform/aws/02-ephemeral-eks/main.tf`, `scripts/render-aws-forensics-egress.ps1` | T2.4,T4.3,T4.4 | S3 Object Lock adapter ghi COMPLIANCE theo bucket default retention, SSE-KMS, Ä‘á»c láº¡i Ä‘Ãºng version/hash/retention; foundation truyá»n `retention_days` tá»›i service. AWS overlay chá»n adapter qua IRSA vÃ  renderer ghim HTTPS tá»›i private ENI IP cá»§a S3/STS Interface Endpoints. | Prefix cá»‘ Ä‘á»‹nh; khÃ´ng access key; IAM chá»‰ prefix evidence; adapter S3 lá»—i thÃ¬ fail closed; endpoint interface cÃ³ phÃ­ theo giá»/lÆ°u lÆ°á»£ng; worker internet TCP/443 máº·c Ä‘á»‹nh deny, táº¡m allowlist CIDR cá»¥ thá»ƒ vÃ  pháº£i xÃ³a sau mirror/bootstrap/GitOps. | Fake S3 client tests; renderer fixtures kiá»ƒm tra /32 vÃ  tá»« chá»‘i IP public; Kustomize/env/RBAC assertions; Terraform fmt | Retention contract/source coverage Ä‘Ã£ thÃªm; boto3/IRSA/S3 tháº­t, KMS permissions, receipt vÃ  cost chÆ°a acceptance trÃªn AWS. |
| T4.7 | `.github/workflows/dast-pqc-verify.yaml`, `security/nuclei/pqc-nginx.yaml`, `kustomize/components/pqc-nginx/nginx.conf` | T4.1,T3 | Trivy HIGH/CRITICAL image scan, local Nuclei scan, positive hybrid TLS 1.3 and classical-only handshake refusal against an ephemeral, loopback-only gateway. | Read-only workflow permission; Trivy/Nuclei pinned; no cloud credentials, external scan target, or deployment; ephemeral test key cleaned on exit. | Security contract assertions; workflow execution and OpenSSL probe; machine-readable receipt | T4.1 runtime prerequisite passed 2026-12-13 with verified hostname/chain and hybrid/classical-negative checks. Trivy archive scan, SARIF upload, Nuclei scan, and hosted DAST workflow remain unrun because required tools/runner evidence are unavailable. |
| T4.8 | `kustomize/overlays/aws-cloudflare/`, `terraform/aws/01-persistent/main.tf`, `terraform/aws/02-ephemeral-eks/main.tf`, `scripts/publish-aws-ecr-images.ps1` | T4.3â€“T4.5 | Opt-in AWS Cloudflare Tunnel dÃ¹ng ECR mirror digest; worker SG chá»‰ má»Ÿ UDP/7844 tá»›i 20 endpoint IPv4 global khi `cloudflare_tunnel_egress_enabled=true`; cÃ¹ng policy ingress/egress vÃ  Cloudflare Access/token handover. | Default táº¯t; khÃ´ng general internet egress, inbound public port hoáº·c secret trong Git; allowlist Terraform khá»›p Kustomize; Argo path chuyá»ƒn cÃ¹ng Application, khÃ´ng cÃ³ app ownership trÃ¹ng. | `terraform fmt -check -recursive terraform/aws`; `python kustomize/overlays/aws-cloudflare/test_aws_cloudflare_overlay.py`; CI Kustomize render | Terraform fmt/source contracts PASS; AWS Cloudflare overlay contract plus AWS and opt-in Cloudflare Kustomize renders pass. No ECR mirror, provider plan, live tunnel, AWS operation or cluster apply; runtime egress remains unverified. |
| T4.9 | `src/ai-agent-orchestrator/qshield/evidence.py`, `qshield/mcp/forensics_server.py`, `kustomize/components/minio-worm/`, `kustomize/overlays/onprem-minio/` | T2.4,T4.6 | Báº­t MinIO S3 Object Lock on-prem qua adapter HTTPS ná»™i bá»™, credential/CA Secret riÃªng vÃ  NetworkPolicy egress háº¹p; overlay demo on-prem khai bÃ¡o `memory` tÆ°á»ng minh, service khÃ´ng tá»± fallback khi thiáº¿u mode. | Bucket báº­t Object Lock/versioning vÃ  COMPLIANCE retention; MinIO user khÃ´ng cÃ³ delete/bypass; chá»‰ provenance `minio_object_lock` chá»©ng minh WORM; khÃ´ng dÃ¹ng AWS env credentials. | Unit regressions cho config/receipt; contract test; Kustomize render; Python AST/YAML | Offline adapter/component contract and overlay render PASS 2026-12-13; live MinIO Object Lock, IRSA/S3, and retention receipt remain unverified. |
| T5.1 | `scripts/validate-all-local.ps1` | T1–T4 | Run installed offline checks and aggregate PASS/FAIL/SKIP/BLOCKED. | No automatic package installation, cloud calls or cluster mutation. | Exact locked uv suite; separate cached-image supplemental suite; local source/security fixtures and renders. | Latest offline validator: 53 PASS / 0 FAIL / 1 SKIP / 36 BLOCKED. Current-source cached-image orchestrator suite: 328/328 PASS in a network-disabled, read-only harness; pytest-asyncio 1.4.0 differs from the lock. Security contract suite: 70 passed, 3 skipped. Exact uv lock remains blocked by uncached botocore 1.44.20; shipping Go modules, pinned scanners/linters, AWS provider, Docker bases and hosted CI are not verified. No AWS operation. |
| T5.2 | `scripts/demo-attack.ps1`, `scripts/reset-demo.ps1`, `scripts/probe-pqc-handshake.ps1` | T2,T3.5,T4.1 | Gá»­i synthetic replay Ä‘Ã£ xÃ¡c thá»±c operator, reset riÃªng canary fixture vÃ  so sÃ¡nh hybrid/classical TLS. | Chá»‰ Pod payment active; replay loopback; reset sá»Ÿ há»¯u canary exact; khÃ´ng exploit/exec/xÃ³a incident. | Replay/reset/PQC probe fixtures; YAML ownership; API opt-in test | Replay/reset fixtures pass; AWS overlay disables replay. Fresh live hybrid/classical deployment probe passed 2026-12-13; readiness proof grants only the verified NGINX 0.20 slot and expires after one hour. |
| T5.3 | `kustomize/overlays/onprem-cloudflare/test_cloudflared.py`, `kustomize/overlays/aws-cloudflare/test_aws_cloudflare_overlay.py`, `scripts/validate-all-local.ps1`, `scripts/test-validate-all-local.ps1` | T4.8 | Cháº¡y contract checks cho cáº£ hai Tunnel overlay vÃ  render cÃ¡c Ä‘Æ°á»ng on-prem/AWS thÆ°á»ng láº«n opt-in trong validator offline. | Entrypoint Python pháº£i thá»±c thi assertion; thiáº¿u tool/dependency lÃ  BLOCKED, khÃ´ng fetch; khÃ´ng deploy/mutate cluster. | `python kustomize/overlays/onprem-cloudflare/test_cloudflared.py`; `python kustomize/overlays/aws-cloudflare/test_aws_cloudflare_overlay.py`; `kubectl kustomize` tá»«ng overlay | PASS 2026-12-13: both Python contract entrypoints, four renders (onprem, onprem-cloudflare, aws, aws-cloudflare), and `powershell.exe -NoProfile -File scripts/test-validate-all-local.ps1`. Manifest-only checks; no deployment or live tunnel/AWS proof. |
| T6.0 | `kustomize/overlays/onprem/kind-cluster.yaml`, `scripts/setup-local-cluster.ps1` | T1,T5 | Táº¡o kind K8s local vÃ  thay kindnet báº±ng Cilium Ä‘á»ƒ CNI thá»±c thi NetworkPolicy. | Cluster name vÃ  kubeconfig pháº£i má»›i; kind v0.33.0, Cosign v3.1.6, Helm v4.3.3; image/chart pin; khÃ´ng tá»± xÃ³a; khÃ´ng Ä‘á»¥ng kubeconfig máº·c Ä‘á»‹nh hay cloud context. | Bootstrap contract fixture | Cluster `quantumshield` Ä‘ang cháº¡y K8s 1.35.0 trÃªn ba node Ready; Cilium 1.20.5 Ready 3/3. Host kind v0.33.0 vÃ  Cosign v3.1.6 (WinGet alias) Ä‘Ã£ kiá»ƒm tra phiÃªn báº£n. Host Helm v3.22.1 khÃ´ng Ä‘áº¡t pin v4.3.3; signature check cá»§a chart cÃ i Ä‘áº·t chÆ°a Ä‘Æ°á»£c láº·p láº¡i trong lÆ°á»£t nÃ y. |
| T6.1 | `docs/guides/03-aws-terraform-deploy-guide.md`, `docs/guides/04-finops-start-stop-playbook.md`, `docs/guides/06-manual-handover-and-deploy-checklist.md` | T4,T5 | HÆ°á»›ng dáº«n deploy thá»§ cÃ´ng, dá»«ng/khá»Ÿi Ä‘á»™ng vÃ  checklist owner. | Cáº¥m auto cloud execution; placeholder secrets; má»i bÆ°á»›c plan review trÆ°á»›c apply. | Link/secret scan; lá»‡nh khÃ´ng cháº¡y cloud | Operator cÃ³ thá»ƒ lÃ m theo nhÆ°ng chÆ°a cÃ³ thao tÃ¡c cloud cá»§a agent. |
| T6.2 | `.github/workflows/quantumshield-cni-ci.yaml`, `kustomize/security/cni-packet-smoke.yaml`, `scripts/test-local-cni-enforcement.ps1` | T6.0 | PR dá»±ng kind/Cilium dÃ¹ng má»™t láº§n; probe TCP hai chiá»u qua Pod IP vÃ  ClusterIP, positive controls, xÃ¡c minh láº¡i UID/IP/readiness/container ID/restart count sau probe, EndpointSlice chá»‰ cÃ²n Ä‘Ãºng ready sibling vÃ  endpoint IP trÃ¹ng IP hiá»‡n táº¡i cá»§a Pod. | Chá»‰ cháº¡y trÃªn runner cÃ´ láº­p; context chÃ­nh xÃ¡c `kind-quantumshield`; workload non-root, image ghim digest, khÃ´ng token/API credential. | Contract test, Ä‘á»‹a chá»‰/endpoint cÃ³ self-test; CI cháº¡y packet probe trÃªn CNI tháº­t | Latest live CNI acceptance 2026-12-13: 12 real TCP checks, 7 connected and 5 blocked, zero mismatches; Cilium Ready 3/3. Receipt `%TEMP%\qshield-cni-current-d1ea5462e9d647f4afdbd8e24f93baad.json`, SHA-256 `1630474715b7e12f4a6d6fa4988c746f24dd855912ef9a4996b85d1043ed969e`, observed `2026-12-13T04:26:58Z`. Owned namespace UID `1c6566e0-5ee3-432e-b525-d31be750aaec` removed. Payment target stayed quarantined and sibling remained the sole Ready endpoint. Hosted CNI workflow is still unverified. |
| T6.3 | `README.md`, `docs/specs/00-architecture-decision-records.md`, `docs/specs/01-system-architecture-and-threat-model.md`, `docs/specs/02-pqc-cryptography-and-cbom-spec.md`, `docs/specs/05-ai-agent-mcp-and-dfir-spec.md`, `docs/specs/06-ai-agent-observability.md`, `docs/specs/07-data-and-interface-contracts.md`, `docs/guides/01-credentials-and-api-keys.md`, `docs/guides/02-onprem-setup-guide.md` | T1â€“T6.2 | HoÃ n thiá»‡n README tree/docs index, 8 ADR, bá»‘n sÆ¡ Ä‘á»“ kiáº¿n trÃºc, STRIDE + tá»‘i thiá»ƒu 12 ATT&CK techniques, workload resource inventory, t3a.large ENI/maxPods sizing, lá»‡nh chá»n Ä‘Ãºng Pod theo UID, chÃ­nh xÃ¡c tráº¡ng thÃ¡i GitHub mock/provider, CBOM scope/weights, ECR inventory, LangGraph node/state vÃ  data/API/MCP contracts. | PhÃ¢n biá»‡t estimate vá»›i requests khai bÃ¡o; khÃ´ng nÃ¢ng static config thÃ nh runtime PASS; khÃ´ng thao tÃ¡c cluster/cloud. | Static Markdown/code-fence/link/placeholder inspection; runtime validation váº«n thuá»™c gate mÃ´i trÆ°á»ng. | Static documentation and source checks remain recorded above. Latest read-only live metrics: cbom_available=1, score=0.0, coverage=70.0, runtime_coverage=0.0, and the deployed image emits no readiness_slot_verified series; current category/slot metrics and Go CI-inventory coverage are not deployed. Deployment restart remains deferred while the payment forensic target is quarantined; pinned Python base/wheel is unavailable. Hosted CI, optional Ambient/Cloudflare/WORM runtime paths and AWS remain unverified. |

## On-prem MinIO WORM path 2026-12-09

- Added an opt-in onprem-minio Kustomize overlay that switches only forensics MCP to the private HTTPS endpoint, dedicated credential and CA Secrets, seven-day retention contract, and a narrowly scoped DNS/object-store egress policy. Added S3-compatible Object Lock adapter configuration that never consumes ambient AWS credentials and requires live COMPLIANCE retention verification before evidence is accepted. The default aggregate stays on the explicitly labeled in-memory mock. Updated provenance binding, CI/local render inventory, and the on-prem operator guide. Tests, renders, and a real MinIO bucket were not executed.

## CI contract-test dependency lock 2026-12-09

- BÆ°á»›c lint/security contract dÃ¹ng `uv run --project src/ai-agent-orchestrator --locked --extra dev` Ä‘á»ƒ láº¥y PyYAML tá»« dependency graph Ä‘Ã£ khÃ³a; bá» `pip install PyYAML==6.0.3` vá»‘n lá»‡ch khá»i `uv.lock`/`requirements.lock` (PyYAML 6.0.4). `uv lock --check --offline` vÃ  export cÃ³ PyYAML 6.0.4 pass; workflow YAML parse/Python AST pass; suite/CI chÆ°a cháº¡y.

## CNI ingress probe attribution 2026-12-09

- Sá»­a policy cá»§a probe smoke: egress cá»§a source cho phÃ©p tá»›i má»i `paymentservice` trÃªn cá»•ng 15005, giá»‘ng ngoáº¡i lá»‡ sink production. Nhá» váº­y probe source â†’ target Ä‘áº¿n Ä‘Æ°á»£c biÃªn Pod vÃ  default-deny cá»§a target pháº£i cháº·n ingress; policy egress cá»§a target váº«n Ä‘Æ°á»£c Ä‘o riÃªng báº±ng target â†’ source. Contract khÃ³a selector/cá»•ng ngoáº¡i lá»‡ cho cáº£ hai chiá»u. Chá»‰ YAML/Python AST vÃ  contract source Ä‘Æ°á»£c kiá»ƒm tra tÄ©nh; Cilium packet run chÆ°a thá»±c hiá»‡n.

## HITL workflow recovery 2026-12-09

- Náº¿u resume LangGraph nÃ©m lá»—i hoáº·c khÃ´ng tráº£ káº¿t quáº£ phÃ¹ há»£p quyáº¿t Ä‘á»‹nh, incident chuyá»ƒn sang `WORKFLOW_FAILED` thay vÃ¬ trÃ´ng nhÆ° `APPROVED`. API tráº£ 502, giá»¯ nguyÃªn approval vÃ  dashboard táº£i láº¡i tráº¡ng thÃ¡i; operator cÃ³ thá»ƒ retry Ä‘Ãºng payload Ä‘Ã£ lÆ°u, khÃ´ng lÃ m má»›i thá»i háº¡n. Repository cho phÃ©p káº¿t quáº£ containment há»£p lá»‡ cáº­p nháº­t tá»« tráº¡ng thÃ¡i retry. Regression test cho lá»—i/retry vÃ  dashboard Ä‘Æ°á»£c thÃªm; Python AST/JavaScript syntax tÄ©nh pass, pytest chÆ°a cháº¡y.

## Go runtime image user 2026-12-09

- Chuyá»ƒn runtime cá»§a bá»‘n service Go sang Distroless Debian 13 `nonroot` vÃ  khai bÃ¡o `USER nonroot:nonroot`; thÃªm security contract cho cáº£ bá»‘n Dockerfile. Dockerfile syntax/build vÃ  Trivy image scan chÆ°a cháº¡y vÃ¬ Docker Engine khÃ´ng dÃ¹ng Ä‘Æ°á»£c. The runtime base was mutable during the initial review because registry lookup was blocked by the sandbox.
- Bá»• sung Renovate rule chá»‰ cho bá»‘n Dockerfile nÃ y Ä‘á»ƒ táº¡o/cáº­p nháº­t digest PR, giá»¯ quyá»n review/CI trÆ°á»›c khi nháº­p thay Ä‘á»•i. Contract tÄ©nh khÃ³a Ä‘Ãºng manager, scope file vÃ  `pinDigests`; cáº§n Ä‘á»£i Renovate cháº¡y trÃªn default branch Ä‘á»ƒ sinh digest ban Ä‘áº§u.

Má»i task cloud chá»‰ táº¡o/kiá»ƒm tra mÃ£ vÃ  tÃ i liá»‡u. KhÃ´ng task nÃ o Ä‘Æ°á»£c cháº¡y `terraform apply/destroy/import`, AWS mutation, cloud `kubectl apply`, hay `git push`.

- Follow-up: pinned all four runtime stages to Distroless Debian 13 `nonroot` multi-arch digest `sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5` and tightened the source contract to require the digest. The reference is Sigstore Rekor upstream Dockerfile. Python AST, Dockerfile source assertion, and `git diff --check` passed. Image pull/build, signature verification, scan, and test suite remain unrun; Renovate continues to manage reviewed digest updates.

## LangGraph bounded retry 2026-12-09

- Investigation node retry tá»‘i Ä‘a ba láº§n cho exception transport allowlist, gá»“m transport error bá»c trong `ExceptionGroup`; lá»—i schema/RCA khÃ´ng retry. Forensics vÃ  containment khÃ´ng retry vÃ¬ capture ghi evidence báº¥t biáº¿n hoáº·c containment cÃ³ side effect. Regression test bao phá»§ há»“i phá»¥c sau hai lá»—i káº¿t ná»‘i, dá»«ng sau ba láº§n lá»—i vÃ  fail-closed vá»›i RCA khÃ´ng há»£p lá»‡. Python AST kiá»ƒm tra Ä‘Æ°á»£c; pytest chÆ°a cháº¡y vÃ¬ khÃ´ng cÃ³ OS sandbox cÃ´ láº­p theo security-audit.
- Added local OpenTelemetry tracing for AI orchestrator HTTP routes and MCP calls. Spans are allowlisted, OTLP stays on Pod loopback, and the pinned collector emits only basic span-count summaries. Static contract assertions were added; Python/YAML runtime validation and cluster collector checks were not run under the active security-audit boundary.
- Added a best-effort OpenTelemetry batch flush to the orchestrator lifespan shutdown so queued spans are sent before graceful exit; a static lifecycle assertion covers the call. Shutdown delivery remains a runtime check.
- Fixed an overlay leak where AWS inherited the local OTLP endpoint and collector sidecar. AWS now removes the endpoint env vars, sidecar, and unused collector ConfigMap; render-level and static contract assertions cover the split. Kustomize render remains unrun under the active security-audit boundary.
- Hardened packet-probe creation so stdout JSON is not polluted by kubectl warnings. If create succeeds but its response cannot be parsed/validated, the script fetches the exact generated Pod name to recover its UID before entering UID-scoped cleanup; the self-test includes valid and warning-prefixed output cases. PowerShell AST parse passed; script execution/live probe remains unrun.
- Hardened webhook, operator-auth, and MCP approval HMAC comparisons against non-ASCII input by comparing UTF-8 bytes; regression cases cover all three untrusted paths. Python AST/whitespace checks only; pytest remains unrun under the active security-audit restriction.
- Fixed the local quarantine probe source to restart its BusyBox listener after each accepted connection and back off one second on listener errors; the probe needs the same listener for both positive controls and both blocked-flow checks. Both script self-test and CI security contract assert the listener command; AST/YAML parse only, tests/CNI traffic remain unrun.
- Removed a duplicate security-ops packet-probe egress policy; the retained `packet-probe-egress` manifest is the one covered by the overlay contract.
- Redacted untrusted Falco rule text before persistence/checkpointing, removed raw event UUID from stored summaries, and hashed dedup keys. SQLite startup migration scrubs legacy event and RCA rows; regression tests cover new writes, dedup collisions after redaction, and legacy DB migration. AST only; pytest not run under the active security-audit restriction. Migration cannot guarantee forensic erasure of old WAL/free-page bytes.
- Replaced the EKS worker's AWS-managed broad node/ECR policies with custom read-only regional EC2 discovery, cluster-scoped `eks:DescribeCluster`, and ECR pull permissions scoped to all 11 immutable project repositories; `GetAuthorizationToken` retains `Resource="*"` as AWS requires. Added Terraform and CI security-contract assertions; Terraform tests/AWS plan remain unrun. A later AWS-doc review added a separate pull-only resource scope for the EKS publisher registry so managed add-on images can start.
- Validated the ephemeral root's foundation ECR ARN list against exact project/region/repository names and added a Terraform negative case for wildcard input; AST/static checks only, Terraform tests remain unrun.
- Repaired Terraform CI to matrix over both AWS roots, pin Terraform/setup action, check formatting, initialize without remote state, and run validate plus mocked `terraform test`; QuantumShield CI actionlint now includes this workflow and its static contract is asserted. YAML/Python AST/whitespace checks only; Terraform CLI/actionlint were not run locally.
- Connected the repository's seven safe PowerShell fixtures to the PR lint stage so CNI probe and local-cluster bootstrap decision logic runs without a cluster or cloud credentials; contract assertions lock the fixture list. CI has not run yet.
- Tightened the security-ops manifest contract to require six distinct API/MCP process commands across the orchestrator and its five separately deployed MCPs, alongside existing unique ServiceAccount and ingress checks. Python AST only; render/test not run here.
- Added identical AWS provider 6.35.0 lockfiles to both Terraform roots using published HashiCorp release SHA-256 checksums for 14 platform archives; unignored `.terraform.lock.hcl` so Git tracks them, made CI init readonly, and added a contract assertion for both roots. YAML/Python static checks only; Terraform CLI verification remains pending.
- Corrected kind bootstrap output so node/Cilium readiness is not reported as proven NetworkPolicy enforcement; it now requires the real packet probe, with the bootstrap fixture asserting that evidence boundary. PowerShell AST/static check only; no local cluster or packet probe run.
- Expanded the AWS handover guide with the separate S3 state-backend bootstrap, versioning/SSE-KMS/public-access controls, per-root state keys, native lockfile permissions, and readonly provider-lock init commands. Documentation only; no AWS resources or Terraform state were created.
## Local cluster runtime recheck 2026-12-09

- Rechecked current tools: Docker CLI is present but the Linux engine pipe returns Access is denied; `kind` is missing from PATH. T6.0 is recorded as bootstrap-only, with no claim that a cluster exists. No cluster or cloud context was modified.

## CNI probe destination boundary 2026-12-09

- Restricted the disposable kind packet probe to its configured Pod (`10.244.0.0/16`) and Service (`10.96.0.0/12`) CIDRs, with self-test cases rejecting external and wrong-network addresses. Updated the offline source contract and on-prem guide. PowerShell/Python execution and live CNI traffic were not run under the active security-audit boundary.
- The CNI source contract now also checks the kind cluster's declared Pod/Service CIDRs against the probe's accepted ranges to catch configuration drift. Python AST and whitespace checks pass; tests were not run.

## Orchestrator base-image refresh 2026-12-09

- Added the Python AI orchestrator Dockerfile to Renovate's digest-pinning rule, alongside the four Go services using Distroless runtime images. Expanded the source contract to require all five application Dockerfiles in the initial rule. The four Go runtime bases are pinned in a follow-up; Renovate continues to propose reviewed digest updates. CI/test execution remains unrun under the active security-audit boundary.

- Follow-up: broadened Renovate digest pinning to every `src/**/Dockerfile`, including nested service Dockerfiles. Added a source contract that external FROM images require sha256 digests while internal stage aliases remain allowed. Renovate glob behavior is documented by its official configuration docs. Python AST and whitespace checks pass; the unit contract suite and Renovate runtime validation remain unrun.

## AWS CNI strict-mode preflight 2026-12-09

- The read-only EKS verifier now requires an explicit region and expected 12-digit AWS account, confirms caller identity, and supports `-PreflightOnly` to validate the endpoint/add-on/node-agent before strict mode is changed. Reordered the handover so endpoint egress policies are applied before the fail-closed mode. Added static contract assertions; PowerShell self-test, AWS calls, and cluster mutation were not run under the active security-audit boundary.
- Strict-mode preflight now `kubectl diff`s the rendered CoreDNS/EBS CSI egress policies and Argo CD/Kyverno namespaces and egress policies; it refuses absent/drifted manifests before strict is enabled. Added exit-code self-check and source-contract coverage. AWS API, kubectl dry-run, and tests remain unrun.
- The ECR publisher now scopes its caller-identity request to the same explicit region used for ECR operations, and the source contract checks this. Static AST/whitespace only; publisher fixtures and AWS CLI were not run.

## Declarative render check 2026-12-09

- Rendered on-prem (43 resources), AWS (82 resources) and Kyverno policy Kustomize roots locally. YAML parse passed; the AWS overlay's 16 workload/init container images all have digest syntax. No kubeconfig or cluster API was used. Kyverno admission behavior and Terraform/Helm runtime remain unverified.

## Kyverno API-server acceptance probe 2026-12-09

- Added an EKS-endpoint-guarded admission probe using only `kubectl create --dry-run=server`: tag-only images must be denied, while a non-root digest-pinned Pod must pass. Unique names prevent collisions and no resource is persisted. Added fixtures, contract assertions and AWS handover/checklist instructions; PowerShell AST and fixture YAML parsing pass; the full security contract suite and live EKS dry-run remain unverified.

## Containment retry after ambiguous API timeout 2026-12-09

- A valid, unexpired approval retry now observes the exact Pod UID's current network-state label before enforcing the original resourceVersion. If the prior JSON Patch committed but its response was lost, an already-quarantined Pod returns `APPLIED_UNVERIFIED` without issuing a second patch. Added a regression test for commit-then-timeout recovery; pytest remains unrun under the active security-audit execution boundary.

## Paymentservice-only containment target 2026-12-09

- The containment MCP now rejects an exact Pod in `boutique` unless its live `app` label is `paymentservice`, matching the Falco signal and the only workload the isolation verifier accepts. Added a negative regression for a frontend Pod and tightened T2.9/spec wording; pytest remains unrun under the active security-audit execution boundary.

## Admission-bounded containment ServiceAccount 2026-12-09

- Kyverno now fails closed and allows `containment-mcp` only to toggle `active`/`quarantined` on `paymentservice` while holding the Pod spec and all other mutable metadata/labels constant. Added source-contract assertions and expanded the EKS server-side dry-run probe to test the allowed transition plus denied spec/non-paymentservice changes. YAML/AST/whitespace checks only; Kyverno CLI, PowerShell execution, and live EKS admission remain unrun.
- AWS EKS worker SG Ä‘á»•i general TCP/443 internet egress sang CIDR allowlist `general_https_egress_cidrs` (default rá»—ng); Terraform validation tá»« chá»‘i `0.0.0.0/0`, plan assertions khÃ³a default deny vÃ  chá»‰ má»Ÿ port 443 trÃªn CIDR Ä‘Æ°á»£c khai bÃ¡o. Cáº­p nháº­t deploy guide/spec/checklist cÃ¹ng static CI contracts; mirror xong pháº£i xÃ³a cÃ¡c CIDR. Terraform fmt-check, Python AST vÃ  whitespace checks pass; tests/validate/plan vÃ  AWS chÆ°a cháº¡y.
- AI API now rejects weak/non-hex operator and Falco HMAC secrets and prevents credential reuse across operator, webhook, and Falcosidekick channels. Added API regression cases, replaced short test credentials with independent 32-byte hex fixtures, and updated secret setup/spec guidance. Source AST checks only; pytest remains unrun under the active execution isolation boundary.
- Hardened ML-DSA verification input: require the exact four-field envelope schema and reject Base64 signature strings over 16 KiB before decode. Added malformed/missing/extra/oversized envelope regressions; WORM/ML-DSA tests remain unrun under the active execution isolation boundary.
- Added authenticated, rate-limited operator release API and explicit dashboard confirmation for separately approved Pod release. Runtime rechecks exact live Pod identity/state, persists a short-lived release decision bound to current resourceVersion and evidence, and handles an ambiguous timeout only when the same actor's pending decision and live `active` state agree. Result remains `RELEASED_UNVERIFIED`. API/MCP regression cases and spec updated; Python AST and whitespace checks only, test suite/live CNI not run under the active security-audit boundary.
- Expanded the offline validator's `actionlint` call to cover the six PR/main, primary, CNI, PQC DAST, and Terraform workflows, matching the CI lint stage; the validator fixture now locks that six-workflow set. PowerShell execution remains unrun under the active target-execution boundary.
- Hardened CNI smoke namespace ownership: creation and the later fixture apply carry the same per-run owner label; if the create response is lost or malformed, cleanup re-reads the exact namespace and accepts its UID only when that marker matches, then deletes with the UID precondition. The security contract covers the ownership/recovery path; PowerShell parser checks only, no CNI cluster run.
- Tightened that cleanup branch so a response UID is assigned to the cleanup variable only after UUID validation; a malformed create response resets it before owner-marker recovery, avoiding secondary cleanup with untrusted UID text. Source-level contract updated; static parsing only.
- S3 Object Lock reads now reject a response whose `VersionId` differs from the requested immutable version and still close the response body on that failure; a fake-S3 regression covers both. Python AST only; adapter tests/AWS S3 acceptance remain unrun.
- S3 evidence writes now also require the `PutObject` response to confirm `aws:kms` and the configured KMS key ARN before returning a verified version; fake-S3 regressions cover AES256, missing key metadata, and a different key. Python AST only; AWS S3 response behavior remains unverified live.
- Fixed EKS worker bootstrap egress: the launch template's custom worker SG omits EKS's automatic cluster-SG attachment, so nodes now receive only TCP/443 egress to the exact cluster SG for the private Kubernetes API, plus existing peer/private-endpoint rules. Terraform plan and source contracts require that scope; AWS node registration remains unverified without an EKS environment.
- Initial EBS CSI hardening used `AmazonEBSCSIDriverPolicyV2`; the next entry records the tighter cluster-scoped policy now selected. That earlier mock assertion has been replaced; no AWS runtime was performed.
- Tightened EBS CSI further to `AmazonEBSCSIDriverEKSClusterScopedPolicy`: the IRSA role now carries `eks-cluster-name=<cluster>`, and the mocked plan/source contract locks both the role tag and policy. EKS add-on driver v1.58.0+ auto-tags new volumes/snapshots; existing/imported resources need the matching cluster-name tag. AWS docs/source review only; Terraform checks and AWS runtime remain unrun.
- Hardened local CNI packet evidence by parsing each Pod IP and the Service ClusterIP before calling `nc`; empty, malformed, unspecified and loopback addresses now fail the probe instead of counting as blocked. Added a self-test path to QuantumShield CI and the offline validator; PowerShell execution and live CNI traffic remain unrun.
- The packet probe now re-reads target, sibling and source after traffic and requires the original UID/IP, expected app/network-state labels, Running phase and ready containers before accepting EndpointSlice evidence. A source contract locks the post-probe checks; runtime CNI acceptance remains unverified.
- Tightened CNI service verification so the disposable packet fixture must publish exactly one ready endpoint: the revalidated sibling UID. The runtime k8s MCP rejects EndpointSlice entries without a Pod `targetRef`/UID; added a regression fixture for an unattributed endpoint. Tests and live CNI remain unrun under the active execution boundary.
- Hardened the primary quarantine report probe to reject unattributed EndpointSlice entries, require its positive-control sibling to be a unique ready Pod endpoint, and recheck target/source/sibling IPs plus sibling/source readiness after traffic before creating the report. Added self-test coverage for unusable addresses and endpoints without Pod identity; PowerShell self-test, pytest and live CNI remain unrun.



## Falco PR rule validation 2026-12-09

- Added Stage 2 validation with the deployed Falco image digest. The container has no network, is read-only, drops all Linux capabilities, and mounts only the rules file read-only; CI contract requires the pinned digest to match `falco-values.yaml`. Updated the DevSecOps spec. Python AST/YAML parsing and whitespace checks only; Docker execution and GitHub Actions remain unrun.

## AWS FinOps operator wrappers 2026-12-09

- Added default-plan `aws-start.sh` and `aws-stop.sh` wrappers bound to the ephemeral Terraform root/state key/default workspace, expected AWS account/region/KMS/cluster, and exact EKS kube context. Hidden Terraform CLI arguments, external data directories and non-default workspaces are rejected. Mutations require a TTY, typed confirmation and Terraform's own prompt; teardown deletes only the named QuantumShield Argo applications before destroying EKS and leaves persistent evidence S3/KMS outside scope.
- Added project/layer/cluster audit tags to Terraform-managed AWS resources and launch-template instance, volume and network interface, plus six read-only audit commands in the FinOps playbook. The audit is tag-bounded and requires manual owner review of any returned or untagged resources.
- Added shell syntax lint to CI and static source contracts. Terraform fmt-check, Python AST, PowerShell AST and `git diff --check` pass. Bash syntax lint was blocked by Windows `E_ACCESSDENIED`; no unit suite, AWS API, kubectl, CNI probe or cloud mutation has been run in this environment.

## Offline shell lint coverage 2026-12-09

- Added an optional ShellCheck result for all AWS FinOps Bash scripts to the offline validator, with a source contract. Missing ShellCheck is reported as `BLOCKED`; the binary is absent here. PowerShell AST and `git diff --check` pass; the validator fixture itself was not executed.
- Classified Windows `E_ACCESSDENIED` and process `spawn EPERM` as environment `BLOCKED` rather than source `FAIL`, with a validator self-check fixture. This matches the observed Bash launch failure; PowerShell AST only, validator self-check not executed.

## Require a sole ready payment endpoint for verified isolation 2026-12-09

- The Kubernetes MCP now rejects `ISOLATED_VERIFIED` if any EndpointSlice publishes a Pod UID other than the selected healthy sibling, even when the quarantined target itself is absent. Added a regression with an extra ready payment Pod and clarified the MCP spec. Python AST only; pytest and live EndpointSlice behavior remain unverified.

## Keep CI workflow inventory current 2026-12-09

- Updated the DevSecOps and testing specs from six to the ten workflow files actually linted by CI and the offline validator. Added security-contract assertions tying the documentation inventory to the actionlint command. Python AST and whitespace checks only; the contract suite and workflow lint were not run.

## Select one Google Cloud release credential mode 2026-12-09

- The manual release workflow now prefers WIF when a complete provider/service-account pair exists, otherwise it uses the JSON-key fallback; it never passes both mutually exclusive auth inputs to the Google action. Added a contract for mode selection and ordering before cloud auth. Python AST/YAML parse only; unit suite and a real release workflow run were not performed.

## Classify missing Bash for security contracts 2026-12-09

- The offline validator now reports its Bash-dependent security contract suite as `BLOCKED` when Bash is absent, instead of letting a subprocess `FileNotFoundError` appear as a source `FAIL`. Added a source contract. PowerShell AST only; validator fixtures were not executed.

## CNI probe restart-state binding 2026-12-09

- Post-probe validation now requires each probe container to retain its original container ID, running start time, and restart count in addition to Pod UID/IP/readiness. The packet probe self-test rejects a changed container execution state, so a process/container restart cannot be mistaken for successful policy enforcement. PowerShell AST only; self-test and real Cilium packet traffic remain unrun.

## Verify local Cilium chart supply chain 2026-12-09

- Local kind bootstrap now requires Cosign, verifies the Cilium 1.20.5 OCI chart against the upstream GitHub Actions issuer and Cilium project identity, extracts one strict manifest digest from the verified payload, checks chart metadata at that digest, and installs by digest. The isolated CNI workflow installs the same pinned Cosign release; its source contract locks verification/install ordering and prevents tag-only install. PowerShell AST/YAML parsing and the contract fixture were not executed; no chart signature, kind bootstrap, or CNI packet probe was verified in this environment.
- The isolated packet workflow now runs the bootstrap contract before creating kind and includes that fixture in its push path filter, so source-drift failures stop before cluster mutation. YAML parse only; no GitHub workflow or contract fixture was executed here.
- Moved Cilium signature verification, digest extraction and metadata check ahead of local output-directory and kind-cluster creation. A bad signature or unavailable/mismatched chart now fails before creating local resources; CNI install failures still leave an already-created cluster available for inspection. PowerShell AST/source review only; registry verification and kind bootstrap remain unverified.

## Redact application credential fields before provider-bound text 2026-12-09

- Added bounded redaction for `api_key`, access/refresh token, token, credentials, client secret, password, passwd and secret assignments, including quoted values with spaces; retained the more specific AWS credential matcher first. Added regression cases for plain and JSON/YAML-style fields. Python AST/source review only; pytest and the Presidio runtime path were not executed under the active security-audit boundary.

## Recheck Cloudflare Tunnel endpoint allowlist 2026-12-09

- Compared both pinned global IPv4 endpoint sets with Cloudflare's current firewall documentation: all 20 addresses still match, and global Tunnel requires port 7844 over UDP for QUIC. Kept the AWS/on-prem lists unchanged and recorded the check date; optional US-region/FedRAMP addresses remain out of scope. [Cloudflare firewall documentation](https://developers.cloudflare.com/tunnel/configuration/).

## Bind blocked CNI probes to live destination listeners 2026-12-09

- The BusyBox netcat server accepts one connection and sleeps before reopening its port; an `nc` exit 1 during that gap could be mistaken for a NetworkPolicy drop. Each blocked CNI probe now waits for the destination listener to be open immediately before the packet and confirms it remains open immediately afterward. This covers target ingress and the source sink used to test target egress. Added a source contract for listener checks and ordering, and clarified the acceptance spec. PowerShell AST/Python AST only; fixtures and real Cilium packets were not run.

## Fail blocked CNI probe on any successful connection 2026-12-09

- A successful TCP connection could close the one-shot BusyBox listener; retrying until a later refused connection could then falsely pass. `Assert-QsBlocked` now fails immediately on `nc` exit 0 and accepts only exit 1 while the destination listener is confirmed live before and after. Updated the source contract and acceptance spec. Static parsing only; contract fixture and live Cilium packets remain unrun.

## Make post-probe CNI listener check immediate 2026-12-09

- The listener helper previously waited for recovery after the packet, so a transient listener outage could still be mistaken for a policy drop. It waits only before the probe; afterward it fails immediately unless the destination is still listening. Updated source contract and acceptance spec. Static AST/whitespace checks only; CNI packet behavior remains unverified.

## Bound temporary EKS HTTPS egress CIDRs 2026-12-09

- `general_https_egress_cidrs` rejected only `0.0.0.0/0`, leaving broad prefixes such as `/1` valid. Validation now requires canonical IPv4 network addresses with `/24` or longer prefixes; added negative plan cases for `/23` and host bits set, plus source-contract coverage and AWS handover/spec updates. Terraform checks and AWS validation remain unrun.

## Run cached mock-provider Terraform tests in local validation 2026-12-09

- The offline validator ran Terraform formatting and validation when provider caches existed but omitted the AWS roots' mocked contract tests. It now runs `terraform test -no-color` for both roots only when the exact AWS provider version from the lockfile exists locally, with a Terraform CLI filesystem mirror and no registry fallback; otherwise it reports `BLOCKED`. Added source assertions for that offline boundary and updated the Terraform operator guide. PowerShell fixtures and Terraform tests remain unrun under the active execution boundary.
- Filtered untrusted Falco `rule` text before the first LangGraph invocation and again during triage, so neither initial checkpoint input nor graph state copies it. The incident database remains the redacted source of record linked by `incident_id`, and local RCA uses a generic summary. Added regressions for the production `IncidentWorkflow.process` boundary and checkpoint event allowlist. Python AST and whitespace checks only; pytest/runtime checkpoint behavior was not checked under the active security-audit sandbox restriction.

## Restrict temporary EKS HTTPS egress to public IPv4 ranges 2026-12-09

- The canonical `/24` check still accepted private, shared, loopback, link-local, documentation, multicast and reserved IPv4 ranges for temporary worker HTTPS egress. Terraform now rejects selected special-purpose ranges while preserving the default-empty allowlist. Added mock-plan negatives and source assertions; updated the operator guide, AWS spec and handover checklist. Terraform format parsing only; validate, mock plans and AWS behavior remain unrun under the active execution boundary.

## Reject ambiguous JSON objects at HTTP boundaries 2026-12-09

- Shared API JSON parsing now rejects duplicate keys, including nested keys, for Falco webhooks, operator decisions and isolation reports. Added a route-level regression covering all three inputs and documented the contract. Python AST/whitespace checks only; pytest was not run under the active security-audit sandbox restriction.

## Allow Python services time to initialize 2026-12-09

- Added a five-minute `/healthz` startup probe to the orchestrator and all five MCP deployments, so Kubernetes does not run liveness/readiness checks until startup succeeds. Extended the security-ops manifest contract and AI/MCP spec. YAML parse and test execution remain pending under the active security-audit execution boundary.

## Initialize cached Terraform roots before offline validation 2026-12-09

- Fixed the local validator's cached-provider path: it now runs `terraform init -backend=false -get=false -input=false -lockfile=readonly` under a filesystem-only provider mirror before validate/tests, preventing backend and module downloads. Dependent checks are `BLOCKED` if initialization or validation fails, including a missing module cache. Extended Python and PowerShell source contracts. Static parse only; Terraform was not run.

## Cover completed ECR ACTIVE scan state 2026-12-09

- AWS documents `ACTIVE` as a completed scan with findings available, while `PENDING` means the scan is in progress. Kept the publisher's existing gate and added self-test coverage for clean `ACTIVE` findings and the missing-completion-timestamp case; clarified the operator guide. PowerShell AST only; publisher self-test and AWS scans remain unrun.

## Clarify explicit WORM mode in specification 2026-12-09

- The AI/MCP spec and T4.9 WBS now distinguish the on-prem overlay's explicit `memory` setting from service fallback behavior: missing `QS_WORM_MODE` still fails startup. Documentation-only correction; runtime behavior was not changed.

## Reject container restarts in quarantine packet attestation 2026-12-09

- The production quarantine probe now compares target, healthy sibling, and disposable source container IDs, running start times, restart counts, readiness, and exact container membership after packet checks. A restarted workload cannot be used to explain a blocked connection before an `ISOLATED_VERIFIED` report is submitted. Added PowerShell self-test fixtures, a Python source contract, and the AI/MCP acceptance spec. AST/source review only; test execution and live CNI traffic remain unverified.

## Require webhook credentials for orchestrator readiness 2026-12-09

- `/readyz` previously returned ready with only the operator token configured, even though both Falco ingress endpoints would reject every event. Readiness now requires operator, Falco HMAC, and Falcosidekick credentials; added complete/partial configuration cases and updated the AI/MCP contract. Python AST only; pytest and Kubernetes readiness behavior remain unrun.

## Correct MinIO S3 test double encryption metadata 2026-12-09

- The shared S3 fake unconditionally indexed and returned AWS KMS fields, although MinIO intentionally omits them. It now records and returns encryption metadata only when the PutObject request contains it; the MinIO test asserts no KMS metadata is fabricated. Python AST only; S3 adapter tests and live MinIO/AWS acceptance remain unrun.

## Preserve CNI workflow ownership marker on cleanup failure 2026-12-09

- The disposable kind workflow now preserves its exact-run ownership marker if cluster inspection or deletion fails, and verifies the cluster is absent before removing the marker. Its source contract checks exact-run ownership, the 45-minute job bound and cleanup failure paths. Python AST/YAML parsing and test execution remain pending under the active security-audit execution boundary.

## Reject non-public EKS API allowlist addresses 2026-12-09

- `operator_public_ipv4` previously checked only IPv4 `/32`, so private, loopback, link-local, documentation and other selected special-purpose addresses passed validation for an input documented as public operator access. Terraform now rejects those ranges; mock-plan regressions include private, loopback and documentation inputs, and valid fixtures use public `/32`s. Updated the AWS root README, Terraform spec, handover checklist, and source contracts. Terraform tests and AWS endpoint behavior remain unrun under the active security-audit sandbox boundary.

## Render the primary on-prem overlay in local validation 2026-12-09

- `validate-all-local.ps1` rendered the aggregate Kustomize root but did not directly render `kustomize/overlays/onprem`, the selected local deployment path. Added the direct `kubectl kustomize` check and a source contract. PowerShell AST parsing only; validator fixture and Kustomize render remain unrun under the active security-audit sandbox boundary.

## Render opt-in PQC overlays in security gates 2026-12-09

- The PQC NGINX and Ambient PQC overlays had source/configuration assertions but were absent from both the local validator's render checks and the CI rendered-manifest Trivy scan. Added both renders to local validation and CI, extended workflow/local-validator source contracts, and listed the overlay set in the DevSecOps spec. YAML/Python/PowerShell static parsing only; Kustomize rendering, Trivy config scans and test execution remain unrun under the active security-audit sandbox boundary.

## Add pinned local DevSecOps pre-commit hooks 2026-12-09

- Added repository-pinned Gitleaks, Hadolint, and Terraform fmt hooks plus setup/run instructions and a security-contract regression for hook inventory and versions. YAML/Python AST parsing only; pre-commit hooks and the contract test were not executed under the active security-audit sandbox boundary.

## Align local-cluster bootstrap fixture with safe-path error 2026-12-09

- Removed a stale assertion for the prior junction error text from the bootstrap source fixture; the fixture continues to require the current reparse-point rejection message. PowerShell AST parsing only; the fixture was not executed under the active security-audit sandbox boundary.

## Align CNI source contract with expanded self-test output 2026-12-09

- Updated the Python contract to expect the CNI self-test summary that now includes container-restart checks. Python AST parsing only; security contract tests and CNI packet probes were not run under the active security-audit sandbox boundary.

## Match cluster bootstrap fixture to resolved Docker executable 2026-12-09

- Updated the bootstrap source fixture to require the current `$docker.Source exec $workerNode` invocation rather than the obsolete literal `docker exec`. PowerShell AST parsing only; the fixture was not executed under the active security-audit sandbox boundary.

## Update Gitleaks security gates to v8.30.1 2026-12-09

- Updated both the local pre-commit hook and 8-stage CI secret scan from Gitleaks v8.24.2 to the current official v8.30.1 release; CI pins the published multi-platform image digest. Updated the security-contract version assertions. Static YAML/Python AST parsing only; the scanner and security tests were not run, so new-version findings remain to be checked in CI.

## Bind RCA image scans to the signed Pod snapshot 2026-12-09

- Investigation now requires the live Pod `resourceVersion` and canonical Pod descriptor SHA-256 to match the signed forensics manifest before querying Trivy, preventing a same-UID Pod update from changing the image scanned for RCA. Added regressions for resourceVersion and snapshot-hash drift and updated the AI/MCP contract. Python AST only; pytest and live Kubernetes/MCP behavior were not run under the active security-audit boundary.

## Lock orchestrator egress policy contract 2026-12-09

- Extended the security-ops manifest contract to require namespace-wide ingress/egress default-deny and constrain orchestrator egress to DNS plus the five named MCP services on their exact ports. Python AST and whitespace checks only; contract tests and live CNI policy enforcement were not run under the active execution boundary.

## Add bounded approval webhooks 2026-12-09

- Added optional best-effort Slack/Discord notifications when a persisted incident reaches NEEDS_APPROVAL; webhook URL validation is exact-host HTTPS, redirects are disabled, RCA passes through Presidio, and the message includes the complete ML-DSA-65 signature envelope with bounded identifiers/hashes but no logs or raw manifest. Wired an optional Kubernetes Secret, Cilium FQDN/DNS egress for local Cilium only, a pinned L7-proxy setting, regressions, and operator/spec notes. AWS webhook egress remains intentionally absent pending an approved proxy. A follow-up removed the overlapping local L4 DNS rule so Cilium L7 DNS/FQDN enforcement is effective and restores that L4 rule only in the AWS overlay. Python AST/YAML/PowerShell AST checks only; tests, Kustomize render, provider delivery and Cilium packet behavior were not run under the active security-audit boundary.

## Cover all Go service modules in offline validation 2026-12-09

- Extended `validate-all-local.ps1` to run `go test -mod=readonly ./...` and `go vet -mod=readonly ./...` independently for frontend, checkoutservice, productcatalogservice, and shippingservice. Each module's declared toolchain is checked before execution, with `GOTOOLCHAIN=local`, `GOPROXY=off`, and `GOSUMDB=off` preventing automatic downloads; missing toolchains or modules are reported as `BLOCKED`. Added a source-contract fixture and aligned the verification spec. PowerShell AST and whitespace checks only; Go checks and the fixture were not run. The available Go toolchain is 1.26.10 versus the repository's 1.27.1 requirement, and Docker Engine still returns `Access is denied`, so build and local CNI acceptance remain blocked.

## Expand CI Go checks to every module 2026-12-09

- Updated PR and main/release workflows to run `go test -mod=readonly ./...` and `go vet -mod=readonly ./...` for checkoutservice, shippingservice, productcatalogservice, and frontend. This includes checkout's nested money tests and prevents CI from editing module sums. Extended the security workflow contract and DevSecOps spec. Static source review only; security contract tests, actionlint, and GitHub Actions execution were not run in this environment.

## Pin AWS Argo CD egress policy contract 2026-12-09

- The Argo CD NetworkPolicy intentionally permits public destinations only on TCP/443; the EKS worker Security Group applies the reviewed CIDR allowlist. Extended the AWS bootstrap contract to require exactly same-namespace traffic, CoreDNS on TCP/UDP 53, and public HTTPS on TCP/443, and to retain the operator guide's Security Group boundary. Python AST/YAML parsing only; the security contract suite and live EKS egress remain unverified.

## Pin strict-mode AWS system egress contracts 2026-12-09

- Extended the AWS GitOps regression contract for Kyverno, CoreDNS, and EBS CSI policies: Kyverno and EBS CSI may reach only CoreDNS on 53 and the Kubernetes API Service `/32` on 443; CoreDNS may reach the two VPC resolver addresses on 53 and the API Service on 443. This guards the prerequisites needed before enabling fail-closed VPC CNI mode. Python AST/YAML parse only; security tests, rendered AWS overlay, and EKS packet behavior were not run.

## Run offline TFLint for AWS roots 2026-12-09

- Added TFLint to the local validator and Terraform CI for both AWS roots. CI pins setup-tflint by commit and TFLint 0.64.0 by official Linux AMD64 SHA-256; AWS ruleset 0.50.0 is version-pinned and signature-verified. Local validation never initializes or downloads the plugin and reports a missing cache as BLOCKED. Extended source contracts, DevSecOps spec, and AWS deploy guide. Static source review only; PowerShell fixtures, Python security contracts, TFLint, and GitHub Actions were not run in this environment.
- Enabled explicit AWS rules for required provider `Project`/`Layer` tags, standalone security-group rule resources, and rejecting deprecated `aws_security_group_rule`; source contracts and operator docs record these requirements. TFLint itself remains unrun here.

## Require wildcard CNI smoke listeners 2026-12-09

- Tightened smoke Pod readiness and pre/post blocked-probe checks to require the TCP listener on IPv4 wildcard `0.0.0.0:15005`; a loopback-only socket can no longer masquerade as a healthy target. Extended the manifest/source contract. YAML/Python AST and PowerShell AST only; CNI fixtures and real packet enforcement were not run.

## Mirror the Kyverno chart and rotate Argo ECR credentials 2026-12-09

- Added a separate immutable ECR Helm OCI repository for Kyverno chart 3.10.0, pinned its official release package by SHA-256 in the publisher, and verify the chart metadata, ECR artifact type, and pull-back package hash. Added an IRSA role limited to that chart repository and a six-hour Argo CronJob whose namespaced RBAC can only get/patch the named repository Secret. Bootstrap documentation now requires a successful first refresh before creating the root Application; LLM/GitHub/WORM remain outside this change. Updated Terraform and source fixtures. Python AST, YAML parsing and whitespace checks only; publisher/Terraform/AWS/Kubernetes execution, test suites, PowerShell parsing, chart push, token refresh, Argo OCI fetch, provider schema, and live cluster behavior remain unverified.

## Repair and strengthen the new Argo ECR source contract 2026-12-09

- The expanded Kyverno source contract referenced Terraform source strings without loading the Terraform files. The fixture now loads them and also asserts the credential refresh Job's ServiceAccount binding, non-secret bootstrap password, read-only filesystem and dropped capabilities. Static AST/whitespace review only; the security suite and AWS role were not run or applied.

## Lock quarantine probe API token boundary 2026-12-09

- Extended the existing quarantine probe source contract to require an IP loopback API destination and disabled HTTP redirects on the bearer-token request. Python AST and whitespace checks only; the test suite and PowerShell/runtime behavior were not executed.

## Add a safe live Honey-Secret demo path 2026-12-09

- `demo-attack.ps1 -ReadHoneySecret` reads only the inert paymentservice marker on `kind-quantumshield`, redirects its contents to `/dev/null`, and waits up to 30 seconds for a new API incident with Falco provenance, the expected rule, and exact Pod UID. The bounded operator API request is loopback-only and refuses redirects. Synthetic replay remains an explicitly labeled fallback. Added a cross-contract assertion tying the demo command and expected event to the Falco rule; updated demo/testing docs. PowerShell AST only; Python/PowerShell fixtures, cluster, and Falco runtime were not executed.

## Lock Boutique and Go-image container hardening 2026-12-09

- Added source contracts for every base Boutique Deployment/init container to retain non-root, no privilege escalation, no added capabilities, and read-only root filesystems. The four local Go images are checked against each module's declared toolchain, pinned Distroless non-root runtime and on-prem local image mapping. Also restored the missing `re` import used by existing Go workflow contracts. Python AST only; contract tests and image builds were not run.

## Clarify offline Kyverno demo boundary 2026-12-09

- Corrected the local demo/spec to identify the initial Kyverno result as an offline CLI fixture check, with a reproducible `kyverno test` command. Live server-side admission remains a separate EKS-only handover probe. Added a source contract tying these statements to the on-prem overlay, which does not install Kyverno. Python AST and whitespace checks only; Kyverno CLI, tests, kind, and EKS admission were not run.
- Added a focused tag-only Pod fixture that passes non-root, network-policy, and protected-state policy checks but fails `require-image-digest`, so the offline demo demonstrates the exact admission rule rather than a multiply-invalid Pod. Kyverno CLI and contract tests remain unrun.
- Removed a duplicate offline-verification paragraph in the verification spec and aligned its inventory with the pinned Kyverno CLI check already present in the local validator and CI.

## Classify Go executable launch failures in local validator 2026-12-09

- Wrapped the validator's direct `go version` launch in failure classification so Windows `E_ACCESSDENIED`/`spawn EPERM` becomes `BLOCKED` and the remaining checks continue. A nonzero version command uses the established environment-error classifier; unparseable successful output is `FAIL`. Added a source contract. PowerShell AST, Python AST, and whitespace checks only; validator self-test and full validation were not run.

## Require current regional EKS add-on versions at handover 2026-12-09

- AWS documents that EBS CSI support covers only the latest add-on version and one prior version. Clarified that the Terraform v1.58 feature floor is not a current deployment recommendation; added read-only `describe-addon-versions` steps for all four Kubernetes 1.35 add-ons in the operator-selected region and require recording the selected versions/output. Added a documentation contract. Source/AST and whitespace checks only; no AWS API call or Terraform plan was run.

## Lock EKS worker controls and CloudWatch retention 2026-12-10

- Extended the mocked EKS cluster plan contract to assert IMDSv2 is required, the metadata hop limit is 1, and the ephemeral gp3 root volume is encrypted and deleted on termination. The launch template already had these controls; the missing coverage could allow a future regression to weaken them unnoticed. Terraform tests, plan, and AWS runtime were not run under the active execution boundary.
- EKS control-plane logs had no Terraform-managed retention, so AWS's indefinite default could accumulate after ephemeral demos. Added a 30-day CloudWatch group managed with the cluster, a mocked contract assertion, spec/deploy-guide details, an import handover for adopting an existing group, and a post-stop orphan query/cleanup step. AWS documents that it may recreate the group while pending logs are processed, so cleanup still requires the operator audit. Terraform test/plan, CloudWatch behavior, and AWS teardown were not executed.

## Extend storefront DOM-sink regression coverage 2026-12-10

- Expanded the existing Shopping Assistant XSS source contract to scan every frontend `.html`/`.js` file for `innerHTML`, `outerHTML`, `insertAdjacentHTML` and `document.write`, while retaining checks that catalog name/description render as text. Python AST/whitespace checks only; the security contract and browser behavior were not run.

## Make AWS Terraform handover inputs reproducible 2026-12-10

- The deploy guide named `terraform.tfvars` but omitted several required persistent-root inputs and gave the CloudWatch import command no reliable EKS variable file. Added a complete persistent-root example, a no-overwrite PowerShell generator for EKS JSON vars based on the persistent `foundation` output and operator-selected add-on versions, explicit deny-by-default optional network values, a `-var-file` import command, and a `.gitignore` rule for generated JSON vars. Added a source contract. Python AST and changed-file whitespace checks only; the contract, PowerShell commands, Terraform import/plan and AWS were not run.
- The stop wrapper now performs a read-only exact-name CloudWatch group check after destroy and warns that AWS can leave or recreate the group; it does not delete logs. Corrected the FinOps audit heading from six to seven commands, documented `logs:DescribeLogGroups` as an operator read permission, and added source assertions. Python AST/whitespace review passed; Bash syntax parsing was blocked by Windows `E_ACCESSDENIED`. The contract and AWS teardown were not run.

## Align Falco and Pod target contract bounds 2026-12-10

- Read-only source review found that the data contract omitted non-string scalar types for Falco `output_fields`, and described the Pod-name pattern as a DNS label. Documented `string | integer | float | boolean | null` with the 4096-character bound applying only to strings, plus the exact lowercase alphanumeric/hyphen regex and 1..253 bound. Source and docs were compared; no tests or runtime checks were run.

## Add fixed-weight system Quantum Readiness CBOM 2026-12-10

- The master prompt calls for 80% infrastructure / 20% application readiness, while CI only emitted a forensic-signer CBOM. Added a system inventory with fixed weights (Cloudflare 0.20, NGINX 0.20, Ambient HBONE 0.40, four Go services 0.025 each, ML-DSA signer 0.10), included its digest in the in-toto statement, and kept all entries at zero verified credit until hop-specific runtime evidence exists. Updated CBOM/API and CI evidence docs and added weight/scope regressions. Static source review only; tests, workflow, handshake probes, mesh evidence, and dashboard runtime remain unverified.

## Emit structured evidence for the PQC DAST handshake 2026-12-10

- The NGINX DAST job proved hybrid negotiation and classical-only refusal but only retained raw scan files. Added `security/pqc_evidence.py` to validate bounded OpenSSL output, verified chain/hostname marker, exact hybrid group, distinguishable classical rejection, source revision and saved image-archive hash, then atomically write a receipt with hashes of both outputs. The workflow uploads it with the scans and triggers on helper/test changes. Added regressions and explicit `ci_local_container` boundary docs. Static Python AST/YAML parse only; tests, workflow, Docker and handshake were not run.

## Require explicit certificate success in local PQC probe 2026-12-10

- The PowerShell probe passed on exit code and negotiated group while relying on OpenSSL flags for certificate verification. It now also requires the explicit `Verification: OK` output and has a fixture rejecting a correct group without that result. Updated the guide, verification spec and T4.1 ledger. PowerShell AST/source review only; probe fixtures and deployed handshake were not run.

## Bind PQC handshake evidence to the active port-forward 2026-12-12

- The local deployment probe accepted any listener on its loopback port after starting `kubectl port-forward`. It now waits for kubectl's exact IPv4 forwarding confirmation, requires that process to remain alive before and after the handshake, and has a source contract for those checks. Replaced a leap-day-sensitive stale-handshake fixture with a 365-day offset. Updated Contract 8, the operator guide and T4.1; repaired mojibake in that WBS row and added the missing T3.4 admission and T4.2 Ambient work cards with their exact runtime gates. Corrected the readiness report age here from 24 hours to one hour to match code/spec. Static parsing/source review only; tests, PowerShell execution, and live cluster traffic were not run.

## Record CI and AWS source review boundaries 2026-12-12

- Read-only review found no PR/fork privilege escalation in the QuantumShield workflows and no concrete AWS Terraform least-privilege or network defect. The manual AWS foundation audit is repository/branch-gated and read-only; workflow YAML cannot establish GitHub organization settings, so the handover now requires default read-only `GITHUB_TOKEN`, protected `main`, SHA-pinned Actions and restricted manual invokers. Clarified that the inherited manual release workflow still publishes to Google Artifact Registry and is not part of the local/AWS runtime path. No workflow, Terraform, test, AWS or cluster execution was performed.

## Build local Boutique images without Google Artifact Registry 2026-12-12

- The on-prem overlay still referenced five retained Boutique services from the upstream Google Artifact Registry. It now maps all nine retained application services to local tags and applies `imagePullPolicy: Never`; a guarded kind-only helper preflights all ten Dockerfile/context pairs, builds the nine services plus the shared orchestrator, and loads them without pushing. The overlay source contract rejects any remaining `docker.pkg.dev` workload image and locks input validation before the first Docker build. Updated the on-prem guide, plan, README tree and T1.2. Static validation passed for YAML parsing, Python AST, PowerShell AST, whitespace, and existence of all ten declared Dockerfiles. Overlay render, Docker builds, kind load and local runtime remain unverified.


## Recheck local image builder, readiness profile, and offline validator 2026-12-13

- Hardened `scripts/build-local-images.ps1`: discovers unique external Dockerfile base images (excluding build-stage aliases), inspects their exact pinned references before invoking the build helper, and passes the supported `--pull=false` option so cached pinned bases are not force-refreshed. Missing cached bases fail closed before any image build or kind load. Dockerfile image inspection is read-only.
- TDD evidence: the updated builder contract failed before the implementation because the cached-base preflight and offline build flag were absent. After implementation, `scripts/test-build-local-images.ps1`, PowerShell parser validation, and the on-prem overlay contract pass. The full offline validator exposed two stale assertions in the overlay contract; those assertions were updated to the extracted helper API and test results are now green.
- Guarded builder run with the dedicated local kubeconfig reached cache preflight and stopped before build/load: seven exact pinned base images are missing (dotnet SDK/runtime-deps, Go, Distroless, Alpine, and Python slim/alpine). It performed no pulls, builds, or loads. Dependency artifacts must be supplied to the local Docker cache before T1.2 can complete image build/load acceptance.
- Offline validator: **51 PASS / 0 FAIL / 1 SKIP / 35 BLOCKED**. Python security contracts: **72 passed, 3 skipped**. Orchestrator pytest is BLOCKED because the exact locked `botocore==1.44.20` wheel is absent from the offline uv cache. Focused readiness pytest ran with an isolated temporary directory: 10 tests passed and 4 signing-path tests failed because the host Python cryptography package does not expose ML-DSA. Do not treat this host run as signing acceptance; the locked project environment remains blocked by the missing botocore wheel.
- Confirmed source profile uses 0.80 infrastructure and 0.20 application/DFIR weight, gives runtime points only for trusted proof slots, and returns zero readiness when CBOM or proof/trust checks fail. The system profile has eight weighted slots; Cloudflare, Ambient HBONE, and four Go-service proof types currently lack accepted runtime-proof support.
- Read-only cluster check confirms the quarantined payment Pod remains Ready with UID `a420550c-2c21-45e2-a811-8275b858fb23`; its active sibling UID `157c0da8-113c-4a48-99eb-22472e17f50e` is the sole EndpointSlice target. No payment or orchestrator mutation was performed.

## Live local DFIR and containment guard verification - 2026-12-13

- `scripts/probe-mcp-forensics-capture.ps1 -Context kind-quantumshield -ReceiptOutput ...` passed against the real local orchestrator and `forensics-mcp`. It created a non-root pause canary, collected Pod/Events/Logs, called the separate `verify_forensic_evidence` MCP tool, and confirmed exact target UID/archive digest/version/provenance binding with a real ML-DSA-65 signature. Receipt provenance is `local_mock`, not WORM. Receipt: `%TEMP%\qshield-forensics-receipt-97323d35a1db40e0ba30b20a84ac1bd7.json`, SHA-256 `C5E8C6F2ED4DD2533DC877453C93DD859E7968DE58B1BA51883708170960889D`, target canary UID `9aa6bc09-618b-4f7a-a425-cb6b3e3cecf5`. The probe removed only that exact UID/resourceVersion canary.
- `scripts/probe-mcp-containment-guard.ps1 -Context kind-quantumshield` passed with an invalid non-payment target and signed synthetic approval: the real containment MCP returned a tool error, the canary UID/resourceVersion/state were unchanged, and exact canary cleanup passed. This is negative authorization evidence only; it does not prove a successful approved quarantine of a payment Pod.
- Post-probe read confirms no `quantumshield-canary` remains. Payment target UID `a420550c-2c21-45e2-a811-8275b858fb23` remains quarantined, active sibling UID `157c0da8-113c-4a48-99eb-22472e17f50e` remains the sole ready payment EndpointSlice target. No incident record or payment/orchestrator Pod was changed.

## Current-source orchestrator test harness - 2026-12-13

- Ran all 313 orchestrator tests in cached image `sha256:daac39b7f2c76cbb408ab80f11f7e4d56901baca220c0d5aad0c6b0459b91cda`; exit code 0. Network was disabled, repository and staged pytest tools were mounted read-only, and scratch was limited to container tmpfs with CPU/memory/process limits. Pytest 9.0.2 and pytest-asyncio 1.4.0 came from the local host cache; the project lock pins pytest-asyncio 1.3.0, so this is supplemental current-source evidence and not exact-lock acceptance. Exact `uv --locked --offline` remains blocked by missing botocore 1.44.20.

- Follow-up confirms the earlier host-Python ML-DSA import failures are superseded for current-source test coverage: the full 313-test cached-image suite includes readiness/signing tests and passes with image `cryptography==50.0.2` exposing `MLDSA65PrivateKey`. The remaining exact-lock difference is pytest-asyncio 1.4.0 versus locked 1.3.0; `uv --locked --offline` remains blocked on botocore 1.44.20.

## Reproducible cached-image orchestrator test harness 2026-12-13

- Added `scripts/test-orchestrator-cached-image.ps1` to reproduce current-source orchestrator coverage against the already-cached immutable local app image. It copies only the host's existing pytest tooling into a temporary directory, verifies the current lock boundary, inspects the cached image without pulling/building, and runs collection plus tests with network disabled, read-only root/source/tool mounts, non-root UID 10001, bounded tmpfs/CPU/memory/processes. Temporary staged tools are removed in `finally`.
- Added `scripts/test-cached-image-orchestrator-harness.ps1` source/AST contract checks and wired that contract into `scripts/validate-all-local.ps1`. The contract failed before the harness existed; after implementation it passes. Iterative live harness checks exposed and fixed pytest collection/progress output parsing.
- Final harness run: image `sha256:daac39b7f2c76cbb408ab80f11f7e4d56901baca220c0d5aad0c6b0459b91cda`, **313 collected / 313 passed**. This remains supplemental evidence because local pytest-asyncio is 1.4.0 while `uv.lock` pins 1.3.0; exact `uv --locked --offline` remains blocked by missing botocore 1.44.20. No image pull/build or cluster mutation occurred.
- Full offline validator after integration: **52 PASS / 0 FAIL / 1 SKIP / 35 BLOCKED**. New cached-image contract passes; exact-lock pytest, local security tools, some offline Go dependencies, Docker image builds, live CNI/PQC and AWS provider checks remain separately BLOCKED/SKIP as reported by the validator.
- Post-validator read-only cluster check: all three Kubernetes 1.35.0 nodes are Ready; orchestrator is 2/2 Ready with zero restarts and all five MCP Pods are Ready. Payment target UID `a420550c-2c21-45e2-a811-8275b858fb23` remains `quantumshield.io/network-state=quarantined`; active sibling UID `157c0da8-113c-4a48-99eb-22472e17f50e` remains Ready and is the sole EndpointSlice target. No cluster or incident state was changed.

## Refresh local PQC deployment evidence with cached OpenSSL client 2026-12-13

- The Windows host has no OpenSSL binary, while the local pinned PQC NGINX image contains OpenSSL 3.5.10 with `X25519MLKEM768`. Added a Docker fallback to the existing read-only loopback deployment probe. It accepts only the declared local PQC image ref or immutable SHA-256 ID, inspects without pulling/building, mounts only the public CA read-only, runs non-root with read-only rootfs, no capabilities, no-new-privileges and bounded CPU/memory/PIDs, and records the immutable TLS client image ID. Docker `--internal` cannot route to the Windows loopback forward; that GUID-named network was removed. The bridge-mode probe connects only to `host.docker.internal:8443` and retains SNI and hostname verification for `localhost`.
- TDD/source contract was first run RED for missing container fallback/provenance, then GREEN. A readiness issuer regression exposed that client image ID was not part of `subject_sha256`; it is now pinned and the regression passes. `scripts/test-probe-pqc-handshake.ps1` passes; Python security suite **72 passed, 3 skipped**; cached application image suite **315 collected / 315 passed**.
- Fresh live probe passed against kind. Receipt `%TEMP%\qshield-pqc-runtime-25eb8060710b455caf02beedc28047cd.json`, SHA-256 `d795a7455eb093dfcd86c6461af4dc952cd4a4169275013cd44e08be14fb3c22`, reports deployed Pod UID `495a1278-a7d6-49f9-9c78-4197297e727f`, runtime image `sha256:765d2821958d94b7b5162e8e8b566c1516e90de4027de35fd6245f59627284d4`, client image `sha256:3ee752589b0c7dd66be792c48991a608094e82b5cd07c90c2f77db037d5f4b21`, verified `X25519MLKEM768`, and classical-only rejection. The exact receipt was accepted by the readiness issuer parser in the cached app image with network disabled and read-only mounts.
- No readiness signing seed was read; no report/trust ConfigMap was signed or applied. Runtime score therefore remains governed by the owner-controlled trust pin and missing/expired-proof zero rule. Payment target/sibling state was not mutated. Full offline validator remains **52 PASS / 0 FAIL / 1 SKIP / 35 BLOCKED**; successive exact-lock offline resolves exposed uncached locked artifacts `botocore==1.44.20` and `phonenumbers==9.0.45` (no dependency fetch attempted).

## Run supplemental orchestrator coverage from the offline validator 2026-12-13

- Wired the cached-image current-source suite as a separate validator row after the exact `uv --locked --offline` test. Missing image/Python tooling or denied Docker access is classified `BLOCKED`; the supplemental row can never change the exact-lock row's result. Source contract failed before the validator integration and passed afterward.
- Full validator run under the permitted local Docker Engine access: **54 PASS / 0 FAIL / 1 SKIP / 34 BLOCKED**. `Cached-image orchestrator tests (supplemental)` passed all **315** tests; `Orchestrator tests` remains separately **BLOCKED** because `botocore==1.44.20` is absent from the locked offline cache. No dependency fetch or image build/pull occurred.
- `scripts/test-validate-all-local.ps1` and the harness source contract pass. Docker image base availability, security tool binaries, shipping Go modules, Terraform provider, hosted CI, and live admission/Falco/Ambient/AWS runtime gates remain unresolved as listed in the validator.

## Keep supplemental tests and local readiness status distinct 2026-12-13

- The validator now reports the exact-lock `uv --locked --offline` gate and the current-source cached-image suite separately. Full run with authorized local Docker Engine access: **54 PASS / 0 FAIL / 1 SKIP / 34 BLOCKED**; supplemental orchestrator suite **315/315 PASS**, exact-lock remains BLOCKED on `botocore==1.44.20`; no fetch, image pull/build, or cluster change occurred.
- Re-ran `scripts/build-local-images.ps1 -Context kind-quantumshield` with its guarded preflight. It stopped before any build/load because these seven exact pinned bases are absent: dotnet SDK/runtime-deps, Go 1.27.1 Alpine, Distroless static Debian 13, Alpine 3.24.1, Python 3.14.7 Alpine, and Python 3.14.7 slim. Pulling is disabled.
- Read-only orchestrator metrics after the fresh PQC receipt remain `quantumshield_readiness_score=0.0`, inventory coverage `70.0`, runtime coverage `0.0`, as required until owner-pinned trusted proof is configured.

## Cloudflare strict-PQ runtime readiness proof 2026-12-13

- Added `scripts/probe-cloudflare-pqc.ps1`, a local-context-only read-only operator probe. It requires the digest-pinned Cloudflare image from the reviewed manifest, `--post-quantum --protocol quic`, a single stable Ready connector, and live `/ready` HTTP 200 through a loopback-only port-forward. It snapshots cluster/Deployment/ReplicaSet/Pod identity, image IDs/digests, invocation hash and restart count before/after, emits only bounded metadata and hashes, and never reads the tunnel Secret or logs.
- Added issuer verifier and proof kind `cloudflare_pqc_tunnel_v1`; the signed slot binds the exact probe receipt hash and Cloudflare runtime subject to the NGINX probe's same cluster incarnation. Current/fresh source and workload hashes, image-reference digest pin, strict mode, QUIC transport and `/ready` status are required before granting the fixed 0.20 Cloudflare weight. Readiness model permits this slot alongside NGINX and DFIR. Added regressions for wrong readiness status, classical fallback, transport, cluster incarnation and image reference digest.
- Updated operator guide and data contract with the optional live probe and its attestation limits. `scripts/test-probe-cloudflare-pqc.ps1`, validator fixture, Python security suite (**72 passed, 3 skipped**), `py_compile`, and `git diff --check` pass. Isolated cached-image orchestrator suite: **321 collected / 321 passed** using pytest-asyncio 1.4.0; exact locked offline environment remains blocked on uncached dependencies.
- No live Cloudflare probe or readiness signing/ConfigMap update was run. A real configured tunnel is required; no Cloudflare score is inferred from source configuration. This source change cannot affect the currently running orchestrator image until the blocked offline image build is completed and deployed. Ambient HBONE and the four Go-service runtime proof slots remain unsupported and score zero.

- Reviewer follow-up: the first implementation checked the target EndpointSlice only before its 60-second Pod stability loop. Added an in-loop EndpointSlice query and exact Ready UID/count assertion; the fixture was observed RED before the fix and GREEN afterward. Re-ran the updated guarded verifier sequentially on all eight allowlisted services for 30 seconds each. Every service remained Ready with its original image and exact endpoint UID; payment identity/state/image/restart/endpoint assertions passed each time.
