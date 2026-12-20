# Kế hoạch triển khai QuantumShield

## Mục tiêu và ranh giới

Mở rộng Online Boutique thành demo phòng thủ có thể kiểm chứng bằng một vertical slice local trước: event có nguồn gốc rõ → thu thập và xác minh bằng chứng → RCA đã lọc dữ liệu → người vận hành phê duyệt → cô lập đúng Pod qua NetworkPolicy do CNI thực thi. Overlay local phải build chín Boutique app images từ source trong repo và không pull first-party images từ Google Artifact Registry. Sau gate local mới hoàn thiện CI/DevSecOps, PQC/Ambient và Terraform AWS. Terraform AWS là mã hạ tầng; không chạy `apply`, `destroy`, AWS mutation hay `git push` trong phiên này.

Không dùng payload khai thác hoặc secret thật. LLM/GitHub/WORM là adapter giả lập trong slice đầu; ML-DSA-65 signing và Kubernetes/CNI local là thật. `ISOLATED_VERIFIED` chỉ được ghi sau probe ingress/egress trực tiếp thành công, EndpointSlice/Service loại đúng Pod và replica khỏe tiếp tục phục vụ. HBONE là gate riêng sau khi Ambient được bật.

## Trình tự và phụ thuộc

```mermaid
flowchart LR
 P1[1 Hợp đồng và nền local] --> P2[2 LangGraph, MCP, DFIR, approval]
 P1 --> P3[3 DevSecOps, admission, runtime detection]
 P2 --> P4[4 PQC Ambient và Terraform AWS code]
 P3 --> P4
 P4 --> P5[5 Offline automation và regression]
 P5 --> P6[6 Local acceptance và handover]
```

**Đường găng:** hợp đồng UID/evidence/approval → policy CNI và service selectors → ký và xác minh evidence → LangGraph HITL → containment → probes local. CI cloud-safety phải được khóa trước khi fork-enabled workflow có thể thực thi. Không để Phase AWS chặn phát triển code local.

## Các Phase và gate

| Phase | Nội dung | Gate hoàn tất |
|---|---|---|
| **1. Nền local và hợp đồng** | Chốt schema event/evidence/approval; tạo `kustomize/overlays/onprem`; giảm tải boutique nhưng giữ checkout; hai replica payment; selectors active/quarantined; default-deny và các allow rule; cấu hình cluster preflight yêu cầu context local tường minh. | Kustomize render; policy selector audit không còn allow-all áp lên workload được cô lập; offline tests cho schema. Cluster acceptance chỉ bắt đầu khi Docker/cluster local khả dụng. |
| **2. AI security service vertical slice** | `src/ai-agent-orchestrator`: Python 3.14.7, webhook Falco bounded/dedup, LangGraph state machine, privacy gate, local dashboard/HITL và Slack/Discord webhook tùy chọn sau khi operator phê duyệt. Năm MCP server riêng theo RBAC; k8s read-only, forensics API+ML-DSA-65+mock WORM, containment patch có UID/resourceVersion precondition, GitHub/Trivy adapter giả lập. | Pytest chứng minh chữ ký, privacy, approval binding/expiry, stale UID, retry, webhook redaction/URL allowlist và không có mutation khi lỗi; MCP protocol smoke in-process; mock/local/replay gắn nhãn. |
| **3. DevSecOps và runtime policy** | GitHub Actions PR không cloud credential; loại bỏ workflow GKE và GCP release kế thừa; 8-stage security pipeline; SBOM/CBOM, scan, ký/attest; Kyverno policy; Falco rules/canary; aggregate root Kustomize includes lightweight Prometheus/Grafana local observability and Quantum Readiness dashboard. | Workflow lint, policy tests và rule/schema tests offline; PR không chạy GKE deploy/cleanup hoặc GCP release. Không khẳng định Falco kernel runtime nếu driver chưa được cluster xác minh. |
| **4. PQC/Ambient và AWS IaC** | NGINX strict hybrid TLS endpoint; local Nuclei + TLS 1.3 hybrid/classical-negative workflow; Istio Ambient/SPIFFE pilot; Cloudflare Tunnel QUIC/PQ opt-in trong `kustomize/overlays/onprem-cloudflare` và `aws-cloudflare`; CBOM và bằng chứng từng hop; `terraform/aws/01-persistent` và `02-ephemeral-eks`, OIDC/IRSA, S3 Object Lock; boto3 WORM adapter; ECR-mirrored Argo CD, Prometheus/Grafana/cloudflared; GitOps manifests. | Render/format/validate bằng cache; không cloud apply. Workflow local chỉ kiểm tra image/config trong repo; hybrid/classical negative handshake, Cloudflare tunnel, HBONE và managed WORM chỉ PASS sau probe thực tế tương ứng. Ghi rõ BLOCKED khi thiếu môi trường/provider. |
| **5. Kiểm chứng offline và kịch bản** | `scripts/validate-all-local.ps1` và script demo/reset an toàn; unit/integration regression, fixture same-name/different-UID; docs vận hành. | Chạy được các check có binary/dependency sẵn; báo từng mục `PASS/FAIL/SKIP/BLOCKED`, không tự tải phụ thuộc hoặc gọi cloud. |
| **6. Nghiệm thu local và handover** | Dựng cluster CNI local chuyên dụng; chạy Boutique hai replica, service orchestrator và canary/replay; thu bằng chứng kết quả và hoàn thiện checklist AWS do chủ repo tự chạy. | Probe thật chứng minh đúng Pod bị chặn hai chiều và sibling phục vụ; không đụng GKE context. Chỉ handover AWS, dừng trước mọi cloud mutation. |

## Quyết định triển khai và an toàn

- `shoppingassistantservice` tiếp tục là trợ lý sản phẩm; agent điều phối sự cố là deployment mới.
- Cluster nghiệm thu local dùng kind Kubernetes 1.35.0 với node image digest cố định; kubectl phải nằm trong minor 1.34–1.36 và CI cài client 1.35.11 sau khi kiểm tra SHA-256; Helm v4.3.3 được pin cho bootstrap; chart OCI Cilium 1.20.5 phải qua Cosign identity/issuer verification và cài bằng manifest digest, kindnet bị tắt để mọi NetworkPolicy local do Cilium thực thi.
- AWS EKS bật VPC CNI NetworkPolicy và phải đặt `NETWORK_POLICY_ENFORCING_MODE=strict` trên `aws-node` trước khi sync workload. Managed add-on schema không nhận biến strict này, nên operator dùng `scripts/set-aws-cni-strict.ps1` sau provisioning: policy/account/context preflight, rollout, rồi verifier đầy đủ. Chạy lại verifier sau mỗi lần nâng cấp add-on.
- Quarantine là nhãn trạng thái được bảo vệ. GitOps sở hữu policy cố định; tất cả policy allow và Service selector phải loại Pod quarantine. Không dựa vào một NetworkPolicy deny riêng vì policy là additive.
- Mọi containment bind incident, approval, evidence digest, cluster, namespace, Pod name, UID và `resourceVersion`. Deployments giữ selector ổn định; fixture thay thế cùng tên không thuộc selector của Deployment.
- Không giả chữ ký. Dùng thư viện ML-DSA-65 FIPS 204 có hỗ trợ thực; thiếu backend/key thì fail-closed. Adapter WORM giả lập không được gọi là Object Lock verified.
- Cluster mutation chỉ qua biến/flag bắt buộc `--context` và allowlist tên context local. Guard kiểm tra HTTPS loopback và từ chối kubeconfig credential `exec`/`auth-provider`, bearer token, tokenFile và basic auth để context cloud đi qua tunnel loopback thông thường cũng không được chấp nhận; không gọi API trong bước preflight.
- Argo CD v3.6.4 is isolated in its own immutable, scan-on-push ECR repository. The publisher verifies the official keyless Cosign workflow identity, selects the signed linux/amd64 manifest for EKS workers, and uses Docker Buildx imagetools with a post-copy digest comparison before the exact-digest scan gate.
- Bảo toàn thay đổi đang có ở `.gitignore`, `README.md`, `PLAN.md`, `TASKS.md`, `docs/guides/`, `docs/specs/`; không reset, stage, commit hoặc push các file này.

- On-prem WORM stays an explicit mode choice: memory is only the local mock; minio uses an operator-managed S3-compatible service over internal HTTPS and accepts an incident only after exact-version COMPLIANCE retention verification. AWS stays on the separate IRSA/S3/KMS adapter. The optional MinIO overlay does not provision the storage server or claim encryption-at-rest verification.

## Ma trận rủi ro

### AWS Kyverno chart source

Kyverno chart 3.10.0 is now defined as a separate immutable ECR Helm OCI artifact, pinned to the official package SHA-256 by the publisher. The publisher renders the checked package with CRDs and requires Trivy 0.61.1 to pass a HIGH/CRITICAL config scan before push; `ExistingTag` repeats the render and scan after verifying the pulled package hash. Self-managed Argo CD receives a renewable ECR token through a six-hour IRSA CronJob and a namespaced Role restricted to the one repository Secret. The operator handover requires a successful initial refresh before root Application creation. Terraform plan/provider checks, chart publication, OCI round-trip, CronJob execution, and Argo reconciliation are still outstanding; no cloud or Kubernetes mutations were performed.

### AWS GitOps rendering gate

The deployment guide consumes the publisher JSON report and both Terraform roots' read-only outputs through `scripts/render-aws-deployment.ps1`. The renderer revalidates caller account, all 22 ECR release-tag-to-digest mappings, and current completed HIGH/CRITICAL scans, binds AWS account/region to the Terraform foundation and EKS cluster, and fills image/AWS/Git placeholders only in an external generated workspace. It rejects unresolved placeholders and refuses to overwrite an existing destination. The generated tree requires operator review and a commit to the owner-controlled GitOps repository before Argo bootstrap. Renderer execution, Terraform state reads, ECR/STS checks, Kustomize rendering, scans, and cluster/AWS acceptance remain outstanding.

| Rủi ro | Hệ quả | Phòng ngừa / fallback |
|---|---|---|
| Docker Engine hoặc local cluster unavailable | Không tạo được cluster kind/Cilium | Failing closed là điều kiện bắt buộc: không đổi sang GKE/EKS và không giả lập packet acceptance. Trạng thái hiện tại 2026-12-13: Docker Engine và kind/Cilium local đang chạy; tiếp tục dùng dedicated kubeconfig, giữ nguyên Pod đang quarantine cho đến khi incident đóng và evidence được bảo toàn. |
| NetworkPolicy additive hoặc allow-all sót | Pod quarantine vẫn liên lạc | Render/audit mọi policy và Service selector; kiểm tra packet hai chiều trên CNI thật. |
| Context kubectl trỏ GKE | Ghi nhầm workload thật | Mọi script bắt buộc context allowlist; không dùng current-context mặc định. |
| Pod UID đổi trước khi patch | Cô lập nhầm replica | JSON Patch/test preconditions trên UID, resourceVersion, label state. |
| Lỗi signer/key hoặc manifest đổi | Chuỗi bằng chứng không đáng tin | Verify trước approval; fail-closed; ký bytes canonical, ghi key id. |
| Falco/eBPF không được kernel hỗ trợ | Không có alert runtime thật | Health/preflight; synthetic replay có nhãn, không tuyên bố runtime PASS. |
| Prompt injection/PII trong log | Rò dữ liệu hoặc hành động không hợp lệ | Size cap, allowlist/redaction, delimiter untrusted; LLM không có tool ghi. |
| MCP credential/quyền quá rộng | Agent vượt ranh giới service | MCP tách process/ServiceAccount, namespace RBAC, network restriction và tool contract. |
| SQLite checkpoint chứa dữ liệu nhạy cảm | Lộ raw logs/PII | Chỉ lưu redacted state/references; giới hạn quyền PVC; strict deserialization. |
| Dependency Python mới không tương thích runtime | Image/test không build | Dùng Python 3.14.7 digest đang dùng trong repo và dependency exact; lock/hash; kiểm tra offline; không dùng transitive LangGraph từ shopping assistant. |
| EKS/Spot/IPv4 đổi giá hoặc support | Dự toán sai/cluster gián đoạn | Chỉ ghi giá với ngày và nguồn; không cam kết tổng chi phí; vận hành stop/start thủ công. |
| PQC Ambient còn experimental hoặc đổi version | Không có negotiation trên mọi hop | Pin chart/image; phân biệt probe NGINX, Cloudflare, HBONE; không suy diễn giữa các chặng. |
| Workflow upstream có quyền GKE | Fork PR gây deploy/cleanup | Khóa/cô lập workflow deploy kế thừa trước khi bật CI cho fork; không cấp credential cho PR. |
| Cache tool thiếu | Validation không thể chạy offline | Trả `BLOCKED` kèm tool và lệnh còn thiếu; không fetch tự động. |

## Cấm triển khai cloud thật

Trong phiên này không chạy `terraform apply`, `destroy`, `import`, AWS CLI mutation, `kubectl apply`/Helm/Istio vào GKE/EKS, không tạo tài nguyên cloud và không `git push`. Terraform được format/validate/render offline nếu provider cache đã có. Chỉ chủ dự án thực hiện triển khai cloud sau khi nhận handover và tự xem plan.
