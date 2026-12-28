# QuantumShield: kiểm kê triển khai, PQC, DevSecOps và AI Agent

> Ngày rà soát: 28-12-2026
> Revision repository: `0c4f5e4305187030c1572e85632402ae590dacf5`. Đây là kiểm kê theo bằng chứng hiện có, không phải tuyên bố chứng nhận an ninh hay bảo đảm hệ thống luôn khỏe.

## Kết luận ngắn

QuantumShield có vertical slice đã được triển khai trên EKS theo log và ảnh operator: storefront công khai, NGINX TLS gateway hybrid PQC, Argo CD/GitOps, microservices, AI Agent LangGraph, năm MCP service và Grafana/Prometheus. Trên HEAD `0c4f5e43`, bốn workflow push được GitHub ghi nhận đều thành công. Log operator ngày 28-12-2026 xác nhận bốn Argo Application `Synced/Healthy`, handshake TLS đã xác thực certificate và thương lượng `X25519MLKEM768`, cùng một S3 test version bị Object Lock bảo vệ. Pod `argocd-ecr-credential-refresh` có phase `Succeeded` và Job `Complete 1/1`; trạng thái `0/1` của Pod Job đã kết thúc là bình thường. Ảnh trình duyệt mới cho thấy storefront đã render tại IP hiện tại. Lần `curl.exe` dùng Windows Schannel không hoàn tất TLS handshake (`SEC_E_ILLEGAL_MESSAGE`, HTTP `000`), nhưng ảnh trình duyệt sau đó xác nhận trang vẫn tải được. Trình duyệt hiển thị cảnh báo certificate; đây không phải certificate public-domain.

- Public gateway được cấu hình TLS 1.3 chỉ cho phép nhóm hybrid `X25519MLKEM768`. Việc mở trang HTTPS chứng minh endpoint truy cập được, nhưng tự nó chưa chứng minh phiên AWS thực tế đã thương lượng hybrid group.
- Gateway PQC bảo vệ ingress vào storefront. Chưa có bằng chứng rằng mọi kết nối east-west giữa microservice trong EKS dùng PQC; Istio Ambient pilot không nằm trong AWS overlay đang chạy.
- ML-DSA-65 được dùng để ký/xác minh manifest forensic trong code. Chữ ký không tự chứng minh nguồn dữ liệu đúng hoặc S3 Object Lock/WORM đã enforce như mong đợi.
- WORM đã được kiểm tra trên bucket thật bằng object riêng: default `COMPLIANCE` 30 ngày; version test có retention một ngày và thao tác xóa trả thông báo object được bảo vệ bởi Object Lock. Version test chưa hết hạn, không thử xóa lại trước `2026-12-29T14:39:24Z`.
- AI Agent và MCP có code thật. Local walkthrough đã báo `analysis_source=deepseek` trên dữ liệu synthetic; MCP của walkthrough là fixture trong bộ nhớ. Chưa có bằng chứng DeepSeek đang chạy trên EKS; GitHub remediation vẫn là mock preview.
- Operator ngày 28-12-2026 gửi đầu ra Argo với bốn Application `Synced/Healthy` ở revision `0c4f5e43`. Đây là ảnh chụp tại thời điểm operator chạy lệnh.
- Storefront có thể truy cập qua public NodePort; IP node public không phải Elastic IP và có thể thay đổi khi node bị thay thế.

### Bảng trạng thái theo bằng chứng

| Hạng mục | Có trong code/config | Bằng chứng runtime gần nhất | Kết luận |
|---|---|---|---|
| EKS/microservices | Terraform, manifests, Argo CD | Bốn Application `Synced/Healthy` ở revision `0c4f5e43`; AI orchestrator và năm MCP chạy digest `sha256:b76923e4ba1f5bcb44304d6a26c2fa56486df57a4d9c8a7c04f3b04c73b9339f`. Refresh Job `Complete 1/1`; Pod `Succeeded` | Các workload dài hạn hiển thị Ready theo log operator; Pod Job kết thúc `0/1` là bình thường |
| Public storefront | NGINX NodePort `30443` | Ảnh trình duyệt xác nhận trang render tại `https://3.25.98.192:30443/`; OpenSSL TLS probe thành công; Windows `curl.exe` báo HTTP `000` | Storefront truy cập được tại thời điểm ảnh; curl Windows không hoàn tất TLS. IP có thể đổi, certificate không phải public-domain PKI |
| Hybrid PQC TLS ingress | NGINX/OpenSSL TLS 1.3 + `X25519MLKEM768`, không fallback classical-only | OpenSSL báo `Verification: OK`, hostname SAN đúng và negotiated group `X25519MLKEM768` trên `3.25.98.192:30443` | Đã có bằng chứng runtime hybrid TLS cho endpoint/time cụ thể; trust dùng self-signed certificate được pin từ Secret |
| ML-DSA evidence | FIPS 204 ML-DSA-65 trong `evidence.py` | Chưa đối chiếu receipt AWS mới độc lập | Primitive implement; cần kiểm tra receipt/verify riêng, không suy ra từ WORM test |
| S3 Object Lock/WORM | Bucket versioning và default retention COMPLIANCE 30 ngày | Object test riêng: VersionId được trả về; `get-object-retention` xác nhận COMPLIANCE tới `2026-12-29T14:39:24Z`; delete đúng version bị từ chối vì Object Lock | WORM được chứng minh cho version test và thời điểm này; không suy rộng thành kiểm toán mọi receipt/evidence |
| DevSecOps CI | Nhiều workflow, trong đó có workflow 8-stage | Bốn workflow push gắn với HEAD `0c4f5e43` thành công | CI tương ứng xanh; release publisher/GitOps vẫn có bước operator |
| AI LangGraph/MCP | Graph 7 node, 5 MCP endpoint riêng | Pods từng được operator quan sát Running; chưa có test live MCP flow trên EKS | Đã implement; một số adapter mock, hành động thật cần human approval |
| Monitoring | Grafana/Prometheus manifests | Pod Grafana/Prometheus từng Running | Có UI nội bộ; không mở public NodePort |
| Falco trên AWS | Rules/workflow trong repo | Không thấy Falco/Falcosidekick Pod trong snapshot gần nhất | Runtime detection chưa được chứng minh |

Snapshot EKS trên là ảnh chụp theo thời điểm, không phải kiểm tra liên tục. Object test WORM còn bị khóa tới `2026-12-29T14:39:24Z`; không xóa trước hạn. Incident/containment end-to-end trên EKS và DeepSeek trên EKS vẫn chưa được chứng minh. Lệnh mapping EC2 đã được sửa trong [hướng dẫn thu thập bằng chứng runtime](11-runtime-evidence-closeout.md); phiên Codex vẫn bị proxy cục bộ `127.0.0.1:9` chặn khỏi AWS.

## 1. Kiến trúc và luồng hoạt động

```mermaid
flowchart LR
  Browser[Trình duyệt] -->|HTTPS :30443; TLS 1.3 hybrid được cấu hình| Gateway[NGINX PQC Gateway]
  Gateway --> Frontend[Frontend Boutique]
  Frontend --> Services[Microservices]
  Falco[Falco event nếu runtime được bật] --> Agent[AI Agent / LangGraph]
  Operator[Operator] -->|HITL quyết định| Agent
  Agent --> K8sMCP[k8s-mcp]
  Agent --> ForensicsMCP[forensics-mcp]
  Agent --> ContainmentMCP[containment-mcp]
  Agent --> GitHubMCP[github-mcp]
  Agent --> TrivyMCP[trivy-mcp]
  Agent --> S3[S3 evidence adapter]
  Actions[GitHub Actions] --> ECR[ECR release images]
  ECR --> Argo[Argo CD / GitOps]
  Argo --> EKS[EKS]
  Grafana[Grafana + Prometheus] -. metrics .-> EKS
```

GitHub Actions kiểm tra mã và artifact; publisher, Terraform, render cấu hình AWS và Argo sync là bước vận hành riêng. CI **không** tự `terraform apply`, đẩy ECR release hoặc tự sync production.

## 2. PQC đang nằm ở đâu?

NIST mô tả ML-KEM là cơ chế thiết lập shared secret qua kênh công khai ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)); ML-DSA là chữ ký số dùng xác thực người ký và phát hiện sửa dữ liệu ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)).

| Thuật toán/cơ chế | Vị trí | Tác dụng | Trạng thái và giới hạn |
|---|---|---|---|
| `X25519MLKEM768` (X25519 + ML-KEM-768) | `kustomize/components/pqc-nginx/nginx.conf`; AWS exposure ở `kustomize/overlays/aws/public-frontend.yaml` | TLS 1.3 handshake kết hợp classical X25519 với ML-KEM-768 để thỏa thuận khóa phiên; TLS mã hóa dữ liệu sau handshake. Hybrid bổ sung PQC đồng thời giữ thành phần classical. | Cấu hình gateway chỉ cho phép hybrid group. Không phải Go business code gọi ML-KEM. Cần probe AWS trực tiếp và kiểm tra từng hop khác. |
| ML-DSA-65 (FIPS 204) | `src/ai-agent-orchestrator/qshield/evidence.py`, `qshield/mcp/forensics_server.py` | Ký manifest forensic gắn digest/archive; verifier dùng public-key keyring đã pin để phát hiện manifest bị sửa hoặc signer không được tin cậy. | Chữ ký không mã hóa nội dung, không chứng minh nguồn forensic đúng và không thay WORM. |
| SHA-256 | Manifest/archive digest và approval binding | Phát hiện thay đổi byte, ràng buộc approval với đúng evidence. | SHA-256 không phải thuật toán hậu lượng tử. |
| Istio Ambient/HBONE pilot | `kustomize/components/istio-ambient-pqc` | Thử nghiệm mesh east-west và policy/probe PQC. | Không có trong AWS overlay active đã kiểm kê; không khẳng định mọi hop EKS được bảo vệ PQC. |
| Cloudflare Tunnel `--post-quantum` | Overlay tùy chọn `kustomize/overlays/aws-cloudflare` | Tùy chọn tunnel egress có cơ chế PQC của Cloudflare. | Cấu hình AWS gần nhất có `cloudflare_tunnel_egress_enabled=false`; chưa chạy trong deployment này. |

**Nói chính xác:** có PQC ingress gateway và ML-DSA ký evidence. Chưa có bằng chứng về “mã hóa PQC toàn bộ microservices”, PQC trên mọi service hop, hoặc chứng nhận FIPS 140-3 của module triển khai. Tên algorithm FIPS không đồng nghĩa module đã được chứng nhận FIPS.

Cấu hình/probe gốc ở [PQC spec](../specs/02-pqc-cryptography-and-cbom-spec.md). Local checkpoint từng pass hybrid handshake và reject X25519-only; đây không phải bằng chứng endpoint AWS hiện tại đã thương lượng cùng group. Certificate tự ký/SAN không khớp public node IP cũng khiến trust/hostname verification thất bại; không tắt verify để biến probe thành “pass”.

## 3. DevSecOps: công cụ và kết quả gần nhất

Workflow chính: `.github/workflows/quantumshield-ci.yaml`.

| Stage | Công cụ | Vai trò/gate |
|---|---|---|
| 1. Secret scan | Gitleaks | Tìm secret commit nhầm; phát hiện thì dừng pipeline. Không chép finding value vào issue/log chia sẻ. |
| 2. Workflow/security contract | actionlint, fixture tests, Falco rule validation | Kiểm tra cú pháp GitHub Actions, hợp đồng API/security và cú pháp rules. |
| 3. Orchestrator tests | `uv`, `pytest` | Kiểm tra graph, evidence, API, MCP contracts và approval logic. |
| 4. SAST/crypto guard | Semgrep, custom Go crypto check | Tìm lỗi tĩnh và chặn primitive yếu/không phù hợp policy. |
| 5. Dependency scan | Trivy | Quét lỗ hổng dependency theo policy. |
| 6. Kubernetes/IaC policy | Kyverno CLI, Kustomize, Trivy config | Render manifests, test policy và scan config/IaC. |
| 7. Build/inventory | Docker/Buildx, Go, Trivy, SBOM/CBOM | Build OCI image, scan image, tạo inventory/hash. |
| 8. Provenance/signature | Cosign, in-toto | Ký/verify artifact và provenance trong run; CI key là key tạm, không phải production key. |

Workflow bổ sung kiểm tra Go/.NET, local PQC DAST handshake, Terraform/TFLint, Kustomize/Helm, Kubevious, AWS CNI và AWS foundation. Có workflow không đồng nghĩa kết quả đã pass.

### Kết quả CI đã đối chiếu

### Trạng thái mới nhất đã xác minh

Revision `0c4f5e4305187030c1572e85632402ae590dacf5` là `HEAD` và `origin/main` tại lần rà soát ngày 28-12-2026. Bốn workflow push gắn với commit này đều hoàn tất với kết quả success:

- [QuantumShield PR checks – run 51934317676](https://github.com/Tuananh165-art/QuantumShield/actions/runs/51934317676)
- [QuantumShield local CNI packet checks – run 51934317682](https://github.com/Tuananh165-art/QuantumShield/actions/runs/51934317682)
- [kubevious-manifests-ci – run 51934317697](https://github.com/Tuananh165-art/QuantumShield/actions/runs/51934317697)
- [kustomize-build-ci – run 51934317659](https://github.com/Tuananh165-art/QuantumShield/actions/runs/51934317659)

Kết quả này xác nhận bốn workflow tương ứng trên commit nêu trên. Nó **không** tự publish image, chạy Terraform, chứng minh negotiated PQC, WORM trên S3 hoặc AI/MCP xử lý sự cố thật trên EKS. Publisher và Argo release vẫn là các bước operator-controlled.

### Lịch sử lỗi ở revision cũ

Revision `abc5fe1673e07ff325efc68052a19006e49e2610`:

- [QuantumShield PR checks – run 50972128347](https://github.com/Tuananh165-art/QuantumShield/actions/runs/50972128347): fail ở Gitleaks, có 4 finding; bước sau bị skip. Tài liệu này không chứa nội dung finding.
- [Kubevious manifests – run 50972128319](https://github.com/Tuananh165-art/QuantumShield/actions/runs/50972128319): tool lỗi khi xử lý nguồn Kustomize/panic; summary có 2 source errors, 41 manifest hợp lệ, 0 rule errors.
- [QuantumShield CNI – run 50972126164](https://github.com/Tuananh165-art/QuantumShield/actions/runs/50972126164): workflow fail; chi tiết job không truy xuất được ở lần kiểm kê này.
- [Kustomize build – run 50972128540](https://github.com/Tuananh165-art/QuantumShield/actions/runs/50972128540): success.

Các run trên là lịch sử của revision cũ, không mô tả trạng thái commit hiện tại. Gitleaks findings cần xử lý kín; nếu finding từng là credential thật, xác nhận đã revoke/rotate bằng quy trình secret owner. Không đưa giá trị finding vào tài liệu công khai.

### Release và deploy

`scripts/publish-aws-ecr-images.ps1` là publisher thủ công có scan/signature gates. Terraform có root `terraform/aws/01-persistent` và `terraform/aws/02-ephemeral-eks`; sau đó GitOps/Argo CD cập nhật EKS. CI hiện không tự đổi AWS infrastructure hoặc deploy production.

## 4. AI Agent, LangGraph và MCP

`src/ai-agent-orchestrator/qshield/graph.py` khai báo 7 node:

```mermaid
flowchart LR
  Triage --> Forensics --> Investigation --> Approval
  Approval -->|approved + binding hợp lệ| Containment --> Verification --> Remediation
  Approval -->|reject/invalid| Stop[Stop]
  Forensics -->|evidence lỗi| Stop
  Investigation -->|RCA lỗi| Stop
```

1. **Triage:** kiểm tra event/target theo allowlist.
2. **Forensics:** thu snapshot, manifest/archive và digest; yêu cầu evidence ML-DSA hợp lệ.
3. **Investigation:** tạo RCA theo schema; retry giới hạn cho lỗi transport retryable.
4. **Approval:** LangGraph `interrupt()` chờ người duyệt. Quyết định gắn incident ID, Pod UID, resourceVersion, evidence SHA-256, action và expiry.
5. **Containment:** chỉ sau approval hợp lệ mới yêu cầu cô lập Pod.
6. **Verification:** nếu probe thật chưa chứng minh, trạng thái giữ `APPLIED_UNVERIFIED`; API response không phải bằng chứng traffic đã bị chặn.
7. **Remediation:** hiện tạo **local mock PR preview**, không push PR thật lên GitHub.

| MCP | Port nội bộ | Tool chính | Trạng thái/giới hạn |
|---|---:|---|---|
| `k8s-mcp` | 8000 | `inspect_pod`, `verify_isolation_target` | Đọc target/UID/resourceVersion và trạng thái. |
| `forensics-mcp` | 8001 | `capture_and_sign_pod_forensics`, `verify_forensic_evidence` | Tạo/xác minh receipt; adapter có memory/local và S3, cần kiểm tra WORM live riêng. |
| `github-mcp` | 8002 | `preview_remediation_pr` | Mode hiện tại là mock, không tạo PR trên GitHub. |
| `containment-mcp` | 8003 | `isolate_pod_network`, `release_pod_isolation` | Side effect có approval HMAC và UID/resourceVersion guard; chỉ chạy khi demo chủ động xác nhận. |
| `trivy-mcp` | 8004 | `read_image_scan` | Đọc scan report theo digest; không phải UI. |

MCP dùng bearer token riêng, chỉ nội bộ trong `security-ops`; không public NodePort. Chưa có bằng chứng DeepSeek đang chạy trên EKS. Local synthetic walkthrough đã gọi DeepSeek theo log kiểm thử, nhưng không phải runtime AWS. Không khẳng định RCA production được tạo bởi Bedrock/OpenAI hoặc live threat intelligence. Xem [AI Agent/MCP/DFIR spec](../specs/05-ai-agent-mcp-and-dfir-spec.md) và [observability spec](../specs/06-ai-agent-observability.md).

## 5. UI/Dashboard và cách truy cập

### Storefront public

URL người dùng xác nhận:

Operator đã gửi ảnh storefront tại `https://3.26.195.229:30443/` trong lần kiểm tra trước. IP NodePort có thể đổi khi EC2 node được thay thế; hãy lấy URL mới từ checklist runtime trước khi quay/chụp, không coi IP trong ảnh cũ là endpoint hiện tại.

Đây là public NodePort storefront qua NGINX gateway. IP node public có thể đổi khi EC2 node bị thay thế; không phải Elastic IP. Certificate tự ký/hostname không khớp có thể hiện cảnh báo. Không nhập dữ liệu nhạy cảm khi browser cảnh báo certificate.

### Dashboard nội bộ qua port-forward

Argo CD, Grafana, Prometheus, AI UI và MCP được để nội bộ. Không đổi sang public NodePort chỉ để demo; dashboard quản trị public làm tăng rủi ro. Mỗi lệnh dưới chạy trong **một PowerShell riêng** để tunnel tiếp tục mở.

Mỗi cửa sổ PowerShell là một process riêng nên biến `$ctx` và `$env:KUBECONFIG` không tự truyền sang cửa sổ khác. Chạy block sau ở đầu **từng cửa sổ**, rồi mới mở tunnel:

```powershell
$profile = 'quantumshield-project'
$region = 'ap-southeast-2'
$ctx = 'quantumshield-eks-quantumshield'
$env:AWS_PROFILE = $profile
$env:AWS_REGION = $region
$env:AWS_DEFAULT_REGION = $region
$env:KUBECONFIG = Join-Path $env:LOCALAPPDATA 'Temp\quantumshield-kubeconfig'
if (-not (Test-Path -LiteralPath $env:KUBECONFIG)) { throw 'Không tìm thấy kubeconfig EKS đã tạo.' }
kubectl config use-context $ctx
if ($LASTEXITCODE -ne 0) { throw 'Không chọn được kube context.' }
kubectl get pods -n monitoring
```

Không đặt `--context $ctx` trong lệnh port-forward nếu chưa xác nhận `$ctx` có giá trị trong chính cửa sổ đó. Khi biến rỗng, kubectl có thể hiểu `-n` là giá trị của `--context`, rồi dùng kubeconfig mặc định trỏ sang cluster khác.

Nếu trả `Unauthorized`, chạy `aws login --profile quantumshield-project`, rồi cập nhật context:

```powershell
aws eks update-kubeconfig --name quantumshield --region ap-southeast-2 --profile quantumshield-project --kubeconfig $env:KUBECONFIG --alias quantumshield-eks-quantumshield
```

Mỗi tunnel chạy trong một PowerShell riêng; để cửa sổ đó mở trong lúc dùng dashboard. Vì block bootstrap phía trên đã chọn đúng context, lệnh port-forward không cần `--context`:

```powershell
# AI Incident + HITL và DevSecOps map
kubectl -n security-ops port-forward svc/ai-agent-orchestrator 18080:8080

# Grafana
kubectl -n monitoring port-forward svc/grafana 13000:3000

# Prometheus
kubectl -n monitoring port-forward svc/prometheus 19090:9090

# Argo CD
kubectl -n argocd port-forward svc/argocd-server 18081:443
```

Nếu port-forward báo `context was not found for specified context: -n`, dừng lệnh: `$ctx` rỗng trong cửa sổ hiện tại. Nếu kubectl timeout tới endpoint lạ như `35.198.210.94`, kiểm tra lại `$env:KUBECONFIG` và context; đừng sửa Security Group/EKS endpoint chỉ dựa trên lỗi từ kubeconfig mặc định. Nếu file kubeconfig EKS chưa có hoặc cũ, xác thực AWS project/Region rồi chạy lại `aws eks update-kubeconfig` ở bước trên.

| UI | URL | Nội dung |
|---|---|---|
| AI Incident/HITL | `http://127.0.0.1:18080/ui` | Incident, event source, target UID, evidence/RCA, approval, containment/verification. Cần operator token từ secret file local; không paste token vào tài liệu/chat/ảnh. |
| DevSecOps map | `http://127.0.0.1:18080/devsecops` | 8 stage và link GitHub Actions; đây là trang giải thích/trạng thái, không phải nút chạy pipeline/deploy. |
| Grafana | `http://127.0.0.1:13000/` | Dashboard readiness/response nếu đã provision. Dùng credential trong secret; không in ra transcript. |
| Prometheus | `http://127.0.0.1:19090/` | Targets, query và metrics scrape. |
| Argo CD | `https://127.0.0.1:18081/` | Sync/health/revision của Applications; port-forward giữ tunnel trên loopback. |

MCP không có dashboard riêng. Không port-forward từng MCP trừ lúc debug có kiểm soát.

## 6. Demo an toàn từng bước

1. **Kiểm tra runtime** bằng lệnh sau; xác nhận Applications `Synced/Healthy`, Pods quan trọng `Running/Ready`, và public Service có endpoint. Nếu thấy `CrashLoopBackOff`, `Degraded`, `OutOfSync` hoặc restarts tăng nhanh, ghi nhận đúng trạng thái trước demo.
2. **Mở storefront** tại URL public. Tải trang được không chứng minh hybrid handshake.
3. **Mở DevSecOps map** ở `/devsecops`, bấm link GitHub Actions và trình bày các workflow xanh gắn với revision `0c4f5e43` đã được kiểm tra trong đợt rà soát 28-12-2026. Trước ngày demo, mở Actions để xác nhận run mới nhất của commit hiện tại; không trình bày run cũ như trạng thái mới.
4. **Mở AI Incident UI** ở `/ui`, nhập operator token từ secret file local vào trường password, xem incident/evidence/RCA/status.
5. **Không bấm Approve/Release trên AWS trong demo giới thiệu.** Approve có thể kích hoạt containment thật cho Pod; Release cũng thay đổi trạng thái. Chỉ demo mutation với target test đã chuẩn bị và observer kiểm tra packet/network probe.
6. **Mở Grafana/Prometheus** qua tunnel. Không trình bày alert kernel Falco thực nếu runtime Falco chưa được xác nhận.
7. **Giải thích PQC bằng probe:** cho xem cấu hình NGINX và output negotiated TLS group. Chỉ nói “AWS negotiated X25519MLKEM768” nếu probe live hiển thị group và certificate validation thành công.

Kiểm tra nhanh:

```powershell
kubectl config use-context $ctx
if ($LASTEXITCODE -ne 0) { throw 'Không chọn được kube context.' }
kubectl -n argocd get applications
kubectl get pods -A
kubectl -n pqc-edge get svc qshield-pqc-nginx-public -o wide
kubectl -n pqc-edge get endpoints qshield-pqc-nginx-public
```

Nếu endpoint Service không tồn tại, xem `kubectl -n pqc-edge get svc` để xác nhận tên trước khi kết luận.

## 7. Việc còn lại trước khi gọi là hoàn thiện

1. **Đóng vòng release/deploy:** chạy publisher có scan/signature gates, ghi nhận tag và digest ECR; cập nhật GitOps chỉ bằng digest bất biến; chờ Argo `Synced/Healthy`, rồi kiểm tra Pod imageID khớp digest. Hai CI xanh không làm các bước này tự động.
2. **Chứng minh PQC TLS trên AWS:** dùng certificate có CA trust và SAN đúng; probe TLS 1.3 vào public gateway, lưu negotiated group; chạy negative probe classical-only và xác nhận bị từ chối. Mở trang HTTPS không đủ làm bằng chứng hybrid handshake.
3. **Ổn định ingress theo nhu cầu:** hiện NodePort dùng IP public EC2 có thể đổi. Với demo hiện tại có thể giữ cách này; nếu muốn endpoint bền hơn, so sánh NLB/public DNS và chi phí. Không gắn EIP vào một node rồi coi đó là HA.
4. **Xác minh WORM:** kiểm tra Object Lock/retention; ghi test object; xác nhận VersionId/retention mode/date qua AWS API; dùng object test riêng để kiểm tra thao tác xóa bị từ chối. COMPLIANCE retention khó đảo ngược.
5. **Chứng minh detection và containment:** xác định Falco/Falcosidekick có chạy trong AWS overlay; dùng Pod test, kiểm tra alert provenance, probe traffic trước/sau và xác nhận CNI policy enforcement cùng UID/resourceVersion binding. Không gọi synthetic replay là Falco event; `APPLIED_UNVERIFIED` không đủ.
6. **Provider-backed AI/GitHub:** nếu mục tiêu cần LLM hoặc PR thật, triển khai adapter/secret/egress/IAM và kiểm tra budget, allowlist, approval/HITL. Hiện mock investigator/GitHub preview không phải integration thật đang chạy.
7. **Theo dõi chi phí:** EKS/EC2/EBS/public IPv4 có thể phát sinh phí. Theo dõi AWS Settings > Billing và AWS Billing/Cost Management; giữ cluster trong giai đoạn tiếp tục deploy như đã chọn, rồi cân nhắc teardown sau demo.

## 8. Tài liệu nguồn trong repository

- [System architecture và threat model](../specs/01-system-architecture-and-threat-model.md)
- [PQC cryptography và CBOM](../specs/02-pqc-cryptography-and-cbom-spec.md)
- [AWS FinOps, Terraform và GitOps](../specs/03-aws-finops-terraform-and-gitops-spec.md)
- [DevSecOps 8-stage pipeline](../specs/04-devsecops-8-stage-pipeline-and-policy-spec.md)
- [AI Agent, MCP và DFIR](../specs/05-ai-agent-mcp-and-dfir-spec.md)
- [AI Agent observability](../specs/06-ai-agent-observability.md)
- [Public frontend NodePort](06-public-frontend-nodeport.md)
- [AWS Terraform deploy guide](03-aws-terraform-deploy-guide.md)
- [Thu thập bằng chứng runtime và checklist đóng task](11-runtime-evidence-closeout.md)
