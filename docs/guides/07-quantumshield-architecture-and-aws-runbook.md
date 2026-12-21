# QuantumShield: kiến trúc, PQC, AI Agent và AWS deployment runbook

> Cập nhật: 2026-12-20. Operator đã chia sẻ log `terraform apply` của persistent root: **64 added, 0 changed, 0 destroyed**, kèm outputs cho VPC, evidence S3/KMS và 23 ECR image repositories. Đây là bằng chứng từ terminal log; AWS resources chưa được read-back độc lập trong phiên này. EKS chưa được tạo và chưa có bằng chứng runtime AWS.

## 1. Đánh giá hiện trạng: đã có gì và còn gate nào

| Hạng mục | Đã có trong repo / đã kiểm tra | Chưa được chứng minh |
|---|---|---|
| Microservices | Kustomize/Helm, Dockerfile và EKS manifests; local kind đang chạy các workload trong checkpoint. Profile on-prem chủ ý tắt quảng cáo và không deploy `adservice`. | AWS EKS chưa được tạo. Việc source build hoặc render manifest không chứng minh workload đã chạy trên AWS. |
| AI Agent/MCP | Dịch vụ riêng `ai-agent-orchestrator`, LangGraph, dashboard/API approval, năm MCP server riêng, RBAC, privacy filter, ký receipt và containment có UID/resourceVersion guard. Local tests và mock/replay đã chạy. | LLM, GitHub và WORM adapter ban đầu là mock. AWS S3 Object Lock, provider-backed LLM/GitHub và EKS runtime chưa được kiểm chứng trực tiếp. |
| PQC | Local NGINX handshake thử TLS 1.3 `X25519MLKEM768`, đồng thời xác nhận client chỉ cho X25519 bị từ chối. DFIR dùng ML-DSA-65 để ký manifest. | AWS overlay mặc định có PQC NGINX với image ECR digest-pinned; chưa có Istio Ambient. Cloudflare Tunnel là overlay tùy chọn. Chưa có bằng chứng PQC end-to-end trên AWS. |
| DevSecOps | Workflow CI 8 stage, Terraform validate workflow, publisher, ECR scan gates cho 23 image, SBOM/CBOM, Cosign và Argo CD manifests đã có. Dashboard giữ bản đồ stage và đọc workflow runs public từ GitHub Actions API; nếu API private/rate-limited/offline thì hiện trạng thái fallback. Offline validator checkpoint 2026-12-13: **65 PASS / 0 FAIL / 1 SKIP / 27 BLOCKED**. | Chưa có run GitHub Actions được xác nhận ở hosted runner; publisher/ECR, Terraform AWS, Argo sync và live admission/Falco trên AWS chưa chạy. Dashboard API path chưa được browser E2E xác nhận trong phiên này. |
| Region/deploy inputs | AWS Settings screenshot and CLI confirm project `310649434686` in Sydney, `ap-southeast-2`. Operator log reports state backend initialized and persistent root applied: 64 added, 0 changed, 0 destroyed. Outputs report the evidence bucket, KMS key, VPC, two subnets and 23 ECR image repositories. | Direct post-apply AWS read-back, approved COMPLIANCE retention record, EKS add-on versions, EKS tfvars, local publisher prerequisites, quota/cost review, EKS plan/apply, image publication, GitOps and runtime acceptance remain. |

**Kết luận triển khai:** persistent AWS foundation đã được operator apply theo terminal log với 64 resource tạo mới. Đây chưa phải sign-off cho toàn bộ AWS deployment: EKS chưa được tạo, image chưa được publish/scan trên ECR, và chưa có Argo sync hay AWS runtime proof cho PQC/AI. Terraform persistent root cũng không tự bootstrap secrets hoặc deploy workloads. Trước EKS plan, xác minh add-on versions, operator role, quota/cost và network design theo [AWS deployment handover](03-aws-terraform-deploy-guide.md). AWS acceptance vẫn cần tạo secrets ngoài Git, deploy workloads rồi chạy handshake probe có CA/hostname verification cùng các kiểm thử AI/MCP, policy và CNI; source/local tests chưa chứng minh runtime AWS.

Vì vậy có thể nói QuantumShield đã có một vertical slice local có code, test và runtime evidence cho một số luồng. Chưa thể gọi là đã triển khai hoàn chỉnh trên AWS hoặc “mọi hop đều PQC”. Các gate AWS ở dưới phải được operator hoàn thành và lưu receipt trước khi đưa ra tuyên bố đó.

## 2. Kiến trúc và luồng hoạt động

```mermaid
flowchart LR
  subgraph CI[GitHub Actions - PR, 8 stage]
    SRC[Source + manifests] --> SEC[Secret scan, lint, tests, SAST, SCA]
    SEC --> POL[Kyverno tests + rendered IaC scan]
    POL --> IMG[Build OCI + scan + SBOM/CBOM]
    IMG --> ATT[Sign and verify CI evidence]
  end

  subgraph AWS[AWS - khi operator triển khai]
    ECR[Immutable ECR repositories]
    TF1[Terraform 01 persistent<br/>VPC, S3 Object Lock, KMS, ECR, budget]
    TF2[Terraform 02 ephemeral EKS<br/>private API, Spot nodes, VPC endpoints, IRSA]
    ARGO[Argo CD + Kyverno]
    APP[Online Boutique microservices]
    AGENT[AI Agent orchestrator]
    MCP[k8s / forensics / containment / GitHub / Trivy MCP]
    WORM[S3 Object Lock COMPLIANCE + KMS]
    CNI[AWS VPC CNI NetworkPolicy]
    TF1 --> TF2
    ECR --> APP
    ECR --> AGENT
    TF2 --> CNI --> APP
    ARGO --> APP
    ARGO --> AGENT
    AGENT --> MCP
    MCP --> WORM
  end

  ATT -. CI không tự apply AWS .-> ECR
  PUBLISH[Operator chạy image publisher<br/>sau khi review] --> ECR
  RENDER[Render GitOps workspace<br/>review rồi commit vào GitOps repo] --> ARGO
```

Terraform chia tài nguyên theo vòng đời. `01-persistent` giữ VPC, bucket chứng cứ, KMS, ECR, GitHub read-only OIDC role và budget. `02-ephemeral-eks` tạo EKS, node group, add-ons, endpoint, IAM/IRSA và control-plane logs. EKS API mặc định private; worker egress rộng mặc định bị chặn. Frontend trong AWS overlay là `ClusterIP`, không tự tạo public LoadBalancer.

Sự cố được xử lý theo luồng có kiểm soát:

```mermaid
sequenceDiagram
  participant F as Falco/webhook
  participant O as Orchestrator + LangGraph
  participant K as k8s-MCP (read)
  participant D as Forensics-MCP
  participant H as Operator/HITL
  participant C as Containment-MCP
  participant N as CNI + EndpointSlice
  F->>O: Alert có HMAC, bounded và deduplicated
  O->>O: Redact/filter, điều tra và tạo RCA
  O->>K: Đọc Pod snapshot và UID
  O->>D: Tạo manifest, ký ML-DSA-65, lưu và verify evidence
  D-->>O: Receipt + version/provenance
  O->>H: Yêu cầu approval gắn incident/UID/evidence/action/expiry
  H-->>O: Approve/deny
  O->>C: Chỉ khi approve hợp lệ, patch label có UID/resourceVersion precondition
  C->>N: Quarantine đúng payment Pod
  N-->>O: Probe ingress/egress + EndpointSlice loại target, sibling vẫn Ready
  O-->>H: ISOLATED_VERIFIED chỉ khi toàn bộ verification pass
```

Nếu probe hoặc recheck Kubernetes thất bại, không ghi `ISOLATED_VERIFIED`; workflow giữ trạng thái chưa xác minh để operator xử lý. Agent không được cấp quyền tự do ghi vào Kubernetes: MCP containment chỉ cho phép state transition cụ thể trên payment Pod đã bind.

## 3. PQC: thuật toán làm gì và áp dụng ở đâu

PQC giải quyết hai việc khác nhau: thiết lập khóa phiên cho mã hóa dữ liệu trên đường truyền và ký số để xác minh nguồn gốc/toàn vẹn. Một thuật toán không thay thế thuật toán còn lại.

| Primitive | Vai trò | Cách dùng trong QuantumShield | Không có nghĩa là |
|---|---|---|---|
| **ML-KEM-768, FIPS 203** | KEM để hai đầu thiết lập cùng shared secret qua kênh công khai; secret sau đó làm đầu vào dẫn xuất khóa mã hóa phiên. | TLS 1.3 hybrid group `X25519MLKEM768` trong NGINX PQC endpoint; kết hợp thành phần X25519 cổ điển và ML-KEM-768 hậu lượng tử. Local probe yêu cầu hybrid handshake thành công và X25519-only handshake thất bại. | Không phải mã hóa trực tiếp từng HTTP request, không ký danh tính, không tự bảo vệ service chưa đi qua endpoint này. |
| **ML-DSA-65, FIPS 204** | Chữ ký số hậu lượng tử cho xác thực nguồn ký và phát hiện manifest bị sửa. | Ký canonical forensic manifest; verifier kiểm chữ ký, `key_id`, manifest/archive digest và public-key pin. | Không mã hóa nội dung; cũng không tự chứng minh bucket có WORM hoặc sự cố ban đầu là thật. |
| **SHA-256** | Hash để ràng buộc byte/digest giữa manifest, archive, SBOM/CBOM. | Dùng trong receipt, image inventory và attestation. | Hash không phải chữ ký và tự nó không chứng minh danh tính người tạo. |
| **S3 Object Lock COMPLIANCE** | Giữ nguyên object version trong retention. | AWS forensics adapter dự kiến dùng IRSA, S3 version ID, SSE-KMS và read-back retention. | Không phải thuật toán PQC; không bảo vệ nếu mất/hủy KMS key. COMPLIANCE không thể rút ngắn hoặc xóa version trước hạn. |

Mục tiêu của hybrid key exchange là giảm rủi ro “harvest now, decrypt later”: nếu kẻ nghe lén lưu ciphertext hôm nay, phần ML-KEM được thiết kế để chống máy tính lượng tử quy mô lớn trong khi X25519 giữ thành phần tương thích cổ điển. Mức bảo vệ thực tế vẫn phụ thuộc TLS implementation, combiner, certificate/authentication và cả hai đầu kết nối. Tên FIPS 203/204 chỉ nhận diện thuật toán chuẩn hóa; **không** chứng minh thư viện/container đã được FIPS 140 validated. ML-DSA xác nhận key ký; việc key đó thuộc đúng tổ chức/người nào phụ thuộc key custody và public-key pin.

### Các hop và giới hạn claim

1. **NGINX origin TLS:** code dùng OpenSSL 3.5+ và chỉ cho phép `X25519MLKEM768`. Có local handshake proof, nhưng overlay AWS mặc định đã gồm component này và yêu cầu image ECR theo digest; chưa có bằng chứng runtime AWS.
2. **Cloudflare Tunnel:** `aws-cloudflare` là opt-in, dùng `cloudflared --post-quantum`/QUIC. Cần token, DNS route, Access policy và probe tunnel thật. Nó không tự chứng minh TLS của client tới edge hoặc tunnel tới origin.
3. **Istio Ambient/HBONE:** có cấu hình pilot PQC/SPIFFE riêng và overlay render được. Chưa bật trong AWS overlay mặc định, chưa có HBONE runtime receipt; không suy luận từ NGINX/Tunnel.
4. **Go microservices:** không tự chạy ML-KEM trong business code. Chúng cần được đặt sau gateway/mesh/TLS hop đã kiểm chứng nếu muốn truyền tải PQC.
5. **DFIR signing:** ML-DSA-65 đang được dùng cho manifest; local capture có `local_mock` không chứng minh AWS S3/WORM.

System Quantum Readiness dùng trọng số cố định **80% hạ tầng / 20% ứng dụng + DFIR**. Hạ tầng chia Cloudflare 20%, NGINX 20%, Ambient 40%; ứng dụng gồm bốn Go service 2.5% mỗi service và DFIR signer 10%. Thiếu runtime proof thì slot đó nhận **0 điểm**; source/config reference chỉ tăng inventory coverage. Runtime report phải có ML-DSA signature, trust pin độc lập, đúng deployment/image/subject và chưa hết hạn. Metric là bằng chứng gần nhất được owner pin, không phải live query. Chi tiết contract nằm trong [PQC và CBOM spec](../specs/02-pqc-cryptography-and-cbom-spec.md) và [data/interface contract](../specs/07-data-and-interface-contracts.md).

## 4. AI Agent, LangGraph và MCP

`ai-agent-orchestrator` là service riêng. LangGraph biểu diễn workflow bằng state/checkpoint và điểm dừng HITL; MCP tách quyền theo chức năng:

- **k8s-MCP:** đọc Pod, image, label, UID/resourceVersion và EndpointSlice.
- **forensics-MCP:** canonical evidence, ML-DSA signing/verification, local mock hoặc AWS S3 adapter.
- **containment-MCP:** thay đổi label hẹp, chỉ sau approval và precondition.
- **github-MCP / trivy-MCP:** adapter được tách riêng; trong vertical slice ban đầu GitHub/Trivy có thể là mock/replay.

Luồng graph: nhận Falco event đã xác thực → giới hạn kích thước, lọc/redact và deduplicate → đọc snapshot → phân tích/RCA → tạo và verify evidence → dừng chờ operator → kiểm tra lại approval/Pod → containment → probe packet hai chiều và EndpointSlice → ghi trạng thái. Raw logs không được đưa vào checkpoint/LLM; lỗi privacy hoặc evidence làm workflow fail closed. Approval bind incident, Pod UID, evidence digest, actor, action và expiry. Release là approval riêng.

Với AWS, IRSA cho forensics-MCP chỉ được quyền trên `evidence/*` và KMS key tương ứng. Mặc định worker egress không cho Slack/Discord, LLM API hoặc GitHub provider; không bật secret/provider đó khi chưa thiết kế proxy, egress allowlist, TLS và chi phí. Đây là agent security orchestration có người duyệt, không phải agent tự động remediation không giám sát.

## 5. DevSecOps đang được cấu hình thế nào

Workflow [`quantumshield-ci.yaml`](../../.github/workflows/quantumshield-ci.yaml) có tám stage:

1. Secret scan (Gitleaks).
2. Workflow lint, security contracts và local fixtures.
3. Orchestrator tests từ lockfile.
4. Semgrep rules/SAST.
5. Trivy dependency scan.
6. Kyverno admission tests, render manifests và Trivy IaC/config scan.
7. Build Go/orchestrator OCI, scan digest, sinh SBOM/CBOM/inventory.
8. Ký và verify CI evidence bằng key tạm.

PR workflow có `contents: read`; workflow này không deploy EKS và không push image lên ECR. `terraform-validate-ci` chạy lint/format/validate/mock tests; AWS foundation audit dùng GitHub OIDC role chỉ đọc bucket settings. Operator chạy [ECR publisher](../../scripts/publish-aws-ecr-images.ps1) để build/mirror, scan, và push các digest bất biến; sau đó render GitOps workspace, review và đưa vào GitOps repo. Argo sync là bước operator-controlled. Vì vậy **CI/CD code đã có, nhưng hosted workflow, publisher và Argo release trên AWS chưa được chứng minh**.

## 6. AWS architecture và chi phí

### Tài nguyên hiện Terraform quản lý

| Root | Tài nguyên chính |
|---|---|
| `terraform/aws/01-persistent` | VPC `10.42.0.0/16`, hai subnet/AZ, IGW/route, S3 versioned Object Lock COMPLIANCE, KMS, immutable scan-on-push ECR, GitHub inspection OIDC role, AWS Budgets actual-cost email alerts. S3 evidence bucket và Terraform state bucket là hai bucket khác nhau. |
| `terraform/aws/02-ephemeral-eks` | EKS Kubernetes `1.35`, private API endpoint mặc định, hai Spot `t3a.large` worker (min/desired 2, max 3), VPC CNI policy, EBS CSI gp3/IRSA, control-plane logs 30 ngày, worker SG egress giới hạn, sáu Interface VPC endpoints (S3, STS, EC2, ECR API, ECR DKR, EKS) trên hai AZ. |

Không có NAT Gateway trong cấu hình này; worker cần dùng ECR/VPC endpoints cho pull và AWS APIs. Đây là lựa chọn tránh phí NAT nhưng vẫn có phí Interface endpoint theo AZ và data processing. Worker subnet hiện bật auto-assign public IPv4; security group không cấp general Internet egress. API EKS vẫn private mặc định: operator phải ở mạng có route tới VPC và được phép theo SG, hoặc owner chủ động review cấu hình public API `/32`.

### Tối ưu chi phí đúng với cấu hình hiện tại

- EKS standard-support cluster fee hiện là **$0.10/cluster-hour** (khoảng $73 cho 730 giờ/tháng), chưa gồm node, endpoint, IP, EBS, logs, storage hay traffic. EKS version `1.35` có Standard Support tới **2027-03-27**; kiểm tra lịch hỗ trợ lại trước khi tạo cluster.
- Sáu Interface endpoint nhân hai AZ tương đương 12 endpoint-AZ billing units trong thời gian cluster bật; AWS tính phí theo giờ cho từng AZ và data processed. Không xóa endpoint hoặc rút một AZ chỉ để rẻ hơn nếu chưa sửa egress policies và chạy lại acceptance.
- Spot `t3a.large` có giá biến động, có thể bị thu hồi; dùng cho demo/lab, không phải cam kết capacity/SLA. Xem Spot price, EC2 quota và interrupt behavior trước khi plan.
- Hai worker hiện bật public IPv4 theo subnet config. AWS đang tính phí từng public IPv4 mỗi giờ; với 2 IP đủ 730 giờ, riêng dòng này khoảng $11.68/tháng theo rate $0.008/IP-hour. Xác minh subnet/launch behavior thực tế và region khi estimate.
- Các khoản khác: EBS root/PVC, CloudWatch ingestion/retention, ECR storage/image scans, S3 versions/requests, KMS requests/key, data transfer và optional Cloudflare. Hãy estimate bằng [AWS Pricing Calculator](https://calculator.aws/) theo Region đã xác nhận của AWS Project, số giờ bật thực tế và đúng 2 AZ. Không lấy mức Spot hoặc một con số chung làm tổng bill.
- Terraform tạo actual-cost email alerts ở $5, $10 và mức monthly budget operator chọn (ngưỡng trùng được gộp). **Alert không tự dừng hay giới hạn chi tiêu.** Lịch demo ngắn: giữ `01-persistent`, teardown `02-ephemeral-eks` bằng [FinOps stop guide](04-finops-start-stop-playbook.md), rồi start lại trước demo. Persistent ECR, KMS, S3 và backend state vẫn có chi phí.
- S3 COMPLIANCE retention là quyết định khó đảo ngược: object version không thể xóa/rút ngắn trong thời hạn; KMS key phải còn tồn tại để đọc evidence. Chọn retention theo yêu cầu thật, không dùng `30` ngày mẫu nếu không phù hợp chính sách.

## 7. Runbook triển khai AWS theo thứ tự

### Bước 0 — Điều kiện đầu vào và phạm vi

1. Chọn account, region, owner chịu trách nhiệm chi phí, domain/Cloudflare (nếu public), repository GitOps và thời hạn demo.
2. Chọn profile/role operator có quyền đúng phạm vi. Nhập account ID dự kiến và đối chiếu caller identity trước khi làm theo bất kỳ lệnh mutating nào; không đưa access key/token vào file, log hoặc chat:

   ```powershell
   $accountId = Read-Host 'Expected 12-digit AWS account ID'
   if ($accountId -notmatch '^\\d{12}$') { throw 'AWS account ID must contain exactly 12 digits.' }
   $identity = aws sts get-caller-identity --output json | ConvertFrom-Json
   if ($LASTEXITCODE -ne 0) { throw 'Could not verify the active AWS identity.' }
   if ($identity.Account -ne $accountId) { throw "Active AWS account does not match expected account $accountId." }
   $region = Read-Host 'AWS Project Region from AWS Settings > View all projects > New Project > Overview > Additional Info > Region'
   if ($region -notmatch '^[a-z]{2}(-gov)?-[a-z]+-[0-9]$') { throw 'Enter the confirmed AWS Project Region.' }
   ```

   Xác minh profile/role đã chọn rõ ràng; `get-caller-identity` là lệnh chỉ đọc và không in credential.
3. Đọc [manual handover checklist](06-manual-handover-and-deploy-checklist.md), [AWS deployment guide](03-aws-terraform-deploy-guide.md) và [FinOps playbook](04-finops-start-stop-playbook.md). Guide `03` chứa tfvars đầy đủ, backend IAM, secrets, strict CNI, Argo bootstrap, WORM checks và optional Cloudflare commands; làm đúng phần đó khi bước này dẫn chiếu.
4. Ước tính cost/quota theo vùng, ghi giới hạn dừng demo. Budget alert không thay thế operator giám sát.

### Bước 1 — GitHub OIDC và repository safeguards

1. Protect branch `main`, yêu cầu review và required checks; cấm force-push/xóa branch và giới hạn bypass.
2. Đặt default `GITHUB_TOKEN` read-only. Dùng repository/owner numeric IDs và immutable OIDC subject claims theo GitHub docs, branch cố định. Không dùng AWS access keys trong GitHub Secrets.
3. `github_inspect` role trong Terraform chỉ đọc versioning/Object Lock/encryption config của evidence bucket; **đây không phải** role để CI apply Terraform hoặc push ECR. ECR publishing hiện chạy operator-local.

### Bước 2 — Chuẩn bị Terraform remote state

Hai root không tạo state backend của chính chúng. Operator chuẩn bị riêng S3 backend bucket đã versioning, SSE-S3, Block Public Access và lockfile; giữ backend files ngoài Git, mỗi root một key (`quantumshield/01-persistent/terraform.tfstate`, `quantumshield/02-ephemeral-eks/terraform.tfstate`). Không dùng evidence bucket làm Terraform state và không đưa plan/state lên artifact công khai. SSE-KMS chỉ cần nếu policy yêu cầu key control riêng; các bước và IAM permissions chi tiết ở mục **Bootstrap Terraform state** của guide `03`.

### Bước 3 — Kiểm tra EKS version/add-on và tạo persistent layer

1. Region phải khớp AWS Settings → View all projects → New Project → Overview → Additional Info → Region; Terraform không có Region mặc định. Chọn hai AZ thật trong Region đó. Kubernetes version đang cấu hình là `1.35`. Tra `vpc-cni`, `kube-proxy`, `coredns`, `aws-ebs-csi-driver` tại đúng region/version; không copy phiên bản cũ:

   ```powershell
   $region = Read-Host 'AWS Project Region from AWS Settings > View all projects > New Project > Overview > Additional Info > Region'
   if ($region -notmatch '^[a-z]{2}(-gov)?-[a-z]+-[0-9]$') { throw 'Enter the confirmed AWS Project Region.' }
   foreach ($addon in @('vpc-cni', 'kube-proxy', 'coredns', 'aws-ebs-csi-driver')) {
     aws eks describe-addon-versions --region $region --kubernetes-version 1.35 --addon-name $addon --output json
     if ($LASTEXITCODE -ne 0) { throw "Could not query compatible versions for $addon." }
   }
   ```

2. Trao đổi các giá trị thật vào `terraform/aws/01-persistent/terraform.tfvars` local: bucket name globally unique, retention, hai AZ, GitHub owner/repository + numeric IDs, branch, monthly budget, recipient email. Mẫu đầy đủ ở guide `03`; không commit file.
3. Chạy `terraform fmt -check -recursive terraform/aws`, `terraform init` với backend config, `terraform validate`, `terraform test`; các test hiện tại là mock provider.
4. Tạo `terraform plan`, review toàn bộ resource/cost/account/region/retention, rồi operator mới tự apply `01-persistent`. Guide này không thay approval của owner và assistant không chạy AWS mutation.
5. Read-back S3 versioning, Object Lock COMPLIANCE days, SSE-KMS key, public-access block, ECR repos/tags, budget và Terraform outputs. Chạy workflow `quantumshield-aws-foundation-audit.yaml` thủ công; đó là audit read-only, không deploy.

### Bước 4 — Build, scan và publish image lên ECR

1. Cài tool được publisher yêu cầu: AWS CLI, Docker/Buildx, Git, Cosign, Skaffold, Helm 3 và các công cụ trong guide `03`. Login ECR bằng credential chain của role operator.
2. Chạy publisher theo hướng dẫn; ví dụ:

   ```powershell
   $publishReportPath = Join-Path $env:TEMP ('qshield-ecr-' + [guid]::NewGuid().ToString('N') + '.json')
   .\scripts\publish-aws-ecr-images.ps1 -Region $region -ExpectedAccountId $accountId -Publish -OutputPath $publishReportPath
   if ($LASTEXITCODE -ne 0) { throw 'ECR publish/scan gate failed.' }
   ```

3. Chỉ dùng report có các repo/digest hợp lệ, scan HIGH/CRITICAL hoàn tất và đúng expected account. Mỗi image phải được tham chiếu bằng `repository@sha256:...`, không phải mutable tag.
4. **PQC gateway source path:** publisher/ECR inventory có repo `pqc-nginx`, build từ Dockerfile đã pin, áp scan-on-push và renderer yêu cầu digest bất biến trong AWS overlay. Operator vẫn phải publish/scan image, tạo `qshield-pqc-tls` trong `pqc-edge` từ certificate/key được quản lý ngoài Git, sync workload rồi chạy handshake probe với CA/hostname verification và lưu receipt. Ambient chưa nằm trong default AWS overlay. Không coi source/test/render là runtime proof hoặc tuyên bố mọi hop đã PQC.

### Bước 5 — Tạo EKS ephemeral layer

1. Tạo `terraform/aws/02-ephemeral-eks/terraform.tfvars.json` từ đúng `foundation` output và add-on versions đã tra; `general_https_egress_cidrs=[]`, tunnel disabled trong base path. Giữ private API; operator phải có VPC route/SG. Không bật public API trừ khi cần và đã duyệt `/32`.
2. Dùng `scripts/aws-start.sh` từ WSL/Bash để preview plan trước. Kiểm tra expected account/cluster/region, hai Spot workers, sáu Interface endpoints/AZs, add-ons, security groups, IRSA, EBS và log retention. Sau owner review, chạy lại với `--apply` và gõ confirmation chính xác theo script. Hướng dẫn đầy đủ nằm ở guide `03` và `04`.
3. Cấu hình kubeconfig alias riêng `quantumshield-eks-<cluster>`. Từ mạng được phép, xác minh account, API private endpoint/context, nodes, add-ons `ACTIVE`, IAM/IRSA, EBS CSI, endpoint reachability và quota. Không chạy kubectl với current-context mặc định.

### Bước 6 — Bật NetworkPolicy fail-closed trước khi workload nhận traffic

Terraform đã cấu hình VPC CNI add-on `enableNetworkPolicy=true`; đây chưa đồng nghĩa mode strict. Trước tiên render `scripts/render-aws-forensics-egress.ps1`, review và cài egress policies CoreDNS, EBS CSI, forensics/S3/STS và các policy system cần thiết. Chạy `scripts/check-aws-cni-strict.ps1 ... -PreflightOnly`; chỉ khi preflight pass mới chạy `scripts/set-aws-cni-strict.ps1` với explicit cluster/context/account, rồi `scripts/check-aws-cni-strict.ps1` verifier đầy đủ. AWS docs phân biệt `enableNetworkPolicy` với `NETWORK_POLICY_ENFORCING_MODE=strict`; strict bắt đầu Pod ở default-deny. Không bỏ bước này và không sync app trước khi policy DNS/API/storage đã sẵn sàng.

### Bước 7 — Render GitOps artifacts và giữ secrets ngoài Git

1. Tạo EKS variables theo output `foundation`, cluster name, role ARNs và successful publisher report.
2. Chạy `scripts/render-aws-deployment.ps1` theo guide `03` vào thư mục mới dưới `$env:TEMP`. Renderer kiểm caller account, ECR digest/scan, Terraform outputs, placeholder và source revision. Review full diff, `kubectl kustomize` output và policy scan.
3. Commit generated tree vào owner-controlled GitOps repository sau review; đừng commit account-specific tfvars, state, plan, Cloudflare token hay app Secrets vào project source.
4. Tạo đúng Secrets theo mục **Secret prerequisites before Argo sync** trong guide `03`: orchestrator auth, MCP tokens riêng, approval HMAC key, evidence signing seed/public keyring và Grafana password. Dùng file bảo vệ + `kubectl create secret ... --dry-run=client | kubectl apply -f -` với explicit EKS context. MCP token phải unique; không paste giá trị vào terminal transcript/tài liệu.

### Bước 8 — Bootstrap Argo CD và sync theo thứ tự an toàn

1. Từ generated workspace, cài Argo CD bằng chart/version/hash đã pin và ECR image digest đã publish. Không dùng chart `latest`.
2. Cài Kyverno ECR credential refresh, chạy initial Job, đợi `Complete`; sau đó tạo root Application.
3. Sync `kyverno` trước, chờ controllers/CRD Ready; sync `quantumshield-policies`; xác minh ValidatingPolicy được API server chấp nhận; cuối cùng sync `quantumshield-aws`. Mỗi lần dùng context tường minh.
4. Không sync `aws-cloudflare` hoặc tạo public host cho đến khi Cloudflare token, DNS hostname, Access application/policy, tunnel UDP/7844 egress và origin TLS được review. Base AWS không mở public frontend.
5. Chờ các Argo Applications Healthy/Synced, Deployments available, PVC bound, image digests đúng report, Service/EndpointSlice đúng label và không có quarantined Pod lọt vào selector.

### Bước 9 — Chứng minh AI/DFIR, containment và PQC trên môi trường thật

1. Xác minh forensics-MCP dùng `QS_WORM_MODE=s3`, bucket/key/retention đúng output foundation và IRSA role đúng ServiceAccount; không chứa AWS static key.
2. Tạo **test incident/canary**, không dùng payment data/Pod đang forensic-held. Verify incident/evidence ID, signature ML-DSA-65, exact S3 `version_id`, archive hash, SSE-KMS và COMPLIANCE `retain-until` bằng read-back đúng object version. Lưu receipt đã redacted.
3. Dùng approval operator gắn đúng UID/evidence digest/action/expiry. Xác nhận containment chỉ thay label mục tiêu có precondition; chạy packet probe ingress/egress; xác nhận EndpointSlice bỏ đúng target và sibling Ready tiếp tục phục vụ. Chỉ khi mọi recheck pass mới nhận `ISOLATED_VERIFIED`. Sau đó rehearsal release qua approval riêng.
4. Chạy Kyverno admission probe bằng explicit EKS context. Xác nhận tag-only image bị chặn, digest/non-root pass, containment MCP không thể sửa Pod spec hoặc service ngoài scope. Chạy Falco parser/source validation; chỉ tuyên bố kernel runtime detection sau khi driver load và event receipt thật đã xác nhận.
5. PQC title-level acceptance còn bị chặn bởi live runtime proof: publish và scan image, provision TLS Secret ngoài Git, deploy gateway, chạy handshake với CA/hostname và classical-only rejection, lưu receipt. Nếu bật Ambient, pin versions, cài CNI/ztunnel/istiod và chạy HBONE + SPIFFE allow/deny probe. Với Cloudflare, dùng route riêng qua Access và thu negotiated/runtime proof cho từng hop. Không cộng Quantum Readiness slot nếu thiếu signed owner-pinned runtime report/trust.

### Bước 10 — Frontend và quan sát chi phí

- Mặc định frontend là private `ClusterIP`; truy cập từ operator host đã nối mạng vào VPC bằng `kubectl --context $eksContext -n boutique port-forward svc/frontend 8080:80`, rồi mở `http://127.0.0.1:8080`. Port-forward chỉ dùng được khi máy đó truy cập được private EKS API.
- Nếu cần truy cập ngoài Internet, chọn Cloudflare Tunnel + Access như bước 8, hoặc thiết kế ALB/NLB riêng kèm TLS/auth/rate-limit/cost review. Không mở Grafana hoặc EKS API ra `0.0.0.0/0`.
- Theo dõi AWS Cost Explorer/Budgets và Spot interruption. Actual-cost alert chỉ báo sau khi chi phí phát sinh; nó không tự terminate resource.

### Mở UI điều tra, DevSecOps và Grafana

Orchestrator phục vụ hai trang: `/ui` cho incident/evidence/HITL và `/devsecops` cho sơ đồ tám CI stage, công cụ và luồng release/deploy. Trang DevSecOps là bản đồ source tĩnh; nó **không** gọi GitHub API hoặc hiển thị run status realtime. Muốn xem kết quả run thật, mở tab GitHub Actions của repository owner. Grafana có dashboard `QuantumShield Readiness & Response`; dashboard hiển thị telemetry runtime gần nhất được service expose, còn các slot PQC thiếu proof tin cậy vẫn bằng 0.

#### Local kind

1. Hoàn tất [On-Prem setup](02-onprem-setup-guide.md) để cluster, namespace `security-ops`, orchestrator, Prometheus và Grafana chạy Ready. Code `/devsecops` cần có trong image orchestrator đang chạy; sau khi lấy source mới, build/load/redeploy image theo hướng dẫn đó trước khi mở trang.
2. Terminal PowerShell thứ nhất, chạy port-forward trên loopback:

   ```powershell
   $context = 'kind-quantumshield'
   kubectl --context $context -n security-ops port-forward --address 127.0.0.1 svc/ai-agent-orchestrator 8080:8080
   ```

   Mở `http://127.0.0.1:8080/ui` cho AI incident/HITL hoặc `http://127.0.0.1:8080/devsecops` cho sơ đồ pipeline.
3. Terminal PowerShell thứ hai, mở Grafana:

   ```powershell
   kubectl --context $context -n monitoring port-forward --address 127.0.0.1 svc/grafana 3000:3000
   ```

   Mở `http://127.0.0.1:3000`, đăng nhập username `admin` và mật khẩu Secret `quantumshield-grafana-auth` đã tạo trong bước secrets của On-Prem guide. Chọn dashboard `QuantumShield Readiness & Response`.
4. Pipeline run thật: mở `https://github.com/Tuananh165-art/QuantumShield/actions`, chọn workflow `QuantumShield PR checks`, rồi mở run để xem step log/artifact. Nếu repository chưa nhận commit/workflow hoặc chưa có hosted run, trang Actions chưa thể cung cấp bằng chứng pass.

#### AWS EKS sau khi Argo sync xong

1. Dùng đúng context đã tạo trong guide `03` và kiểm tra trước:

   ```powershell
   kubectl --context $eksContext get pods -n security-ops
   kubectl --context $eksContext get pods -n monitoring
   kubectl --context $eksContext get svc -n security-ops ai-agent-orchestrator
   kubectl --context $eksContext get svc -n monitoring grafana
   ```

   Tiếp tục khi orchestrator/Grafana Ready và Service có endpoint. Với source route mới, phải publish và render lại orchestrator image digest, rồi Argo sync workload để image mới được chạy.
2. Terminal thứ nhất:

   ```powershell
   kubectl --context $eksContext -n security-ops port-forward --address 127.0.0.1 svc/ai-agent-orchestrator 8080:8080
   ```

   Mở `http://127.0.0.1:8080/devsecops` hoặc `/ui`.
3. Terminal thứ hai:

   ```powershell
   kubectl --context $eksContext -n monitoring port-forward --address 127.0.0.1 svc/grafana 3000:3000
   ```

   Mở `http://127.0.0.1:3000` qua loopback; đăng nhập bằng Secret `quantumshield-grafana-auth`. Không tạo public Ingress/LoadBalancer cho orchestrator hoặc Grafana.
4. Dùng GitHub Actions để xem trạng thái CI run. Grafana theo dõi readiness/incident metrics; nó không phải UI thay thế cho run log của GitHub Actions và không tự chứng minh workflow pass.

Port-forward terminals phải tiếp tục chạy khi mở browser; nhấn `Ctrl+C` để dừng. Nếu `kind-quantumshield` hoặc `$eksContext` không tồn tại, hoặc service chưa Ready, URL loopback sẽ không có ứng dụng để hiển thị.

## 8. Go/no-go checklist trước khi tuyên bố triển khai thành công

- [ ] Hai Terraform plan được review; persistent apply xong, S3 Object Lock/KMS/ECR/OIDC read-only được read-back.
- [ ] Publisher scan pass, digest inventory đầy đủ; Generated GitOps tree đã review/commit.
- [ ] EKS API/account/context đúng; add-ons tương thích, CNI policy **strict**, DNS/API/forensics/EBS policies đã probe.
- [ ] Argo/Kyverno/policy/workload healthy; mọi image dùng ECR digest, PVC bound, Secrets ngoài Git.
- [ ] AI Agent local/AWS API hoạt động theo adapter đã chọn; mock được gắn nhãn, không quảng cáo là live provider.
- [ ] Canary evidence có ML-DSA-65 verify, S3 Object Lock COMPLIANCE exact version read-back; approval, containment, packet probe và release đều qua.
- [ ] PQC handshake runtime pass cho từng hop được tuyên bố; classical negative test fail đúng cách. Ambient/Cloudflare chỉ tính nếu probe riêng thành công.
- [ ] Quantum Readiness signed report/trust khớp rollout hiện hành; slot thiếu proof = 0.
- [ ] Cost estimate, alert recipient, giờ stop/start và hậu kiểm tài nguyên được ghi lại.

Chỉ deploy base EKS và thấy Pod `Ready` **không** đạt toàn bộ checklist này. Theo repo hiện tại, các điểm còn phải giải quyết để đạt title-level AWS acceptance gồm: chạy hosted CI, thực hiện operator AWS apply/publish/sync, test live S3 Object Lock/IRSA/containment, và hoàn tất live PQC gateway publish/Secret/deploy/handshake proof (cùng Ambient nếu chọn).

## 9. Rollback, teardown và tài nguyên còn tính phí

1. Dừng Argo sync/change, lưu receipts/diagnostics đã redacted và xác nhận không còn incident cần giữ.
2. Chạy [AWS stop script](../../scripts/aws-stop.sh) ở preview mode, review cluster/account/context và mọi resource sẽ xóa. Chỉ owner tự chạy `--destroy` sau confirmation chính xác. Script dọn Argo Applications trước Terraform để tránh finalizer/ENI leak.
3. Chạy audit trong [FinOps playbook](04-finops-start-stop-playbook.md) cho EKS, node, EBS/PVC, endpoint ENI, security groups và CloudWatch log group.
4. `02-ephemeral-eks` là phần dừng demo. `01-persistent` vẫn giữ S3 Object Lock, KMS, VPC/ECR/GitHub role/budget và tiếp tục có chi phí. Không destroy bucket/key khi object version còn COMPLIANCE retention hoặc evidence cần đọc.

## Tài liệu nguồn và AWS chính thức

- [FIPS 203 ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) và [FIPS 204 ML-DSA](https://csrc.nist.gov/pubs/fips/204/final).
- [Amazon EKS pricing](https://aws.amazon.com/eks/pricing/) và [EKS version support calendar](https://docs.aws.amazon.com/eks/latest/userguide/kubernetes-versions.html).
- [EKS VPC CNI NetworkPolicy, enablement và strict mode](https://docs.aws.amazon.com/eks/latest/userguide/cni-network-policy-configure.html).
- [AWS PrivateLink pricing](https://aws.amazon.com/privatelink/pricing/) và [VPC public IPv4 pricing](https://aws.amazon.com/vpc/pricing/).
- [S3 Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html): COMPLIANCE không thể rút ngắn/xóa object version trước hạn; giữ KMS key để dữ liệu còn giải mã được.
- [GitHub Actions OIDC với AWS](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws).
- [LangGraph interrupts/HITL](https://langchain-ai.github.io/langgraph/concepts/human_in_the_loop/).
