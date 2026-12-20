# Kiến trúc hệ thống và mô hình đe dọa

## Phạm vi và mức độ tin cậy của bằng chứng

Đặc tả mô tả cấu hình trong repo tại thời điểm cập nhật, không chứng minh hành vi của cluster. `kustomize/overlays/onprem` là lát local mặc định: bỏ `adservice` và `loadgenerator`, giữ checkout, gắn nhãn `network-state=active`, chạy hai replica `paymentservice`. `security-ops` được render/deploy riêng cùng profile demo. Cilium phải là CNI thật có NetworkPolicy enforcement để kết quả cô lập được công nhận. AWS overlay dùng EKS 1.35, VPC CNI NetworkPolicy strict và digest ECR sau khi renderer điền giá trị.

Các mệnh đề runtime sau chỉ được nâng thành PASS sau khi lưu receipt/đầu ra tương ứng: CNI chặn ingress và egress; service/EndpointSlice loại đúng UID; replica còn lại vẫn phục vụ; Hybrid TLS thương lượng đúng nhóm và từ chối classical-only; Falco phát hiện syscall; Istio Ambient áp dụng SPIFFE; S3/MinIO thực thi retention bất biến. Static manifest hoặc test fixture không thay thế những phép đo đó.

## 1. Sơ đồ kiến trúc năm lớp

```mermaid
flowchart TB
  subgraph L1[1. Ứng dụng và workload]
    FE[Online Boutique frontend]
    APP[Cart / checkout / payment x2 / catalog / currency / email / recommendation / shipping]
  end
  subgraph L2[2. Mạng và danh tính workload]
    EDGE[Cloudflare Tunnel tùy chọn]
    GW[NGINX TLS 1.3 hybrid PQC tùy chọn]
    CNI[Cilium local hoặc VPC CNI AWS]
    MESH[Istio Ambient và SPIFFE pilot]
  end
  subgraph L3[3. Phát hiện và policy]
    HONEY[Honey-Secret marker]
    FALCO[Falco modern_ebpf + Sidekick]
    KYV[Kyverno admission]
    PROM[Prometheus / Grafana]
  end
  subgraph L4[4. AI điều phối và giao diện vận hành]
    ORCH[AI Agent riêng: webhook, LangGraph, HITL UI]
    MCP[K8s / Forensics / GitHub / Containment / Trivy MCP]
    PRIV[Redaction, allowlist, untrusted-log boundary]
  end
  subgraph L5[5. Bằng chứng và hạ tầng]
    SIGN[ML-DSA-65 + SHA-256 manifest]
    LOCAL[MinIO Object Lock hoặc mock ghi nhãn]
    AWS[S3 Object Lock + KMS qua IRSA]
    TF[Terraform persistent + ephemeral]
    GIT[GitOps Argo CD]
  end
  FE --> APP
  EDGE --> GW --> FE
  APP --> CNI --> MESH
  HONEY --> FALCO --> ORCH
  KYV --> APP
  PROM --> ORCH
  ORCH --> PRIV --> MCP
  MCP --> SIGN --> LOCAL
  SIGN --> AWS
  TF --> AWS
  GIT --> APP
```

## 2. Mạng North-South, East-West và SPIFFE

```mermaid
flowchart LR
  U[Client] -->|HTTPS / TLS 1.3| CF[Cloudflare Edge tùy chọn]
  CF -->|Tunnel QUIC/PQ tùy client và edge| TD[cloudflared]
  TD -->|Origin TLS được cấu hình riêng; không suy ra PQC| NG[NGINX :8443]
  NG --> FE[frontend]
  FE -->|Service TCP| Z1[ztunnel / HBONE tùy chọn]
  Z1 -->|SPIFFE principal + AuthorizationPolicy| SVC[backend service]
  PROBE[Pod probe] -->|Pod IP và ClusterIP positive/negative controls| CNI[Cilium hoặc VPC CNI]
  CNI -->|network-state=quarantined bị deny| Q[Pod mục tiêu]
  CNI -->|network-state=active còn allow theo policy| SIB[Replica khỏe]
  F[Falco/Sidekick] -->|HTTPS webhook đã xác thực| O[Orchestrator]
  O -->|MCP token theo service| M[MCP server]
```

North-South TLS được xác thực bằng CA/hostname trong probe local. Cloudflare client-edge, tunnel và origin là ba đoạn khác nhau; chỉ đoạn có kết quả handshake/transport đo được mới được ghi PQC. East-West NetworkPolicy do CNI thực thi độc lập với Istio AuthorizationPolicy. SPIFFE chưa được coi là bằng chứng thay thế CNI packet probe. Canary bypass tường minh cho kubelet/monitoring phải nằm ngoài workload bị quarantine và có test riêng.

## 3. On-Prem và AWS

```mermaid
flowchart LR
  subgraph ON[On-Prem / local]
    DEV[Windows + Docker Desktop hoặc Ubuntu]
    KIND[kind K8s 1.35]
    CIL[Cilium 1.20.5; kindnet tắt]
    OB[ Boutique + security-ops ]
    MINIO[MinIO WORM opt-in]
    DEV --> KIND --> CIL --> OB
    OB --> MINIO
  end
  subgraph CLOUD[AWS, chỉ operator triển khai sau review]
    TF1[01-persistent: VPC, KMS, S3 WORM, OIDC]
    TF2[02-ephemeral-eks: EKS 1.35, Spot, VPC CNI policy]
    ECR[ECR mirror theo digest]
    ARGO[Argo CD GitOps]
    S3[S3 Object Lock + KMS]
    TF1 --> TF2 --> ECR --> ARGO
    ARGO --> S3
  end
  ON -. source/config chung, không chia sẻ state .-> CLOUD
```

Local và AWS không chia sẻ kubeconfig, credentials hay Terraform state. Mặc định AWS không có tunnel Cloudflare; egress tunnel là overlay opt-in. Trong phiên phát triển, chỉ được đọc/format/validate/render offline theo môi trường cho phép; không chạy `terraform apply/destroy/import`, AWS mutation, Kubernetes deploy lên AWS hoặc `git push`. AWS runtime acceptance thuộc checklist operator.

## 4. Sequence: phát hiện đến cô lập và PR

```mermaid
sequenceDiagram
  participant P as paymentservice/canary
  participant F as Falco + Sidekick
  participant O as AI Agent / LangGraph
  participant D as Forensics MCP
  participant W as WORM adapter
  participant H as Operator UI
  participant C as Containment MCP
  participant K as Kubernetes API + CNI
  participant R as Operator packet-probe script
  participant A as API + k8s-MCP verifier
  participant G as GitHub MCP
  P->>F: Synthetic honey marker access / Falco event
  F->>O: Authenticated, size-bounded webhook; dedup window 60s
  O->>D: Capture Pod snapshot by namespace/name/UID
  D->>K: Read Pod, logs and related Events (read-only)
  D->>D: Pin UID/resourceVersion, hash bounded artifacts
  D->>D: Sign canonical manifest with ML-DSA-65
  D->>W: Store evidence and request immutable retention
  W-->>D: Read-back version, hash, signature and retention receipt
  D-->>O: Verified evidence receipt or fail-closed error
  O->>O: Redact PII; wrap logs as untrusted; create structured RCA
  O->>H: Pending decision bound to incident, Pod UID, digest and expiry
  H->>O: Approve or reject with operator authentication
  O->>C: Deterministic action + exact target preconditions
  C->>K: Patch quarantine label only if UID/resourceVersion match
  K-->>C: Patch result
  C-->>O: APPLIED_UNVERIFIED; label alone is not proof
  O->>O: LangGraph live-verification adapter remains APPLIED_UNVERIFIED pending operator probe
  O->>G: Create local remediation preview; real PR needs a configured provider
  R->>K: Probe ingress/egress and positive controls over Pod IP/ClusterIP
  R->>A: Submit operator isolation report
  A->>K: k8s-MCP checks target UID/RV, EndpointSlice and healthy sibling
  K-->>A: Current target and endpoint state
  A-->>R: ISOLATED_VERIFIED only if packet probes and API checks pass
```

## Threat model: STRIDE và MITRE ATT&CK

Các kỹ thuật ATT&CK là hành vi tham chiếu để thiết kế kiểm soát, không khẳng định hệ thống đã bị tấn công. Bảng ánh xạ mỗi dòng tới một kỹ thuật cụ thể; hiệu lực của policy cần fixture hoặc runtime probe phù hợp.

| STRIDE | ATT&CK | Kịch bản và ranh giới | Kiểm soát trong repo | Bằng chứng cần có / giới hạn |
|---|---|---|---|---|
| Spoofing | [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) | Request vào frontend lợi dụng dịch vụ lộ ra | Không publish backend; edge/gateway tùy chọn; app validation | DAST trên gateway có scope local; không chứng minh app không có RCE |
| Spoofing | [T1610 Deploy Container](https://attack.mitre.org/techniques/T1610/) | Principal deploy workload trái policy | Kyverno deny image digest/non-root/network policy violations | Kyverno fixture và audit effective policy; không chặn cluster-admin |
| Tampering | [T1525 Implant Internal Image](https://attack.mitre.org/techniques/T1525/) | Image tag mutable hoặc image không tin cậy vào cluster | Digest mirror, Cosign verification/admission | Signature identity/issuer và digest khớp; chưa thay thế provenance review |
| Tampering | [T1689 Downgrade Attack](https://attack.mitre.org/techniques/T1689/) | Peer hạ cấp negotiated crypto | Strict NGINX chỉ cho hybrid group; TLS 1.3 | Hybrid pass và classical-only fail với hostname/CA verify |
| Repudiation | [T1070.004 File Deletion](https://attack.mitre.org/techniques/T1070/004/) | Xóa hoặc sửa artifact/log sau sự cố | Hash + ML-DSA manifest, versioned Object Lock COMPLIANCE | Đọc lại đúng version/retention; mock receipt không phải WORM thật |
| Repudiation | [T1562.001 Impair Defenses: Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/) | Tắt sensor/rule hoặc sửa telemetry | Rule validation, pinned config/image, sensor health monitoring | Rule syntax không chứng minh driver đang bắt syscall |
| Information disclosure | [T1552.007 Container API](https://attack.mitre.org/techniques/T1552/007/) | SA token đọc Secret hoặc dữ liệu namespace ngoài nhiệm vụ | SA riêng, Role theo namespace, không cấp Secret verbs | Authorization review/test; forensics reader vẫn thấy log/event trong namespace `boutique` |
| Information disclosure | [T1613 Container and Resource Discovery](https://attack.mitre.org/techniques/T1613/) | Workload khám phá tài nguyên và topology | Read API chỉ ở MCP cần thiết; NetworkPolicy egress hẹp | RBAC denial và packet policy probe; không ngăn dữ liệu qua quyền vốn được cấp |
| Information disclosure | [T1530 Data from Cloud Storage](https://attack.mitre.org/techniques/T1530/) | Principal đọc evidence object ngoài prefix | IRSA giới hạn bucket/prefix, S3 public access block, KMS | IAM policy review và AWS authorization test do operator; chưa xác minh runtime |
| Denial of service | [T1496 Resource Hijacking](https://attack.mitre.org/techniques/T1496/) | Pod tiêu thụ CPU/memory để gây cạn node | requests/limits phải khai báo; quotas và alerts | Nhiều Boutique workload hiện chưa khai báo requests/limits; chưa nghiệm thu capacity |
| Elevation of privilege | [T1611 Escape to Host](https://attack.mitre.org/techniques/T1611/) | Container dùng privileged/hostPath/kernel path | Kyverno non-root, drop capabilities, seccomp, no host mounts | Admission fixtures; runtime/kernel escape ngoài phạm vi kiểm chứng offline |
| Execution | [T1609 Container Administration Command](https://attack.mitre.org/techniques/T1609/) | API/kubelet exec hoặc command vào container | Tách ServiceAccount, không cấp pods/exec cho MCP; Falco detection | RBAC/manifest review và audit event; Falco driver cần kiểm tra thực tế |
| Lateral movement | [T1021 Remote Services](https://attack.mitre.org/techniques/T1021/) | Pod xâm nhập gọi service ngang | Default-deny NetworkPolicy; allow theo caller/port; SPIFFE pilot | CNI probes cả Pod IP và ClusterIP; manifest alone không chứng minh enforce |
| Exfiltration | [T1041 Exfiltration Over C2 Channel](https://attack.mitre.org/techniques/T1041/) | Pod gửi dữ liệu tới endpoint không phê duyệt | Egress deny-by-default, DNS/API/store allowlist | Probe negative/positive và log flow; ngoại lệ tunnel/AWS endpoints được giới hạn riêng |
| Initial access / execution | [T1552.004 Unsecured Credentials: Private Keys](https://attack.mitre.org/techniques/T1552/004/) | Private signing key lộ trong image/log/checkpoint | Secret mount ngoài repo, tmpfs/secret manager, no key in logs | Secret scan và volume review; rotation/revocation vẫn cần runbook |

## Phân bổ tài nguyên và giới hạn cụm

Số liệu dưới đây là **resource requests/limits được khai báo** trong `kustomize/base`; `onprem` và `aws` kế thừa các giá trị đó. Đây không phải usage đo. Deployment mặc định là 1 replica; overlay local/AWS đặt `paymentservice` thành 2.

| Profile / workload | Replica/Pod | CPU request / limit mỗi Pod | RAM request / limit mỗi Pod | Storage | Trạng thái |
|---|---:|---:|---:|---:|---|
| `frontend` | 1 | 100m / 200m | 64Mi / 128Mi | — | Base Deployment |
| `cartservice` | 1 | 200m / 300m | 64Mi / 128Mi | — | Base Deployment |
| `checkoutservice` | 1 | 100m / 200m | 64Mi / 128Mi | — | Base Deployment |
| `paymentservice` | 2 | 100m / 200m mỗi Pod | 64Mi / 128Mi mỗi Pod | — | Hai replica để giữ sibling khỏe khi quarantine |
| `productcatalogservice` | 1 | 100m / 200m | 64Mi / 128Mi | — | Base Deployment |
| `currencyservice` | 1 | 100m / 200m | 64Mi / 128Mi | — | Base Deployment |
| `emailservice` | 1 | 100m / 200m | 64Mi / 128Mi | — | Base Deployment |
| `recommendationservice` | 1 | 100m / 200m | 220Mi / 450Mi | — | Base Deployment |
| `shippingservice` | 1 | 100m / 200m | 64Mi / 128Mi | — | Base Deployment |
| `redis-cart` | 1 | 70m / 125m | 200Mi / 256Mi | — | Redis sidecar service trong base |
| `ai-agent-orchestrator` + OTel sidecar | 1 Pod / 2 containers | 25m + 25m requests; 500m + 200m limits | 64Mi + 32Mi; 256Mi + 128Mi | PVC 256Mi | Khai báo ở `security-ops.yaml` |
| Mỗi MCP: k8s, forensics, GitHub, containment, Trivy | 1 mỗi service | 25m request; 500m limit | 64Mi request; 256Mi limit | — | Khai báo ở `security-ops.yaml` |
| Prometheus / Grafana, Falco, Cilium, Istio, MinIO | Theo chart/DaemonSet | Giá trị chart cần render để lấy chính xác | Giá trị chart cần render | PVC tùy overlay | Không cộng vào budget cho tới khi chart values được chốt |
| AWS workers | 2 ban đầu, tối đa 3 Spot `t3a.large` | Không phải Kubernetes request | Mỗi instance 2 vCPU / 8 GiB raw | EBS theo launch template | Allocatable thấp hơn raw do OS, kubelet và DaemonSets |

Tổng requests của Boutique mặc định sau khi bỏ adservice/loadgenerator và đặt hai replica payment là **1,170m CPU / 996Mi RAM**; tổng limits là **2,225m CPU / 1,858Mi RAM**. Con số trước thay đổi replica (một payment) là 1,070m / 932Mi requests và 2,025m / 1,730Mi limits. Security-ops request đã biết tối thiểu: 175m CPU và 416Mi RAM cho orchestrator, OTel cùng năm MCP, trước system workloads/chart daemon. MinIO, monitoring, Falco, Cilium, Istio và storage provisioner cần cộng thêm theo manifest/chart render của profile thực tế. On-Prem mục tiêu 4 vCPU/8 GiB và AWS hai node 4 vCPU/16 GiB raw là mục tiêu bố trí, không phải kết quả benchmark.

Với EC2 `t3a.large`, EC2 công bố 3 network interfaces và 12 IPv4 addresses/interface. Ở secondary-IP mode mặc định, công thức EKS `(ENI × (IPv4/interface − 1)) + 2` cho `3 × (12 − 1) + 2 = 35` Pod slots/node; `+2` tính CNI và kube-proxy dùng host networking. Con số này là giới hạn địa chỉ mạng lý thuyết, không phải capacity bảo đảm. Prefix delegation/managed-node-group cap có thể thay đổi giá trị thực; phải đọc `maxPods`, allocatable resources, CNI mode, subnet free IPs và DaemonSet count trên node trước triển khai. Với 2–3 workers, lý thuyết secondary-IP tối đa là 70–105 slots toàn cụm trước mọi scheduler/resource constraints.

### Điều kiện nâng mức nghiệm thu

1. Render từng overlay bằng đúng tool version đã pin; lưu output hash và danh sách Pod/Service/NetworkPolicy.
2. Trên local Cilium, probe TCP tới Pod IP và ClusterIP với positive controls; xác minh UID, IP, container ID, readiness, restart count, EndpointSlice và sibling sau probe.
3. Chỉ `ISOLATED_VERIFIED` khi ingress/egress bị chặn thật ở target, endpoint bị loại và sibling vẫn sẵn sàng. Lỗi/timeout cho trạng thái `APPLIED_UNVERIFIED`.
4. Ghi riêng kết quả Falco kernel, Hybrid TLS, HBONE/SPIFFE và WORM provider; một check không đại diện cho hop khác.
5. AWS capacity review đọc `kubectl describe node`/`allocatable`, `maxPods`, CNI NetworkPolicy strict và subnet free IP; không dùng ước lượng để tuyên bố AWS đã sẵn sàng.

## Nguồn tham chiếu cho ATT&CK và EKS

- MITRE ATT&CK technique pages: liên kết trực tiếp trong bảng.
- [Amazon EKS: chọn loại instance và xác định maxPods](https://docs.aws.amazon.com/eks/latest/userguide/choosing-instance-type.html).
- [Amazon EC2: thông số instance general-purpose](https://docs.aws.amazon.com/ec2/latest/instancetypes/gp.html).
- EC2 network limits và EKS `maxPods` có thể đổi theo AMI/CNI/configuration; operator cần xác nhận trước deploy.
