# Quyết định kiến trúc (ADR)

Các ADR dưới đây giữ đúng trạng thái triển khai: cấu hình source đã có không đồng nghĩa runtime đã được nghiệm thu. Mọi lệnh AWS mutation, Terraform apply/destroy/import và deploy lên AWS do chủ repo thực hiện thủ công sau review; trong giai đoạn này chỉ kiểm tra local/offline.

## ADR-001 — Tập trung PQC ở hạ tầng, chỉ cập nhật service có lý do

**Trạng thái:** Chấp nhận, theo từng hop và có thể đảo ngược.

### Context

Online Boutique có nhiều service và nhiều runtime. Thay crypto trong từng service làm tăng số lượng thay đổi, điểm lỗi và gánh nặng nâng cấp. Tuy vậy, proxy/mesh không mã hóa thay đổi ở mọi đoạn; origin, nội bộ và bằng chứng số vẫn cần được đánh giá riêng. Một số service Go được cập nhật vì chúng là điểm kết thúc/điều phối mà code chịu trách nhiệm cụ thể.

### Decision

Ưu tiên PQC ở edge/proxy/mesh, thêm endpoint NGINX strict TLS 1.3 dùng Hybrid `X25519MLKEM768`, pilot Istio Ambient và SPIFFE; chỉ nâng các service Go đã chọn theo use case. Lập CBOM từng hop và không cộng điểm readiness nếu mới có cấu hình source mà chưa có handshake/runtime receipt. `ML-DSA-65` dùng để ký manifest DFIR riêng với key lifecycle độc lập.

### Alternatives

- Sửa toàn bộ 11 microservice sang từng thư viện PQC: không đồng nhất runtime và buộc từng nhóm ứng dụng tự quản lý thuật toán/khóa.
- Chỉ bật TLS ở gateway: không bảo vệ East-West và origin bên trong.
- Coi service mesh là bằng chứng cho mọi hop: bỏ sót gateway, tunnel và dữ liệu lưu.

### Trade-offs

Giảm phạm vi sửa ứng dụng nhưng tăng yêu cầu quản trị proxy, chart/version và phép thử end-to-end. Tên thuật toán hoặc OpenSSL build không chứng minh module FIPS validated. Cloudflare edge, Tunnel, origin và HBONE là những hop khác nhau; chỉ báo cáo trạng thái đo được cho từng hop.

### Trả lời phản biện BGK

“Zero-code-change” không được áp dụng tuyệt đối: đây là crypto-agility ưu tiên lớp hạ tầng, có cập nhật app nơi cần. Chúng tôi không tuyên bố bảo vệ end-to-end nếu origin hoặc một hop chưa có receipt. Khả năng tương thích được giải quyết bằng hybrid thay vì pure PQC.

## ADR-002 — Hybrid PQC thay vì chỉ dùng thuật toán hậu lượng tử

**Trạng thái:** Chấp nhận cho endpoint thử nghiệm.

### Context

Việc chuyển đổi PQC cần giữ khả năng tương thích với peer đã hỗ trợ X25519 nhưng chưa hỗ trợ KEM hậu lượng tử. Pure PQC cũng không nên trở thành một điểm tin cậy thuật toán duy nhất trong giai đoạn chuyển tiếp.

### Decision

NGINX thử nghiệm chỉ chấp nhận TLS 1.3 và nhóm hybrid `X25519MLKEM768`. Probe phải kiểm tra CA, lỗi chứng thư và hostname, đồng thời chạy negative control classical-only. Kết quả probe phân biệt negotiated group với certificate validation; nếu handshake/verify lỗi, không tạo receipt PASS.

### Alternatives

- Pure ML-KEM: không giữ thành phần trao đổi khóa truyền thống cho peer transition.
- Cho phép hybrid và classical cùng endpoint: tạo đường downgrade không cần thiết cho endpoint này.
- Chỉ quan sát TLS version: không chứng minh nhóm trao đổi khóa.

### Trade-offs

Client hiện đại và OpenSSL phải hỗ trợ đúng group; certificate trust/hostname phải cấu hình độc lập. Tăng kích thước handshake và phụ thuộc phiên bản TLS stack. Classical-only fail chỉ chứng minh endpoint probe đang strict ở lần đo, không chứng minh mọi edge path đều strict.

### Trả lời phản biện BGK

Hybrid giảm rủi ro tương thích và rủi ro đặt cược vào một primitive duy nhất. Negative control là điều kiện cần để phát hiện cấu hình cho phép classical fallback; kết quả không được khái quát sang Cloudflare hoặc HBONE.

## ADR-003 — Istio Ambient là pilot tùy chọn, không mặc định cho lát local

**Trạng thái:** Chấp nhận có điều kiện; chưa runtime-verified.

### Context

Sidecar Envoy tăng số container và resource overhead mỗi workload. Ambient tách ztunnel ở node và waypoint khi cần, nhưng cấu hình PQC/HBONE và SPIFFE còn phụ thuộc phiên bản/chart và phải xác minh bằng traffic thực.

### Decision

Dùng Istio Ambient làm profile opt-in: chart version pin, ambient CNI/ztunnel/istiod values, strict mTLS và SPIFFE AuthorizationPolicy cho canary. Lát nghiệm thu CNI mặc định dùng Cilium riêng để kiểm tra NetworkPolicy; bật Ambient là gate thứ hai, tránh nhầm CNI policy enforcement với mesh identity.

### Alternatives

- Sidecar cho mọi service: mô hình trưởng thành hơn nhưng tốn memory/CPU và phức tạp khi probe CNI.
- Không dùng mesh: giảm thành phần nhưng không minh họa workload identity/policy L7.
- Coi `COMPLIANCE_POLICY=pqc` là bằng chứng negotiated PQC: không đủ.

### Trade-offs

Profile bổ sung thành phần node-level và một failure domain mới. PQC trên HBONE phải có client/server group evidence, TLS version và SPIFFE authorization result. Rollback là tắt profile/label enrollment và render lại; không thay CNI acceptance.

### Trả lời phản biện BGK

Ambient là pilot có ranh giới và có thể tắt, không phải tiền đề để khẳng định toàn cụm đã PQC. Cilium probe trả lời câu hỏi L3/L4; mesh probe trả lời identity/mTLS; hai báo cáo tách nhau.

## ADR-004 — Terraform persistent/ephemeral tách biệt, EKS Spot, không NAT mặc định

**Trạng thái:** Chấp nhận cho thiết kế và handover, chưa apply.

### Context

Bucket bằng chứng, KMS, OIDC và budget nên sống lâu hơn EKS thử nghiệm. EKS, node group và workload tạo chi phí theo thời gian; NAT Gateway/ALB có thể làm tăng chi phí nền của demo. VPC Zero-NAT làm bootstrap và egress khó hơn, cần endpoint/private mirrors và allowlist.

### Decision

Tách `terraform/aws/01-persistent` (VPC, KMS, Object Lock, IAM/OIDC, budget) khỏi `02-ephemeral-eks` (EKS 1.35, Spot `t3a.large`, add-ons, cluster logging). Mặc định private cluster API và workers; dùng VPC endpoints, ECR mirror theo digest và egress bị giới hạn. Cloudflare Tunnel là overlay opt-in, không tạo public inbound listener. State/backend và input thật do operator tự điền. Trong phiên này chỉ đọc/format/validate; không apply/destroy/import.

### Alternatives

- Một state duy nhất: teardown EKS có thể ảnh hưởng bucket/keys/evidence bền.
- NAT Gateway + ALB: vận hành đơn giản hơn nhưng chi phí, ingress public và policy surface lớn hơn.
- Spot-only không fallback: tiết kiệm nhưng có thể gián đoạn; node group đặt min 2, desired 2, max 3 nhưng khả dụng Spot không được đảm bảo.
- Public API mặc định: thao tác tiện nhưng tăng exposure.

### Trade-offs

Hai state cần handover/input chính xác và có rủi ro drift nếu import sai owner. Zero-NAT đòi hỏi mirror artifact, quản lý endpoint và kiểm tra allowlist; private API cần operator host có route hợp lệ. Chi phí và quota thay đổi theo region/thời gian; bảng estimate không phải báo giá. Trước deploy phải kiểm tra EKS version support, AZ/Spot capacity, add-on versions, subnet IP và actual pricing.

### Trả lời phản biện BGK

Thiết kế tối ưu demo/hackathon, không phải HA production recommendation. Hai node Spot và control plane vẫn có chi phí/gián đoạn; operator phải plan review và có teardown runbook. Bucket/KMS tồn tại sau khi EKS dừng, do đó chi phí không bằng zero.

## ADR-005 — Năm MCP server tách theo quyền và boundary

**Trạng thái:** Chấp nhận.

### Context

Một MCP server dùng chung nhiều quyền sẽ làm token compromise của một tool lộ quyền đọc, ký, thay đổi cluster và mở PR cùng lúc. Agent cần khả năng đối chiếu dữ liệu nhưng không được tự sở hữu mọi credential.

### Decision

Chạy `k8s-mcp`, `forensics-mcp`, `github-mcp`, `containment-mcp`, `trivy-mcp` thành service/deployment riêng với token và ServiceAccount tối thiểu. Dùng streamable HTTP nội bộ có auth token; orchestrator gọi interface rõ ràng. K8s reader không đọc Secret; forensics reader là namespace-scoped; containment chỉ patch trạng thái target theo precondition; GitHub adapter hiện chỉ trả remediation preview `local_mock`, chưa tạo branch/PR; Trivy chỉ trả report. Adapter phải khai báo provenance.

### Alternatives

- Gộp server: giảm deployment nhưng làm rộng blast radius và khó audit từng quyền.
- `stdio` process con: thuận tiện local nhưng không thể hiện ranh giới identity/network giữa service.
- Một cluster-admin token cho orchestrator: triển khai nhanh nhưng vi phạm least privilege.

### Trade-offs

Tăng số deployment/secret/network policy và khâu vận hành token rotation. Native RBAC không lọc Event theo Pod UID bằng `resourceNames`; scope boutique là trust boundary chung. Pod UID/resourceVersion checks giảm nhầm mục tiêu trong luồng bình thường nhưng không cứu được khi ServiceAccount token bị chiếm.

### Trả lời phản biện BGK

Tách process/identity làm giảm blast radius, không bảo đảm cô lập tuyệt đối nếu attacker chiếm được cluster-admin hoặc namespace chung. Workload có độ tin cậy thấp phải đặt namespace riêng hoặc dùng broker authorization đã review.

## ADR-006 — Containment xác định bằng nhãn quarantine, người vận hành phê duyệt

**Trạng thái:** Chấp nhận; `ISOLATED_VERIFIED` yêu cầu CNI probe.

### Context

LLM có thể sinh YAML sai target, selector quá rộng hoặc xóa dịch vụ. NetworkPolicy cộng dồn và semantics phụ thuộc CNI; chỉ patch Kubernetes API không chứng minh gói tin đã bị chặn. Hai replica payment giúp demo giữ một endpoint khỏe.

### Decision

LangGraph phát RCA và chờ `interrupt()`/operator decision. Approval gắn incident, namespace, Pod name, UID, evidence digest, action và expiry. Containment MCP kiểm tra UID/resourceVersion rồi chỉ patch label `network-state=quarantined`; không nhận YAML do model tạo và không tạo NetworkPolicy động. Policy tĩnh deny ingress/egress cho quarantined Pods, mọi allow selectors loại trạng thái này; Service chọn active Pod. Admission policy ngăn sửa label trái quyền. Probe kiểm tra Pod IP, ClusterIP, EndpointSlice và sibling; timeout/mismatch trả `APPLIED_UNVERIFIED`, không trả `ISOLATED_VERIFIED`.

### Alternatives

- LLM tự sinh/apply NetworkPolicy: không xác định, có thể ảnh hưởng replica khác.
- MCP tạo policy riêng cho mỗi Pod: cần RBAC tạo/xóa policy, xử lý retry/orphan và thứ tự reconcile phức tạp.
- Chỉ scale workload về 0/delete Pod: làm mất khả năng bảo toàn target và không chứng minh deny networking.

### Trade-offs

Nhãn quarantine phụ thuộc policy selector và admission guard đồng bộ; CNI phải thực thi NetworkPolicy. API timeout sau patch được giải quyết bằng reread và compare state trước retry. Nếu probe image/listener/API/CNI chưa sẵn sàng thì containment có thể đã apply nhưng chưa verified.

### Trả lời phản biện BGK

Agent chỉ đề nghị, operator duyệt; tool áp dụng một thay đổi hẹp. `ISOLATED_VERIFIED` dựa trên packet result và endpoint state, không dựa vào việc API trả 200. Vì CNI runtime chưa được xác minh trong phiên, source hiện không được dùng làm bằng chứng isolation thật.

## ADR-007 — Ký bằng chứng trước approval, fail-closed khi WORM chưa xác minh

**Trạng thái:** Chấp nhận.

### Context

Containment hoặc restart có thể làm biến đổi trạng thái và khiến bằng chứng sống biến mất. Distroless không có shell/debug utility; `kubectl exec` vừa thiếu khả năng vừa làm tăng quyền/độ nhiễu.

### Decision

Forensics MCP đọc Pod metadata/spec, image identity, bounded logs và Events qua Kubernetes API theo UID/resourceVersion; băm SHA-256 các artifact và ký canonical manifest bằng ML-DSA-65. Lưu object với version/retention vào AWS S3 Object Lock hoặc MinIO Object Lock; đọc lại version/hash/signature/retention trước khi trả verified receipt. Distroless path chỉ dùng API, không exec. WORM memory mock chỉ được dùng local với provenance `local_mock`; không được coi là immutable storage.

### Alternatives

- Thu thập sau containment/restart: dễ bỏ lỡ state cần điều tra.
- `kubectl exec` vào container: phụ thuộc shell, tăng privilege và có thể thay đổi evidence.
- Chỉ upload object chưa đọc lại retention/version: không xác minh object nào được lưu hoặc chế độ lock.

### Trade-offs

Logs/API có thể thiếu kernel state/process memory và bị giới hạn bởi RBAC. ML-DSA key lifecycle cần pin public key, overlap/revoke khi rotation, bảo vệ private key và audit access. S3/MinIO WORM vẫn phụ thuộc cấu hình bucket/key/permissions thực tế; chữ ký hợp lệ không chứng minh nguồn dữ liệu đúng.

### Trả lời phản biện BGK

Receipt chứng minh artifact cụ thể khớp hash/chữ ký và provider trả retention/version đã kiểm tra; nó không chứng minh toàn bộ runtime đã được thu. Handover phải nêu adapter/provenance và giới hạn nội dung evidence.

## ADR-008 — Privacy gate trước LLM, coi log là dữ liệu không tin cậy

**Trạng thái:** Chấp nhận; khi guard lỗi, không gọi provider.

### Context

Pod logs có thể chứa email, số điện thoại, dữ liệu thanh toán, token, credential hoặc prompt injection. Nội dung đã gắn nhãn log vẫn là input do workload có thể ảnh hưởng; delimiters đơn thuần không phải sandbox.

### Decision

Trước LLM: giới hạn kích thước, allowlist field, chạy Presidio recognizers cho card/email/phone/AWS key/JWT/Bearer/private key và cấu hình custom; kiểm tra lỗi/đầu ra redaction; bao nội dung log trong `<untrusted_pod_logs>`. RCA trả về Pydantic structured schema và chỉ chứa summary/IDs đã allowlist. Provider mock/local được ghi provenance. LLM không có write tools; notification phải escape markup/control characters; lỗi sanitizer/provider chuyển RCA local fail-closed.

### Alternatives

- Gửi raw log để model có nhiều ngữ cảnh: rủi ro lộ dữ liệu cá nhân/credential.
- Chỉ dùng delimiter: prompt injection có thể hướng model diễn giải nội dung như instruction.
- Cho model trực tiếp gọi containment/GitHub tools: kết quả sinh nội dung trở thành mutation mà không có deterministic boundary.

### Trade-offs

Redaction có thể bỏ mất ngữ cảnh hữu ích hoặc bỏ sót pattern chưa cấu hình; cần fixture regression cho từng entity và secrets. Structured output giới hạn schema nhưng không chứng minh phân tích đúng. Provider external vẫn là disclosure boundary sau khi redaction.

### Trả lời phản biện BGK

Guardrail giảm dữ liệu và quyền, không bảo đảm phát hiện mọi PII hoặc vô hiệu hóa prompt injection. Operator approval vẫn bắt buộc trước write action; report phải chỉ rõ provider thực tế và redaction provenance.
