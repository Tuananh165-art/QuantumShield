# Dashboard monitoring, bằng chứng DevSecOps và trình diễn PQC

Ngày cập nhật: 28-12-2026  
Phạm vi: cấu hình trong repo và cách operator kiểm tra trên EKS/GitHub Actions. Thay đổi trong tài liệu không tự triển khai lên AWS.

## 1. Tóm tắt những gì đang có

QuantumShield có ba lớp bằng chứng khác nhau. Khi trình diễn, hãy nói rõ bạn đang cho xem lớp nào:

| Lớp | Nơi xem | Điều chứng minh được | Điều không tự chứng minh |
|---|---|---|---|
| Cấu hình trong repo | Kustomize, source code, workflow | Tool, policy, metric và gate đã được khai báo | Workload cloud đang chạy đúng cấu hình |
| CI chạy trên commit | GitHub Actions, artifact SARIF/HTML/CSV | Scanner chạy trên revision đó và kết quả của nó | AWS runtime đã được scan hoặc được bảo vệ hoàn toàn |
| Runtime trên EKS | Grafana/Prometheus, probe trực tiếp, Argo CD | Metric hoặc phép thử thực tế tại thời điểm thu thập | Trạng thái của các lần chạy trước hoặc mọi tình huống tấn công |

Prometheus và Grafana là nơi xem metric tổng hợp của orchestrator và trạng thái scrape. Trivy, Gitleaks, Semgrep, Kubevious, Kyverno, Cosign và Nuclei chủ yếu chạy như gate/CLI trong CI; chúng không phải mỗi tool đều có một web dashboard riêng. Báo cáo scan sẽ được đưa vào GitHub Actions artifact để tải HTML, CSV, JSON hoặc SARIF. Không nên mở một scanner ra NodePort chỉ để có giao diện: điều đó tăng bề mặt tấn công mà không làm kết quả scan đáng tin hơn.

## 2. Dashboard Grafana và metric Prometheus

### 2.1 Metric được thu thập

Prometheus scrape các series đã giới hạn từ `/metrics` của `ai-agent-orchestrator`, đồng thời scrape chính Prometheus và Grafana. Các metric QuantumShield gồm:

| Metric | Ý nghĩa |
|---|---|
| `up{job=...}` | Prometheus có scrape được endpoint hay không; `1` chỉ nói endpoint trả lời thành công |
| `quantumshield_readiness_score` | Điểm readiness được tính từ hồ sơ CBOM cố định và proof runtime được tin cậy |
| `quantumshield_readiness_coverage` | Độ bao phủ inventory CBOM |
| `quantumshield_readiness_runtime_coverage` | Tỷ lệ có proof runtime hợp lệ, còn hạn và khớp identity đã pin |
| `quantumshield_readiness_slot_verified{slot=...}` | Trạng thái proof theo slot; `1` chỉ khi proof chữ ký hiện tại được xác minh và tin cậy |
| `quantumshield_incidents_total{result=...}` | Bộ đếm webhook incident theo kết quả được chấp nhận/từ chối |
| `quantumshield_forensics_signed_total` | Số evidence forensic đã lưu và xác minh chữ ký |
| `quantumshield_pods_isolated_total` | Số Pod có trạng thái cô lập được xác minh theo logic ứng dụng |
| `quantumshield_llm_analyses_total{source=...}` | Bộ đếm narrative phân tích incident theo nguồn phân tích đã giới hạn |

Đây là metric tổng hợp, không chứa incident body, tên Pod, operator token, API key hay nội dung secret. Dashboard không bịa mẫu dữ liệu. Nếu chưa có incident hoặc proof được operator pin, chart counter có thể bằng 0; đó là dữ liệu hiện có, không phải lý do để chèn dữ liệu demo vào production.

### 2.2 Mở dashboard trong browser

Mỗi cửa sổ PowerShell mới cần thiết lập KUBECONFIG/context riêng. Port-forward cần chạy liên tục trong cửa sổ terminal của nó.

**Cửa sổ PowerShell 1 — Prometheus:**

```powershell
$ctx = 'quantumshield-eks-quantumshield'
$env:KUBECONFIG = Join-Path $env:LOCALAPPDATA 'Temp\quantumshield-kubeconfig'
kubectl config use-context $ctx
kubectl -n monitoring port-forward svc/prometheus 19090:9090
```

Mở `http://127.0.0.1:19090/targets`. Sau khi cập nhật manifest, các job `prometheus`, `grafana` và `quantumshield-orchestrator` cần ở trạng thái **UP**. Trong ô Expression, thử lần lượt `up`, `quantumshield_readiness_score`, `quantumshield_llm_analyses_total`.

**Cửa sổ PowerShell 2 — Grafana:**

```powershell
$ctx = 'quantumshield-eks-quantumshield'
$env:KUBECONFIG = Join-Path $env:LOCALAPPDATA 'Temp\quantumshield-kubeconfig'
kubectl config use-context $ctx
kubectl -n monitoring port-forward svc/grafana 13000:3000
```

Mở `http://127.0.0.1:13000`, đăng nhập bằng `admin` và mật khẩu Grafana operator đã thiết lập, rồi vào **Dashboards → QuantumShield → QuantumShield Readiness & Response**. Dashboard provision từ GitOps nên không sửa dashboard bằng UI; thay đổi manifest là nguồn cấu hình chuẩn.

### 2.3 Nếu panel hiện “No data”

1. Xem `http://127.0.0.1:19090/targets`; nếu job đỏ, đọc dòng lỗi scrape tại đó.
2. Chạy query `up`. Nếu không có target nào, Prometheus chưa nhận cấu hình mới hoặc chưa chạy lại sau khi Argo sync.
3. Chạy `quantumshield_readiness_score`. Nếu `up` của orchestrator bằng `1` nhưng metric không có, kiểm tra target `/metrics`, scrape config và allowlist metric.
4. `quantumshield_llm_analyses_total` chỉ tăng khi workflow phân tích thật được gọi; không gọi model chỉ để làm đẹp dashboard.
5. `PQC NGINX deployment proof` là proof đã ký/được pin/còn hạn, không phải kết quả bắt tay TLS trực tiếp. Giá trị `0` ở panel này không phủ nhận một probe TLS trực tiếp thành công.

Grafana hiển thị log `wsasend` khi browser đóng/reload kết nối port-forward thì chưa đủ kết luận Pod lỗi. Trước tiên kiểm tra `/api/health` của Grafana hoặc mở lại port-forward; không restart workload chỉ vì browser đóng socket.

Khi thay đổi ConfigMap Prometheus hoặc Grafana, cập nhật checksum annotation tương ứng trong Pod template (`checksum/prometheus-config` hoặc `checksum/grafana-provisioning`). Annotation đổi sẽ kích hoạt rollout để tiến trình đọc lại cấu hình.

## 3. Kết quả DevSecOps trong GitHub Actions

### 3.1 Tool và gate trong pipeline

| Tool | Vai trò trong project | Cách xem bằng chứng |
|---|---|---|
| Gitleaks | Phát hiện secret trong cây source đã checkout; report được redact | Job `QuantumShield PR checks`, log và `gitleaks.json` đã redact |
| Semgrep | SAST/rule kiểm tra Go crypto yếu và cấu hình liên quan | `semgrep.sarif`, HTML/CSV tổng hợp |
| Trivy | SCA dependency, image, Kustomize và Terraform; mức HIGH/CRITICAL chặn gate | Các file `trivy-*.sarif`, HTML/CSV |
| Kubevious | Kiểm tra quan hệ manifest và rule cấu hình Kubernetes | Log của workflow `kubevious-manifests-ci` trên run tương ứng |
| Kyverno CLI và fixture | Kiểm tra policy/admission contract bằng test trong CI | Log job CI và kết quả test |
| Cosign | Ký/xác minh digest-bound CI evidence bằng key tạm trong job | Log ký/xác minh và artifact `evidence/`; key riêng bị xóa khi job kết thúc |
| Nuclei | DAST endpoint PQC trong container dùng một lần ở CI | Log workflow PQC và artifact của run |

### 3.2 Tải report HTML/CSV sau khi workflow chạy

1. Push commit hoặc mở Pull Request để chạy workflow **QuantumShield PR checks**.
2. Mở **GitHub → QuantumShield → Actions → QuantumShield PR checks → run đúng commit**.
3. Mở phần **Artifacts** ở trang Summary và tải artifact `quantumshield-security-reports-<run_id>-<run_attempt>`.
4. Giải nén artifact; xem `security-report.html` trên browser, `security-findings.csv` trong Excel/LibreOffice, `security-summary.json` cho số liệu máy đọc và các `.sarif` gốc để truy vết scanner.
5. GitHub Step Summary cũng ghi tổng số phát hiện và tên các report được tạo.
6. Nếu gate đỏ, report vẫn được upload khi workflow đến bước upload. Gitleaks report không chứa giá trị secret; chỉ xem rule, file và dòng mã. Không paste raw secret vào issue, ảnh hoặc video.

Workflow giữ gate nghiêm: các scanner secret/SAST/SCA/IaC được cho chạy tiếp để thu được nhiều report hơn; một bước cuối vẫn làm toàn job **fail** nếu gate scanner, scan image hoặc ký evidence thất bại. Trivy image tiếp tục scan các image còn lại để tạo report rồi mới trả lỗi gate. Report chỉ nói về các scanner đã thực sự chạy và đã tạo file; nếu build hoặc runner lỗi trước đó, report có thể chỉ là một phần.

Kubevious hiện được xem trong log Actions của workflow riêng, không nằm trong HTML/CSV tổng hợp Trivy/Semgrep/Gitleaks. Không ghi rằng Kubevious phát hiện CVE: vai trò của nó là kiểm tra manifest/rule.

## 4. PQC được implement ở đâu và có tác dụng gì

### 4.1 TLS hybrid key agreement: X25519 + ML-KEM-768

- Cấu hình gateway: [`kustomize/components/pqc-nginx/nginx.conf`](../../kustomize/components/pqc-nginx/nginx.conf) chỉ cho TLS 1.3 và đặt `ssl_ecdh_curve X25519MLKEM768`.
- Image build kiểm tra OpenSSL có group này: [`kustomize/components/pqc-nginx/Dockerfile`](../../kustomize/components/pqc-nginx/Dockerfile).
- Workflow CI: [`.github/workflows/dast-pqc-verify.yaml`](../../.github/workflows/dast-pqc-verify.yaml) dựng NGINX container tạm, xác minh certificate/hostname, yêu cầu negotiated group `X25519MLKEM768`, và kiểm tra X25519-only bị từ chối.
- Probe local overlay: [`scripts/probe-pqc-deployment.ps1`](../../scripts/probe-pqc-deployment.ps1) chỉ cho các Kubernetes context local được allowlist. Với AWS public NodePort, dùng đúng trình tự OpenSSL ở mục 2 của [guide thu thập evidence runtime](11-runtime-evidence-closeout.md): certificate/hostname verification phải thành công và TLS 1.3 phải nêu `Negotiated TLS1.3 group: X25519MLKEM768`.

`X25519MLKEM768` kết hợp ECDH X25519 truyền thống với ML-KEM-768 hậu lượng tử trong thỏa thuận khóa TLS 1.3. Mục tiêu là giữ bảo vệ trước tấn công cổ điển và bổ sung thành phần chống lại khả năng phá khóa công khai trong tương lai; khóa phiên sau đó vẫn được TLS dùng với mã hóa đối xứng để bảo vệ dữ liệu truyền. ML-KEM là cơ chế thiết lập khóa, không phải thuật toán mã hóa trực tiếp payload ứng dụng. Đây là cách giảm rủi ro “thu thập hôm nay, giải mã sau này” cho traffic phù hợp.

**Giới hạn quan trọng:** group hybrid chứng minh key agreement, không chứng minh chứng thư server dùng chữ ký hậu lượng tử. Gateway hiện dùng certificate RSA 3072 tự ký/internal SAN; probe phải xác minh certificate bằng trust anchor và hostname đã nêu. Vì vậy diễn đạt đúng là **TLS 1.3 hybrid PQ key agreement**, không phải “toàn bộ TLS/certificate đã hậu lượng tử”.

### 4.2 Chữ ký evidence forensic: ML-DSA-65

- [`src/ai-agent-orchestrator/qshield/evidence.py`](../../src/ai-agent-orchestrator/qshield/evidence.py) tạo và xác minh chữ ký ML-DSA-65 cho manifest/evidence forensic; private signing seed không nằm trong dashboard hay report công khai.
- `forensics-mcp` là thành phần gọi signer/verifier trong luồng DFIR. Metric `quantumshield_forensics_signed_total` đếm evidence đã lưu và xác minh; slot `forensic_manifest` chỉ có giá trị `1` khi có proof mới, đúng pin và còn hạn.
- ML-DSA-65 dùng để xác nhận tính toàn vẹn và nguồn gốc chữ ký của evidence. Nó **không mã hóa** evidence và không thay thế TLS, IAM hay Object Lock.

NIST chuẩn hóa ML-KEM trong FIPS 203 và ML-DSA trong FIPS 204. TLS hybrid X25519MLKEM768 được IETF mô tả là kết hợp ML-KEM với ECDHE trong TLS 1.3. Xem [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) và [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html).

## 5. Kịch bản chụp ảnh và quay video

### 5.1 Ảnh chụp nên có

1. **Grafana — tình trạng scrape và readiness:** mở dashboard QuantumShield, chọn khoảng thời gian 6 giờ; để lộ panel target health, readiness, incident/evidence và hai panel proof. Chú thích rõ giá trị nào là runtime proof.
2. **Prometheus — Targets:** chụp trang `/targets` thấy job orchestrator/Grafana/Prometheus là UP. Ảnh này chứng minh scrape connectivity; không gọi nó là bằng chứng ứng dụng xử lý sự cố.
3. **GitHub Actions — CI security:** chụp run xanh hoặc đỏ đúng commit cùng artifacts. Tải HTML rồi chụp report có tên scanner, severity, file/dòng và timestamp; không chụp credential hay `.env`.
4. **PQC AWS handshake:** chụp terminal probe trực tiếp tới endpoint EKS với certificate verified, hostname verified và negotiated group `X25519MLKEM768`. Không chỉ chụp trang frontend HTTPS.
5. **ML-DSA:** nếu có receipt forensic runtime hợp lệ, chụp màn hình/terminal chỉ hiển thị algorithm `ML-DSA-65`, verification result, public key ID/hash và trạng thái lưu trữ. Nếu chỉ có local synthetic demo, gắn nhãn “local synthetic”; không gọi là EKS runtime.

### 5.2 Video demo 3–5 phút

1. **0:00–0:25 — giới thiệu kiến trúc:** storefront → EKS services → Argo CD/GitOps → Prometheus/Grafana → CI security gates. Dùng sơ đồ trong README/guide; nói rõ cluster ở AWS, thao tác browser chạy từ máy operator.
2. **0:25–1:05 — GitOps/runtime:** mở Argo CD cho thấy bốn Application Synced/Healthy; chuyển sang frontend NodePort và nói digest/revision đã được chụp từ runtime.
3. **1:05–1:45 — monitoring:** mở Prometheus Targets, sau đó dashboard Grafana; giải thích `up` là scrape health, readiness và incident counter là metric riêng, không phải log hay CVE feed.
4. **1:45–2:35 — CI security:** mở run GitHub Actions đúng revision; tua qua Gitleaks, Semgrep, Trivy, manifest validation và Cosign; tải `security-report.html`/CSV, nêu severity và pass/fail gate. Đừng sửa kết quả để video trông xanh hơn.
5. **2:35–3:25 — PQC:** mở source `nginx.conf` ngắn gọn, rồi chạy/chiếu output OpenSSL probe đã xác minh certificate và group `X25519MLKEM768`. Nêu đây là hybrid key agreement. Nêu certificate hiện tại vẫn RSA tự ký, nên chưa tuyên bố PQ certificate.
6. **3:25–4:05 — ML-DSA/evidence:** giải thích ML-DSA-65 ký manifest forensic; mở receipt/verifier output đã redact nếu có. Tách rõ chữ ký ML-DSA với S3 Object Lock/WORM: chữ ký chứng minh integrity/authenticity; Object Lock giữ object theo retention.
7. **4:05–4:30 — giới hạn hiện tại:** nói rõ nếu incident containment EKS chưa có packet-probe acceptance thì chưa claim “isolated verified”; nếu LLM DeepSeek chỉ chạy local thì nêu rõ “DeepSeek local demo”, không gán là LLM đang phục vụ trên EKS.

### 5.3 An toàn khi ghi hình

- Dùng browser profile sạch, ẩn bookmark/email/notification, AWS project details không cần thiết, terminal history và tên người dùng nếu không phục vụ nội dung.
- Không mở `.env`, Secret YAML, private key/seed, token, kubeconfig hay password. Không quay thao tác copy credential.
- Không chạy containment hoặc synthetic replay trên EKS chỉ để tạo animation/metrics. Dùng local fixture có nhãn rõ hoặc đợi một quy trình runtime đã được phê duyệt.
- Không để URL/IP NodePort cũ bị hiểu là cố định; public IP của node có thể thay đổi. Cắt video ở chỗ không cần công bố endpoint công khai nếu đây là concern.
- Upload video lên Drive với quyền **Anyone with the link — Viewer** chỉ khi thể lệ yêu cầu link công khai; mở link trong cửa sổ ẩn danh để xác minh quyền xem. Nếu tài liệu dự thi là công khai, tránh đưa URL chứa token/password vào video.

## 6. Bước triển khai GitOps sau khi review

Các thay đổi dashboard/Prometheus trong repo chưa tự xuất hiện trên EKS. Sau khi review `git diff`, commit đúng các file monitoring và push lên branch GitOps mà Argo đang theo dõi. Workflow CI tạo report trên commit mới; Argo CD sau đó cần reconcile Application `quantumshield-aws`. Chỉ chụp dashboard mới sau khi target `quantumshield-orchestrator`, `grafana` và `prometheus` ở trạng thái UP và dashboard đã được provision lại.

Không stage bằng `git add .`: checkout có thể chứa artifact pytest hoặc file cá nhân. Hãy stage theo danh sách file cần commit, xem `git diff --cached --check` và `git diff --cached --stat` trước khi commit.
