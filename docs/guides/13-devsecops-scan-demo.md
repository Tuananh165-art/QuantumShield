# Báo cáo DevSecOps và demo positive-control của QuantumShield

## Mục tiêu

CI tạo hai artifact HTML/CSV riêng sau mỗi lần chạy workflow `QuantumShield PR checks`:

1. `quantumshield-security-reports-<run>-<attempt>` ghi kết quả scanner trên commit và các artifact build từ commit đó.
2. `quantumshield-security-demo-synthetic-<run>-<attempt>` chứng minh các scanner phát hiện được tình huống thử có chủ đích. Tên, phần đầu HTML và cột `scope` đều đánh dấu đây là dữ liệu tổng hợp, không phải lỗ hổng của sản phẩm.

Hai artifact không được gộp. Báo cáo scan thật có thể có 0 phát hiện; kết quả 0 chỉ áp dụng cho scanner, phạm vi và thời điểm được ghi trong báo cáo.

## Phạm vi scan thật trên commit

| Lớp | Công cụ / kiểm tra | Bằng chứng trong CI | Giới hạn cần nói khi demo |
|---|---|---|---|
| Secret trong cây source | Gitleaks | `gitleaks.json`, sau đó chỉ giữ rule, file và số dòng; giá trị secret bị loại | Scan cây checkout hiện tại, không phải toàn bộ Git history |
| Source code | Semgrep với rule mật mã riêng; Python orchestrator pytest trong workflow này. Go `go test` và `go vet` nằm ở CI workflow Go riêng | `semgrep.sarif`, log các job kiểm thử tương ứng | Rule Semgrep hiện tập trung vào một số lỗi mật mã; không tuyên bố là phân tích toàn bộ mọi lỗi logic |
| Dependency/package | Trivy filesystem vulnerability scan trên `src/` | `trivy-source.sarif` | Phát hiện phụ thuộc vào manifest/lock được Trivy nhận diện và vulnerability DB tại thời điểm chạy |
| IaC/Kubernetes manifest | Kyverno test, Kustomize render và Trivy config; Terraform AWS được quét | `trivy-kustomize.sarif`, `trivy-terraform.sarif` | Đây là scan cấu hình/manifest, không phải kiểm tra trạng thái pod đang chạy |
| Container image | Build OCI cho các Go service và orchestrator, sau đó Trivy scan từng image | `trivy-go-*.sarif`, `trivy-image.sarif`, SBOM/evidence artifact khi signing thành công | Chỉ nói về các image được build từ commit CI đó |
| Manifest policy | Kubevious chạy ở workflow riêng; Kyverno test chạy trong PR checks | Xem run tương ứng ở GitHub Actions | Kubevious không phải scanner CVE và không thay thế Trivy |

Workflow này **không** đọc log thật của EKS hoặc quét pod đang chạy. Việc thêm truy cập cluster vào CI cần một workflow runtime riêng, quyền read-only tối thiểu, kiểm soát log có thể chứa PII/credential và cấu hình danh tính CI. Không đưa log production vào artifact demo.

## Positive-control tổng hợp

Script `security/run_synthetic_security_demo.py` tạo dữ liệu dưới thư mục tạm của GitHub runner. Script không commit fixture, không sửa source sản phẩm và không gọi Kubernetes/AWS.

| Scanner | Fixture tạm | Kết quả mong đợi |
|---|---|---|
| Gitleaks | Một dòng log có marker tổng hợp được ghép lúc chạy; không phải API key/credential | 1 phát hiện với rule `qshield-synthetic-demo-token`; report JSON chỉ giữ metadata |
| Semgrep | Bản sao fixture Go đã có trong repo, chứa TLS 1.0/1.1, tắt xác minh certificate, MD5/SHA-1 | Hai phát hiện cho mỗi rule mật mã, tổng cộng 6 |
| Trivy dependency | `requirements.txt` tạm pin `PyYAML==5.3.1` | Có `CVE-2020-14343` trong report; package không được cài vào project |
| Trivy Kubernetes config | Pod YAML tạm dùng `privileged`, root, `hostNetwork`, `hostPath` và tag `latest` | Có ít nhất một misconfiguration mức HIGH/CRITICAL |

Manifest Kubernetes trên chỉ được scanner đọc từ thư mục tạm. **Không apply manifest này lên EKS hoặc cluster local.** Báo cáo synthetic chỉ chứng minh công cụ có thể bắt các positive-control đã định nghĩa; không chứng minh project đang có các vấn đề đó.

## Thực hiện và xem artifact sau mỗi push

1. Kiểm tra thay đổi trong PowerShell:

   ```powershell
   Set-Location F:\microservices-demo
   git status --short
   git diff --check
   ```

   Worktree có thể còn các thay đổi/artifact khác. Không dùng `git add .` và không xóa các file chưa phân loại.

2. Stage riêng phần triển khai báo cáo và hướng dẫn này:

   ```powershell
   git add -- `
     .github/workflows/quantumshield-ci.yaml `
     security/render_ci_security_report.py `
     security/run_synthetic_security_demo.py `
     security/tests/test_controls.py `
     docs/guides/13-devsecops-scan-demo.md
   git diff --cached --check
   git diff --cached --stat
   git diff --cached --name-only
   ```

   Xác nhận danh sách staged chỉ gồm các file dự định trước khi commit.

3. Commit và push branch `main` (hoặc tạo PR nếu muốn review trước):

   ```powershell
   git commit -m "ci: export actual and synthetic security reports"
   git push origin main
   ```

4. Mở repository GitHub → **Actions** → workflow **QuantumShield PR checks** → run mới nhất. Xác nhận job `verify` hoàn tất. Scan thật có HIGH/CRITICAL hoặc lỗi scanner thì gate vẫn làm workflow fail; export report không làm yếu gate.

5. Trong trang run, tải riêng hai artifact:

   - `quantumshield-security-reports-...`
   - `quantumshield-security-demo-synthetic-...`

   Mỗi artifact có `security-report.html`, `security-findings.csv`, `security-summary.json` và SARIF đầu vào phù hợp. Artifact được giữ 7 ngày theo cấu hình workflow.

6. Mở `security-report.html` bằng trình duyệt. Báo cáo có thẻ tổng quan màu theo mức độ, nhãn chữ ở từng phát hiện và sắp xếp mức nghiêm trọng cao nhất trước. Với artifact thật, đọc commit, phạm vi, report đầu vào và số phát hiện. Với artifact demo, trước tiên đọc banner `DEMO / SYNTHETIC POSITIVE CONTROLS — NOT PRODUCT FINDINGS`, sau đó bảng positive-control; CSV cũng có cột `scope` để không nhầm hai loại kết quả.

### Cách đọc màu và CSV

- Đỏ: `CRITICAL` hoặc secret nghi vấn; cam: `HIGH`/`ERROR`; vàng: `MEDIUM`/`WARNING`; xanh dương: `LOW`/`NOTE`; xám: chưa phân loại. Trạng thái không có phát hiện và positive-control đạt dùng xanh lá. Mỗi màu luôn đi cùng nhãn chữ.
- CSV là định dạng dữ liệu văn bản, **không hỗ trợ CSS hay màu ô**. File CSV được sắp xếp phát hiện nghiêm trọng trước và có thêm `severity_label_vi` cùng `severity_rank` (số nhỏ hơn là ưu tiên cao hơn) để lọc/sắp xếp trong Excel. Muốn tô màu ô trong Excel, dùng Conditional Formatting theo cột `severity`; màu HTML đã có sẵn khi mở `security-report.html`.

## Kịch bản quay video hackathon (khoảng 4–6 phút)

1. **Repository và commit (20–30 giây):** cho thấy branch/commit đã push và trang GitHub Actions.
2. **Pipeline (45–60 giây):** mở workflow run thành công, lần lượt chỉ Gitleaks, Semgrep, Trivy dependency, Kustomize/Terraform config, image scan và kiểm thử/evidence. Không cần mở mọi log dài.
3. **Bằng chứng scan thật (45–60 giây):** tải artifact thật, mở HTML. Nếu sạch, nói chính xác “run này không có phát hiện trong các phạm vi được liệt kê”; không nói “hệ thống không có lỗ hổng”.
4. **Bằng chứng scanner bắt được lỗi (60–90 giây):** mở artifact synthetic. Chỉ rõ banner DEMO, rule Semgrep, CVE trong fixture PyYAML, misconfiguration trong Pod YAML và số phát hiện Gitleaks. Nhấn mạnh dữ liệu này chỉ ở thư mục tạm CI, không nằm trong image hoặc cluster.
5. **Gate (30–45 giây):** giải thích scan thật vẫn chặn khi phát hiện High/Critical hoặc lỗi; positive-control làm run fail nếu scanner không nhận ra fixture mong đợi.
6. **Kết thúc (15 giây):** nhắc artifact có HTML/CSV/SARIF và gắn commit/run ID để ban giám khảo tra lại.

Không quay hoặc công bố `.env`, token, password, private key, kubeconfig, secret YAML, raw production logs hay trang có thông tin cá nhân. Khi cần minh họa một báo cáo CVE, chỉ dùng artifact synthetic có banner phân loại.

## Diễn giải CVE trong demo

Fixture sử dụng PyYAML 5.3.1. NVD ghi nhận CVE-2020-14343 ảnh hưởng các phiên bản PyYAML trước 5.4; đây là lỗ hổng deserialization và NVD xếp CVSS 3.1 Critical 9.8. Trivy nhận diện phiên bản từ `requirements.txt` mà không cần cài package. Dòng này chỉ có trong thư mục fixture của runner, không phải dependency của sản phẩm.

Nếu Trivy DB hoặc kết quả scanner thay đổi và CVE không còn được nhận diện, positive-control sẽ fail rõ ràng. Không nên ép report giả hoặc sửa report bằng tay để video trông có nhiều cảnh báo.

## Tài liệu tham khảo

- [NVD: CVE-2020-14343](https://nvd.nist.gov/vuln/detail/CVE-2020-14343)
- [Trivy: Python dependency coverage](https://trivy.dev/docs/latest/guide/coverage/language/python/)
- [Gitleaks: CLI, redact và custom rules](https://github.com/gitleaks/gitleaks/blob/master/README.md)
