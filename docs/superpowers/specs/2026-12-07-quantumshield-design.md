# Thiết kế QuantumShield

## Ý định

Phát triển Online Boutique thành bản demo phòng thủ QuantumShield cho Hackathon An ninh mạng Bảng A. Mục tiêu trước tiên là một luồng local có thể quan sát từ event an ninh đến bằng chứng, phê duyệt của người vận hành và cô lập đúng Pod. Sau khi luồng local được kiểm chứng, mở rộng sang pipeline DevSecOps và AWS. Chủ dự án tự triển khai cloud sau bàn giao.

## Thành công

- Event Falco tổng hợp hoặc canary vô hại đi qua orchestrator và tạo incident có cấu trúc.
- Collector thu dữ liệu Pod qua Kubernetes API, ký manifest thật bằng ML-DSA-65, ghi và xác minh retention qua adapter WORM local giả lập.
- Người vận hành xem RCA và phê duyệt trong dashboard.
- Containment MCP thay đổi trạng thái của đúng Pod theo UID và resourceVersion.
- CNI thực thi NetworkPolicy. Probe kết nối trực tiếp xác nhận ingress/egress tới Pod mục tiêu bị chặn, replica khỏe vẫn phục vụ. Đây là gate cho slice local; probe HBONE thuộc gate riêng sau khi triển khai Istio Ambient.
- Lỗi chữ ký, retention, phê duyệt hoặc UID không hợp lệ không dẫn đến thao tác cô lập.
- Bằng chứng mock, local và replay được phân biệt rõ.

## Phạm vi

Đích tổng thể gồm code và cấu hình cho orchestrator riêng, năm MCP server, dashboard approval, test suite, Kubernetes local, policy, CI/CD, Terraform AWS và hướng dẫn vận hành. Triển khai theo vertical slice local trước, rồi CI/Kubernetes, sau đó AWS. Gate đầu tiên chỉ nghiệm thu luồng event → evidence → approval → containment trên cluster local; không tuyên bố đã hoàn tất PQC trên mọi hop, CI/CD đầy đủ hay AWS. Giữ shopping assistant là ứng dụng hỏi đáp sản phẩm độc lập.

Không thực thi AWS, không gửi `git push`, không chạy payload khai thác, không dùng credential thật trong test và không coi mock/replay là xác minh provider thật.

## Kiến trúc đề xuất

Tạo `ai-agent-orchestrator` Python riêng, dùng LangGraph cho triage, collection, investigation, approval và remediation. MCP server giao tiếp bằng Streamable HTTP với RBAC riêng. K8s MCP chỉ đọc. Forensics MCP thu qua API và ghi Object Lock. Containment MCP chỉ patch nhãn quarantine trên Pod đã được duyệt. GitHub MCP tạo PR, không merge. Trivy MCP đọc kết quả scan theo image digest.

Giữ state trong một replica với `SqliteSaver` trên PVC local. GitOps sở hữu policy quarantine cố định. Writer chỉ đổi nhãn trạng thái của đúng Pod trên cùng yêu cầu đã duyệt, ràng buộc `(cluster, namespace, name, UID)` và `resourceVersion` precondition; selector của Deployment vẫn giữ nguyên. Mọi Service chỉ chọn Pod active. Policy default-deny hai chiều và mọi allow selector phải loại Pod quarantine vì NetworkPolicy là additive. Admission bảo vệ nhãn và selector. CNI bắt buộc enforce NetworkPolicy. Acceptance đo kết nối mới trực tiếp vào/ra Pod bị cô lập, kiểm tra endpoint Service và xác nhận replica khỏe vẫn phục vụ; trạng thái `APPLIED_UNVERIFIED` chỉ thành `ISOLATED_VERIFIED` sau khi probe đạt.

Trong vertical slice, Kubernetes local, CNI và policy là thật. LLM, GitHub và WORM dùng adapter giả lập; ML-DSA-65 signer vẫn là triển khai mật mã thật, không giả lập chữ ký. Nguồn event là fixture Falco hoặc canary vô hại. Dashboard hiển thị trạng thái nguồn và bằng chứng. Khi local slice đạt, thay từng adapter bằng provider thật qua interface tương ứng, không đổi quyền của LangGraph. Giai đoạn Istio Ambient/PQC bổ sung probe HBONE riêng, không được suy ra từ probe CNI trực tiếp.

On-Prem dùng `kustomize/base` và overlay local. AWS dùng overlay riêng và Terraform hai lớp. Giữ Terraform GCP và các luồng upstream riêng cho đến khi có thay đổi được duyệt. Trước khi CI fork có thể chạy, vô hiệu hóa trigger triển khai GKE kế thừa. Không cấp cloud credential cho PR.

## Các hướng đã cân nhắc

1. **Local vertical slice trước, được chọn.** Dùng Kubernetes local có CNI enforcement và adapter ngoài cluster giả lập. Cho phép chứng minh hành vi end-to-end, giới hạn rủi ro và không phụ thuộc cloud.
2. **DevSecOps/Kubernetes trước.** Tạo CI, admission, network và Terraform trước agent. Giảm rủi ro triển khai nhưng để luồng demo AI chưa có trong giai đoạn đầu.
3. **Phát triển AWS, policy và agent song song.** Tăng thông lượng khi đã có hợp đồng tích hợp, nhưng hiện chưa có code agent hoặc branch/worktree cô lập khả dụng.

## Quyết định đã chốt

- Local cluster thật, CNI thực thi NetworkPolicy và probe packet.
- Orchestrator bảo mật là service mới, shopping assistant tiếp tục độc lập.
- LLM, GitHub, WORM dùng adapter giả lập trong vertical slice.
- Event dùng fixture/replay có nhãn hoặc canary vô hại.
- Một replica LangGraph với SQLite. Đây là demo, không tuyên bố HA.
- Người vận hành phê duyệt trước containment. GitHub MCP không merge PR.
- Không triển khai cloud thật trong phiên làm việc. Chủ dự án chạy AWS thủ công sau handover.

## Ràng buộc repo

Repo hiện là GoogleCloudPlatform Online Boutique, ở nhánh `main` với thay đổi README, `.gitignore`, `PLAN.md`, `TASKS.md` và tài liệu Phase 0 chưa commit. Terraform hiện cấu hình Google Cloud. Workflow `ci-main`, `deploy-pr` và `cleanup` có thao tác GKE. `shoppingassistantservice` hiện là Flask/LangChain và lockfile chứa LangGraph bắc cầu, nhưng source chưa triển khai LangGraph agent hoặc MCP. Docker Desktop CLI có trên máy, nhưng Docker Engine pipe từ chối truy cập; context Kubernetes hiện tại quan sát được trỏ tới GKE. Trước mọi lệnh ghi cluster, kế hoạch phải yêu cầu chỉ định và kiểm tra rõ context local, tuyệt đối không dùng context hiện hành theo mặc định. Không thể tuyên bố local end-to-end chạy được cho đến khi cluster/CNI local được truy cập và probe thật thành công.

## Kiểm chứng

Unit/integration tests kiểm tra contract bên ngoài của webhook, evidence, ML-DSA signature, redaction, approval, MCP và retry. Kubernetes acceptance dùng hai replica cùng Deployment, một Pod được cô lập và một Pod thay thế cùng tên nhưng UID khác; fixture thay thế phải độc lập với selector của Deployment. Probe kiểm tra ingress/egress trực tiếp tới Pod quarantine, EndpointSlice/Service chỉ định tuyến Pod active và replica khỏe tiếp tục phục vụ. Probe HBONE là gate bổ sung sau khi Ambient được bật. Test không dùng credential thật. Validation Terraform/Kubernetes/CI chạy offline với dependency cache. Cloud, WORM managed service, public TLS và provider LLM chỉ được ghi verified sau kiểm tra do operator thực hiện.

## Việc còn lại cho kế hoạch

Kế hoạch phải chọn CNI local cụ thể dựa trên khả năng chạy hiện có, khóa phiên bản dependency Python, xác định nơi đặt chart/manifests mới, chia task theo contract và tiêu chí RED/GREEN, và định nghĩa lệnh validation offline. Nếu Docker daemon không khả dụng, ghi blocker và chỉ tiếp tục các test/source task độc lập; không chuyển lệnh sang context GKE để né blocker.
