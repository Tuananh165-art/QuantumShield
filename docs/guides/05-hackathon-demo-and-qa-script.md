# Demo và câu hỏi phản biện

## Kịch bản 7 phút

| Thời gian | Màn hình | Kết quả |
|---|---|---|
| 0:00–1:20 | Kyverno policy (offline) | Kyverno CLI từ chối fixture image chỉ dùng tag; không phải admission trực tiếp trên cluster local |
| 1:20–2:40 | PQC local | Hybrid handshake thành công, classical bị từ chối |
| 2:40–4:00 | Falco | Chạy `demo-attack.ps1 -ReadHoneySecret` để đọc marker giả lập trong paymentservice; script chờ API nhận event Falco mới đúng Pod UID. Nội dung được bỏ vào `/dev/null`; operator kiểm tra incident trên dashboard. |
| 4:00–7:00 | DFIR/HITL | Receipt verified, approval mô phỏng, target UID được cô lập |

Chỉ dùng replay `source=synthetic_replay` khi driver hoặc Falco runtime không khả dụng; không trình bày replay như event kernel. Reset fixture sau mỗi lượt. Lệnh đọc marker chỉ báo PASS khi API nhận incident Falco mới gắn đúng Pod UID; chỉ ghi nhận phát hiện runtime khi Falco thực sự nhận syscall.

Màn đầu trình bày kết quả CI/offline policy check bằng Kyverno CLI 1.20.0, không cài Kyverno vào kind/on-prem. Có thể tái hiện tại repo root nếu đã có Kyverno CLI 1.20.0 trong `PATH`:

```powershell
kyverno test kustomize/security/kyverno/tests
```

Lệnh phải xác nhận fixture image dùng tag bị policy từ chối và fixture digest hợp lệ được chấp nhận. Admission server-side trực tiếp chỉ được kiểm tra trên EKS sau khi Kyverno/GitOps sẵn sàng, bằng `scripts/probe-kyverno-admission.ps1 -Context $eksContext`; đó là bước bàn giao riêng, không thuộc vertical slice local.

## Câu hỏi BGK

1. Vì sao hybrid PQC? Giữ tương thích và tăng khả năng chống lượng tử.
2. Tunnel bảo vệ hop nào? Connector tới Cloudflare, kiểm tra origin riêng.
3. Public TLS có strict không? Hostname tương thích; NGINX local strict.
4. ML-DSA chứng minh gì? Chữ ký và integrity, không chứng minh collector đúng.
5. Object Lock bảo vệ gì? Object version trong retention đã cấu hình.
6. Agent có tự cô lập không? Approval người vận hành bắt buộc.
7. LLM có raw log không? Chỉ trường allowlist đã redacted.
8. Prompt injection xử lý sao? Log là dữ liệu, model không có tool ghi.
9. Vì sao policy label? Writer có quyền hẹp, policy GitOps cố định.
10. NetworkPolicy deny thắng allow? Native policies cộng dồn, nên selectors/admission/probes bắt buộc.
11. Distroless thu evidence sao? Kubernetes API, không exec.
12. Nếu chữ ký sai? Không mở approval.
13. Nếu Spot bị thu hồi? Local replay và checkpoint recovery.
14. Có HA agent không? Không, SQLite một replica cho demo.
15. Chi phí đã chắc chưa? Chỉ phần EKS/IP nêu rõ; các khoản khác phải tính lại.
