# Chuẩn bị thông tin xác thực

1. Tạo AWS IAM role dùng GitHub OIDC, không tạo access key tĩnh cho CI.
2. Chỉ cấp quyền thủ công cần cho operator. Giới hạn Terraform state và S3 Object Lock theo bucket/prefix.
3. Vertical slice local hiện dùng GitHub MCP mock để tạo preview `local_mock`, nên không cần GitHub token và không mở branch/PR. Chỉ khi bật provider thật mới tạo fine-grained token cho đúng repo, giới hạn quyền Contents cần thiết để tạo branch/PR, rồi cất trong secret manager.
4. Tạo Gemini API key trong Google AI Studio hoặc provider đã được duyệt. Không đưa raw evidence thật nếu chưa được phép.
5. Tạo Cloudflare Tunnel token chỉ sau khi chọn hostname và cấu hình tunnel. Không ghi token vào file mẫu.
6. Slack/Discord webhook chỉ dùng nếu người vận hành duyệt. Giới hạn người nhận.

API local của QuantumShield cần ba bí mật xác thực độc lập: `operator-token`, `falco-webhook-secret` và `falco-forwarder-token`. Tạo từng giá trị từ bộ sinh ngẫu nhiên an toàn về mật mã, ví dụ `openssl rand -hex 32`; mỗi giá trị phải có ít nhất 64 ký tự hex và không được dùng lại. API từ chối giá trị quá ngắn, sai định dạng hoặc bị trùng khi khởi động. Lưu chúng trong Kubernetes Secret local hoặc secret manager đã được duyệt; không dán vào Git hay chat.

Để tạo đầy đủ bộ Secret local của QuantumShield, gồm MCP token và khóa ký, dùng script tạo file được bảo vệ bằng Windows ACL và quy trình import từ file trong [hướng dẫn On-Prem](02-onprem-setup-guide.md).

Mẫu `.env.example` chỉ để trống các biến thay thế: `GEMINI_API_KEY=`, `GITHUB_TOKEN=`, `CLOUDFLARE_TUNNEL_TOKEN=`, `ALERT_WEBHOOK_URL=`. Mẫu `aws-secrets.yaml.example` chứa `[REDACTED_SECRET]`, không phải thông tin xác thực có thể dùng.
