# Checklist bàn giao thủ công

Chủ dự án tự điền GitHub repo/branch, AWS account, alert recipient, Cloudflare domain, provider key location, signing key custody, bucket physical name, retention period từ `foundation.retention_days`, approver identities và budget. Không đặt secret thật trong checklist đã commit.

**Region gate:** trước mọi tfvars, backend config hoặc publisher command, ghi Region được gán trong AWS Settings → View all projects → New Project → Overview → Additional Info → Region. Giá trị `AWS_REGION`/CLI profile hiện có chỉ là cấu hình client, không xác nhận Region của project. Tra EKS add-on image registry account ID cho đúng Region; Terraform không còn default cho hai input này.

**PQC image gate:** publisher/renderer hiện kiểm tra 23 digest-bound ECR image, gồm `pqc-nginx`. Trước Argo sync, tạo `qshield-pqc-tls` trong namespace `pqc-edge` từ file bảo vệ ngoài checkout; sau sync, lưu probe TLS 1.3 hybrid result và CA/hostname verification receipt. Build/render/local fixture test không thay thế probe trên EKS.

**Dashboard gate:** stage map mô tả các stage của pipeline; workflow cards lấy public GitHub Actions run history qua browser read-only API. Private repository, rate limit hoặc offline mode hiển thị fallback. Chưa có browser E2E hoặc hosted Actions run trong bằng chứng hiện có.

Trình tự: rà soát trigger GKE; chuẩn bị OIDC/state; xác minh giá và ngân sách; tạo persistent storage; tạo EKS; kiểm tra CNI/IRSA; sync GitOps; kiểm tra từng hop PQC; kiểm tra WORM/signature; rehearsal local; duyệt demo; teardown ephemeral; kiểm kê tài nguyên và lưu receipt.

Assistant không thực thi deploy. CẤM `terraform apply/destroy/import`, lệnh AWS mutation, cloud apply và `git push` tự động. Chỉ operator tự chạy sau review plan và xác nhận budget. Ghi command, timestamp, identity và kết quả trong biên bản bàn giao, không ghi credential.

## GitHub repository safeguards

- Đặt quyền `GITHUB_TOKEN` mặc định của repository ở mức read-only; chỉ cấp quyền cao hơn trong đúng workflow cần thiết.
- Bảo vệ `main`: yêu cầu review và các check CI bắt buộc, cấm force-push/xóa branch, giới hạn người có quyền bypass.
- Chỉ cho phép GitHub Actions đã được review và pin bằng commit SHA; hạn chế người được chạy workflow thủ công có `contents: write`, `pull-requests: write` hoặc `id-token: write`.
- Kiểm tra AWS OIDC trust policy theo repository ID, branch và audience trước khi lưu các repository variables. Workflow phát hành GCP kế thừa đã được gỡ; không cấu hình GCP Workload Identity hoặc secrets trong repository QuantumShield. AWS foundation audit chỉ đọc S3/KMS. Publisher ECR hiện chạy thủ công từ máy operator sau khi Terraform state, AWS role và ECR scan gate đã sẵn sàng.

## EKS add-on version evidence

Trước khi điền `addon_versions` cho Kubernetes 1.35, operator tra các phiên bản tương thích trong đúng AWS region rồi ghi lại bốn giá trị đã chọn cùng output nguồn:

```powershell
$region = Read-Host 'AWS Project Region from AWS Settings > View all projects > New Project > Overview > Additional Info > Region'
if ($region -notmatch '^[a-z]{2}(-gov)?-[a-z]+-[0-9]$') { throw 'Enter the confirmed AWS Project Region.' }
foreach ($addon in @('vpc-cni', 'kube-proxy', 'coredns', 'aws-ebs-csi-driver')) {
  aws eks describe-addon-versions --region $region --kubernetes-version 1.35 --addon-name $addon --output json
  if ($LASTEXITCODE -ne 0) { throw "Could not query compatible versions for $addon." }
}
```

Chọn release compatible đang được AWS hỗ trợ. Ngưỡng EBS CSI `v1.58.0` chỉ bảo đảm tính năng cluster-scoped tagging; AWS hỗ trợ add-on mới nhất và một bản trước, nên ngưỡng này không đủ để kết luận version còn được hỗ trợ. Lệnh trên chỉ đọc danh mục version. Tham khảo [AWS EBS CSI support policy](https://docs.aws.amazon.com/eks/latest/userguide/ebs-csi.html#considerations).

## AWS evidence-retention binding

- Ghi lại `foundation.retention_days` sau khi apply persistent root; không tự đặt thời hạn riêng trong overlay.
- Trước khi sync `kustomize/overlays/aws`, xác nhận `forensics-mcp` có `QS_WORM_MODE=s3` và `QS_EVIDENCE_RETENTION_DAYS` bằng đúng giá trị foundation.
- On-prem mặc định dùng WORM mock; chỉ tuyên bố chain-of-custody WORM thật khi chọn `kustomize/overlays/onprem-minio` và xác minh MinIO bucket COMPLIANCE retention, version ID, signature và hash qua receipt.
- Sau khi forensics MCP ghi receipt, đối chiếu thời hạn trong manifest với retention COMPLIANCE đọc từ đúng S3 object version. Nếu receipt hoặc version read-back không khớp, dừng approval/containment và điều tra cấu hình bucket, clock và quyền IRSA.

## AWS worker egress gate

The publisher pins the official Kyverno `3.10.0` chart package by SHA-256 and verifies the ECR OCI round-trip. Bootstrap `argocd/bootstrap/kyverno-ecr-credentials.yaml` before applying the root Application: its dedicated IRSA CronJob rotates the short-lived ECR token every six hours, and its Role can patch only the named Kyverno repository Secret. Run the initial refresh Job and require `Complete` before Argo reconciles `argocd/apps/kyverno.yaml`. This self-managed Argo install does not use the EKS Argo CD Capability integration.

Confirm `general_https_egress_cidrs` is empty in the reviewed EKS plan only after all active bootstrap and GitOps sources are reachable without public worker egress. If bootstrap or GitOps still needs public HTTPS, record the owner and canonical public IPv4 CIDRs with `/24` or longer prefixes; Terraform rejects selected private/shared/special-use ranges from the IANA registry. Mirror the sources, plan again, and verify the rules are removed before calling worker egress restricted.

Confirm the EKS public API endpoint is disabled unless there is a reviewed need for it. If enabled, use only the operator's globally routable IPv4 `/32` entries in `operator_public_ipv4`; Terraform rejects selected private, shared, loopback, link-local, documentation, multicast and reserved ranges. Prefer `operator_private_sg_id` when the operator host can reach the VPC.

## Kyverno admission acceptance

After the AWS overlay is synced and the `boutique` namespace default-deny policy exists, run the admission probe with the explicit EKS context:

```powershell
.\scripts\probe-kyverno-admission.ps1 -Context $eksContext
```

The probe permits only a direct HTTPS EKS endpoint. It server-side dry-runs unique Pod manifests: the tag-only image must be denied by `require-image-digest`, while the non-root digest-pinned image must pass. It also impersonates `containment-mcp` to confirm a state-only paymentservice patch passes while a Pod-spec change and a non-paymentservice state change are denied. This requires operator permission to impersonate that service account and Ready active paymentservice/frontend Pods. All requests use server-side dry-run and persist no changes; record the API-server results in the handover evidence.
