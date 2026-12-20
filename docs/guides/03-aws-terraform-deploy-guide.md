# Triển khai AWS thủ công

Chủ dự án thực hiện sau khi duyệt checklist và xác minh giá, support calendar, region/AZ, budget alert, backup và retention.

Terraform configures account-wide actual-cost email alerts above $5 and $10. Verify the recipient email and acknowledge that billing data can lag; alerts do not stop resources.

Workflow `terraform-validate-ci` checks Terraform changes on PR/push and can also be started manually from GitHub Actions. It has only `contents: read`, initializes the pinned, signature-verified TFLint AWS ruleset, then runs TFLint before formatting/validation/tests. Terraform initializes with `-backend=false`; the workflow does not read remote state or request AWS identity.

The shared TFLint config requires provider default tags `Project` and `Layer`, forbids inline security-group ingress/egress rules, and rejects the deprecated `aws_security_group_rule` resource. Keep security-group rules in standalone ingress/egress resources.

AWS provisioning remains an operator handover. The GitOps renderer takes verified image digests plus the evidence bucket, KMS key, cluster ID, and forensics IRSA role from Terraform outputs and writes them only to a separate generated workspace. LLM and GitHub stay mocked. Mirror all deployed Boutique, Redis, Argo CD, monitoring, orchestrator, Kyverno, and optional cloudflared images to ECR. The worker has no general HTTPS egress. S3 Object Lock uses COMPLIANCE retention with SSE-KMS and exact-version readback; live AWS acceptance has not been performed.

## Secret prerequisites before Argo sync

The default AWS overlay references five Secrets kept outside Git: `qshield-orchestrator-auth` (`operator-token`, `falco-webhook-secret`, `falco-forwarder-token`), `qshield-mcp-auth` (`k8s-mcp`, `forensics-mcp`, `github-mcp`, `containment-mcp`, `trivy-mcp`), `qshield-approval-key` (`approval-hmac`), `qshield-evidence-key` (`evidence-seed`, `evidence-public-keys.json`), and `quantumshield-grafana-auth` (`admin-password` in namespace `monitoring`). The optional `aws-cloudflare` overlay also needs `cloudflare-tunnel-token` (`token` in namespace `boutique`). Create the four QuantumShield service Secrets in `security-ops` and the Grafana Secret in `monitoring` after the EKS cluster is ready and before syncing `quantumshield-aws`. Follow the file-based `kubectl create secret generic --dry-run=client | kubectl apply` procedure in the [on-prem setup guide](02-onprem-setup-guide.md), replacing every context with the explicit `$eksContext`. The monitoring namespace must exist before creating its Secret. Do not commit secret files or values. Each MCP token must be a unique 64-character hex value; the orchestrator fails closed for missing, malformed, or reused MCP credentials.

The optional `qshield-alert-webhook` Secret is not supported by the default AWS network policy: worker egress has no Slack/Discord route. Keep it absent unless an operator-managed egress proxy is configured and reviewed.

## Bootstrap Terraform state trước khi init

Hai Terraform root không tạo backend state của chính chúng. Operator phải chuẩn bị riêng một S3 state bucket trước lần `terraform init` đầu tiên; bucket này tách khỏi evidence/Object Lock bucket. Bật versioning, mã hóa SSE-KMS và Block Public Access. Backend config không chứa credential; dùng AWS role/profile chain và giữ hai file config ngoài repository, mỗi root có một `key` riêng:

```hcl
bucket       = "<state-bucket-name>"
key          = "quantumshield/01-persistent/terraform.tfstate"
region       = "ap-southeast-1"
encrypt      = true
kms_key_id   = "<state-backend-kms-key-arn>"
use_lockfile = true
```

Tạo file thứ hai với key `quantumshield/02-ephemeral-eks/terraform.tfstate`. IAM cho operator/backend cần `s3:ListBucket` giới hạn prefix, `s3:GetObject`/`s3:PutObject` trên `arn:aws:s3:::<state-bucket>/<state-key>` và `s3:GetObject`/`s3:PutObject`/`s3:DeleteObject` trên đúng `<state-key>.tflock`; với `kms_key_id`, cấp `kms:Encrypt`, `kms:Decrypt` và `kms:GenerateDataKey` chỉ trên state key. Không đưa state, backend config, plan hoặc credential vào Git/artifact.

Khởi tạo từng root bằng config file riêng và giữ lockfile provider chỉ đọc:

```powershell
$foundationBackend = Read-Host 'Path to protected foundation backend config'
$eksBackend = Read-Host 'Path to protected EKS backend config'
terraform -chdir=terraform/aws/01-persistent init "-backend-config=$foundationBackend" -lockfile=readonly
terraform -chdir=terraform/aws/02-ephemeral-eks init "-backend-config=$eksBackend" -lockfile=readonly
```

Nếu backend bucket chưa tồn tại, dừng trước `init`; không chuyển hai root này sang local state. S3 backend yêu cầu bucket tạo sẵn; HashiCorp khuyến nghị versioning và hỗ trợ `use_lockfile` cho state locking ([S3 backend](https://developer.hashicorp.com/terraform/language/backend/s3)).

1. Tạo `terraform/aws/01-persistent/terraform.tfvars` cục bộ, không commit. Điền toàn bộ input bắt buộc của persistent root; ví dụ dưới đây cần thay bucket, AZ, repository và email trước khi plan:

   ```hcl
   region                = "ap-southeast-1"
   name                  = "quantumshield"
   bucket_name           = "quantumshield-forensics-worm-replace-me"
   retention_days        = 30
   availability_zones    = ["ap-southeast-1a", "ap-southeast-1b"]
   github_repository     = "OWNER/REPOSITORY"
   github_owner_id       = "12345678"
   github_repository_id = "87654321"
   github_branch         = "main"
   monthly_budget_usd    = 10
   budget_email          = "operator@example.invalid"
   ```

   Replace the example GitHub IDs with the numeric owner and repository IDs returned by `gh api repos/OWNER/REPOSITORY --jq '{owner_id:.owner.id, repository_id:.id}'`. Enable immutable GitHub Actions OIDC subject claims for this repository before applying; the trust subject includes both IDs and the exact branch.

   After applying the persistent root, add these repository-level Actions **variables** (not secrets) under Settings ? Secrets and variables ? Actions. The workflow runs only when repository and branch match these values:

   - `QS_AWS_GITHUB_REPOSITORY`: exact `OWNER/REPOSITORY`.
   - `QS_AWS_GITHUB_BRANCH`: the `github_branch` Terraform value; protect this branch.
   - `QS_AWS_INSPECT_ROLE_ARN`: `terraform -chdir=terraform/aws/01-persistent output -raw github_inspect_role_arn`.
   - `QS_AWS_REGION`, `QS_AWS_ACCOUNT_ID`, `QS_EVIDENCE_BUCKET`, `QS_EVIDENCE_KMS_KEY_ARN`, and `QS_EVIDENCE_RETENTION_DAYS`: the exact persistent-root values/outputs.

   Dispatch `quantumshield-aws-foundation-audit.yaml` manually on that branch to check bucket versioning, Object Lock COMPLIANCE days and SSE-KMS. The role can read only those three bucket configurations; the workflow has no AWS write permission and is not triggered by pull requests. GitHub repositories created after 2026-07-15 or renamed/transferred later use immutable subject claims by default; see [GitHub's OIDC reference](https://docs.github.com/en/actions/reference/security/oidc).

   Xác minh hai AZ thực sự khả dụng trong account/region. `terraform/aws/02-ephemeral-eks/terraform.tfvars.json` được tạo sau khi persistent root đã apply và output `foundation` tồn tại; hướng dẫn tạo file này nằm ở bước 5. `.gitignore` bỏ qua cả hai định dạng tfvars.
2. Kiểm tra backend state và quyền OIDC. Chạy init/plan/validate trước apply.
   Trước khi ghi `addon_versions` vào file vars, tra các bản add-on tương thích đúng region và EKS 1.35; không dùng ngưỡng EBS CSI 1.58.0 làm khuyến nghị phiên bản:

   ```powershell
   $region = 'ap-southeast-1'
   foreach ($addon in @('vpc-cni', 'kube-proxy', 'coredns', 'aws-ebs-csi-driver')) {
     aws eks describe-addon-versions --region $region --kubernetes-version 1.35 --addon-name $addon --output json
     if ($LASTEXITCODE -ne 0) { throw "Could not query compatible versions for $addon." }
   }
   ```

   Chọn release tương thích đang được AWS hỗ trợ, ghi bốn version chính xác vào `addon_versions`, rồi lưu output đã rà soát trong hồ sơ handover. AWS duy trì EBS CSI add-on mới nhất và một bản trước đó; tham khảo [EBS CSI add-on support](https://docs.aws.amazon.com/eks/latest/userguide/ebs-csi.html#considerations). Lệnh tra cứu chỉ đọc, không thay đổi AWS.
3. Chủ dự án tự quyết định apply persistent layer một lần và kiểm tra bucket lock.
4. Lấy outputs `microservice_repository_urls`, `monitoring_repository_urls`, `tunnel_repository_urls`, `kyverno_repository_urls`, `argocd_repository_url` và `orchestrator_repository_url`. Cài Cosign bên cạnh Terraform, AWS CLI, Docker with Buildx, Skaffold, Helm và Git mà publisher yêu cầu; đăng nhập Docker bằng AWS CLI credential chain. Ví dụ PowerShell từ root repo:

   ```powershell
   $region = "ap-southeast-1"
   $accountId = Read-Host 'Expected 12-digit AWS account ID for the ECR repositories'
   $publishReportPath = Join-Path $env:TEMP ("qshield-ecr-publish-" + [guid]::NewGuid().ToString('N') + '.json')
   .\scripts\publish-aws-ecr-images.ps1 -Region $region -ExpectedAccountId $accountId -Publish -OutputPath $publishReportPath
   if ($LASTEXITCODE -ne 0) { throw 'ECR publishing and scan gate failed.' }
   $release = Get-Content -LiteralPath $publishReportPath -Raw | ConvertFrom-Json
   $releaseTag = $release.tag
   ```

The publisher verifies the 22 image repositories and the expected AWS caller account before publishing: ten Boutique/Redis images, two monitoring images, one orchestrator, one Argo CD image, one cloudflared image, and seven Kyverno images. It builds the nine deployed Boutique services, mirrors Redis/Prometheus/Grafana/cloudflared from pinned upstream digests, verifies each Kyverno v1.20.0 image with the upstream keyless Cosign identity before copying its verified digest, and builds the orchestrator for linux/amd64. It verifies Argo CD v3.6.4 with the official keyless Cosign workflow identity, selects the linux/amd64 manifest from that signed index, and copies it to ECR with Docker Buildx imagetools before checking the exact ECR digest. It downloads Kyverno chart 3.10.0 only from its pinned official GitHub release URL, checks the package SHA-256 and chart metadata, renders it with Helm, and requires pinned Trivy 0.61.1 to reject HIGH/CRITICAL misconfiguration before the ECR Helm OCI push. It then pulls the chart back to verify the same package hash. ExistingTag mode re-verifies the Argo CD signature and manifest digest plus the chart package and rendered-manifest scan. Image scan-on-push rejects HIGH/CRITICAL findings across all 22 image digests; the Helm chart artifact uses the separate rendered configuration scan because ECR image scanning does not scan Helm OCI artifacts. A unique immutable qs-* tag makes image scans resumable with -ExistingTag. The publisher returns destination repository@sha256 references and verified upstream source digests; it does not edit or sync Kubernetes manifests.
The publisher requires Helm in addition to Terraform, AWS CLI, Docker with Buildx, Skaffold, Git and Cosign for publish mode; ExistingTag verification also requires Helm, Cosign and Docker with Buildx. Install Helm 3 on the operator workstation and do not add an ECR token to repository files.
Worker IAM is scoped to read-only EC2 discovery in the selected region, the exact EKS cluster ARN, image pulls from the 22 immutable project ECR image repositories in `foundation.image_repository_arns`, and pull-only access to the AWS EKS image registry account for that region. A separate Argo IRSA role can read only the Kyverno chart repository and get an ECR auth token for the selected region. Set `eks_addon_registry_account_id` to the account shown for the selected region in the [AWS EKS add-on image registry table](https://docs.aws.amazon.com/eks/latest/userguide/add-ons-images.html); the persistent root defaults to `602401143452` for `ap-southeast-1`. Pass the complete `foundation` object from the persistent root into the ephemeral root.
The operator identity running the publisher and renderer needs image push/pull/describe permissions on the 22 image repositories and Helm chart pull/push/describe permissions on `quantumshield/kyverno`. The renderer uses `sts:GetCallerIdentity`, `ecr:DescribeImages`, and `ecr:DescribeImageScanFindings` as read-only checks; scope the ECR reads to those 22 image repositories. `ecr:GetAuthorizationToken` is region-scoped and uses `Resource = "*"`. Keep these operator permissions separate from the runtime IRSA role.

5. Tạo `terraform/aws/02-ephemeral-eks/terraform.tfvars.json` sau persistent apply. Lệnh dưới đây lấy đúng `foundation` object từ remote state, hỏi operator role đã chuẩn bị và bốn add-on release đã tra ở bước 2, rồi từ chối ghi đè file sẵn có:

   ```powershell
   $foundationJson = terraform -chdir=terraform/aws/01-persistent output -json foundation
   if ($LASTEXITCODE -ne 0) { throw 'Could not read the persistent foundation output.' }
   $foundation = $foundationJson | ConvertFrom-Json
   $operatorRoleArn = Read-Host 'Existing operator IAM role ARN for EKS access'
   $addonVersions = [ordered]@{
     vpc_cni    = Read-Host 'Exact VPC CNI add-on version'
     kube_proxy = Read-Host 'Exact kube-proxy add-on version'
     coredns    = Read-Host 'Exact CoreDNS add-on version'
     ebs_csi    = Read-Host 'Exact EBS CSI add-on version'
   }
   $eksVars = [ordered]@{
     foundation = $foundation
     operator_role_arn = $operatorRoleArn
     addon_versions = $addonVersions
     general_https_egress_cidrs = @()
     cloudflare_tunnel_egress_enabled = $false
   }
   $eksVarsPath = Join-Path (Get-Location) 'terraform/aws/02-ephemeral-eks/terraform.tfvars.json'
   if (Test-Path -LiteralPath $eksVarsPath) { throw "Refusing to overwrite $eksVarsPath; review it manually." }
   $eksVarsJson = ConvertTo-Json -InputObject $eksVars -Depth 20
   [IO.File]::WriteAllText($eksVarsPath, $eksVarsJson, [Text.UTF8Encoding]::new($false))
   ```

   Các giá trị mặc định giữ public endpoint và general worker HTTPS egress tắt; chỉ thêm `operator_private_sg_id` hoặc `operator_public_ipv4` sau khi đã xem xét đường truy cập cần thiết. Terraform root ephemeral EKS quản lý log group control-plane `/aws/eks/<cluster-name>/cluster` với retention 30 ngày và xóa group khi destroy root ephemeral; AWS có thể tạo lại group trong khi xử lý các log đang gửi. Incident evidence dài hạn vẫn nằm trong S3 Object Lock persistent. Nếu adopt EKS cluster đã tồn tại, lấy cluster name từ `foundation.name`, rồi import group trước plan để Terraform không cố tạo lại tên đã có:

   For an earlier deployment whose persistent Terraform state still tracks this log group, use that root's configured backend to detach the resource before planning again. `terraform state rm` removes the state binding without deleting the AWS log group. Import the existing group into the ephemeral root below. Run the detach command only if that address exists in the persistent state.

   ```powershell
   terraform -chdir=terraform/aws/01-persistent state list | Select-String -SimpleMatch aws_cloudwatch_log_group.control_plane
   terraform -chdir=terraform/aws/01-persistent state rm aws_cloudwatch_log_group.control_plane
   ```

   ```powershell
   $clusterName = $foundation.name
   terraform -chdir=terraform/aws/02-ephemeral-eks import -var-file=terraform.tfvars.json aws_cloudwatch_log_group.control_plane "/aws/eks/$clusterName/cluster"
   ```

   Sau khi cluster được tạo, tạo context có tên riêng để các lệnh handover luôn chỉ rõ đích:

   ```powershell
   $clusterName = terraform -chdir=terraform/aws/02-ephemeral-eks output -raw cluster_name
   aws eks update-kubeconfig --region $region --name $clusterName --alias "quantumshield-eks-$clusterName"
   $eksContext = "quantumshield-eks-$clusterName"
   kubectl --context $eksContext cluster-info
   ```

   Với lifecycle vận hành có confirmation và kiểm tra caller/context, dùng [FinOps start/stop playbook](04-finops-start-stop-playbook.md) để tạo plan EKS và teardown lớp ephemeral. Playbook không thay thế các bước mirror image, cấu hình secret, CNI strict-mode, Argo sync hoặc kiểm chứng live trong guide này.

   Xác nhận endpoint/context thuộc đúng cluster trước mọi lệnh ghi. Root này tạo Interface VPC Endpoints cho S3, STS, EC2, ECR API, ECR Docker và EKS trên từng worker subnet; worker SG chỉ cho peer, private endpoint và TCP/443 tới cluster security group để kubelet đăng ký/gọi Kubernetes API. General internet TCP/443 egress bị tắt. Nếu bootstrap hoặc Argo CD GitOps source còn cần HTTPS public, chỉ thêm CIDR IPv4 public canonical có prefix `/24` hoặc hẹp hơn vào `general_https_egress_cidrs`; Terraform từ chối các dải private/shared/special-use được liệt kê trong IANA registry. Mirror source nội bộ rồi plan/apply lại với tập CIDR rỗng để xóa rule internet. S3 đặt `private_dns_only_for_inbound_resolver_endpoint=false` để request trong VPC resolve tới ENI riêng. Mirror và xác minh scan mọi workload image trước khi tạo workload.
   `addon_versions.vpc_cni` phải từ `v1.21.0-eksbuild.*` trở lên để hỗ trợ Kubernetes NetworkPolicy; Terraform từ chối bản thấp hơn. Operator vẫn phải chọn exact add-on versions tương thích EKS 1.35 và region mục tiêu.

   Terraform ghim EKS Service CIDR thành `10.96.0.0/12`, vì security-ops NetworkPolicy cho phép Kubernetes API Service tại `10.96.0.1:443`. Không đổi riêng CIDR này nếu chưa cập nhật đồng bộ policy egress.
   Chưa bật strict mode ở bước này. Trước khi sync workload, hoàn tất bước 6 để render endpoint IP và áp dụng policy egress của CoreDNS, EBS CSI, Argo CD và Kyverno; strict mode có thể làm Pod không hoạt động nếu thiếu policy DNS/egress.

6. Sau khi endpoint có trong state, chạy `scripts/render-aws-forensics-egress.ps1`. Script đọc Terraform output, dùng AWS CLI `describe-network-interfaces` trong region đã chọn để phân giải ENI private IP, rồi render policy cho forensics MCP (S3/STS) và EBS CSI controller (EC2/STS) theo đúng endpoint IP `/32`; DNS chỉ tới CoreDNS và API chỉ tới `10.96.0.1:443`. Review các file policy và áp dụng chúng trước khi bật strict mode:

   ```powershell
   .\scripts\render-aws-forensics-egress.ps1
   kubectl --context $eksContext apply -f argocd/bootstrap/argocd-namespace.yaml -f argocd/apps/00-system-namespaces.yaml
   kubectl --context $eksContext apply -f kustomize/overlays/aws/coredns-upstream-egress.yaml -f kustomize/overlays/aws/ebs-csi-egress.yaml -f kustomize/overlays/aws/forensics-s3-egress.yaml
   kubectl --context $eksContext get networkpolicy -n kube-system coredns-upstream-egress ebs-csi-egress
   kubectl --context $eksContext get networkpolicy -n security-ops forensics-s3-egress
   kubectl --context $eksContext apply -f argocd/apps/01-argocd-egress.yaml -f argocd/apps/02-kyverno-egress.yaml
   kubectl --context $eksContext get networkpolicy -n argocd argocd-egress
   kubectl --context $eksContext get networkpolicy -n kyverno kyverno-egress
   ```

   Policy Argo CD cho phép HTTPS egress; worker security group vẫn giới hạn đích theo `general_https_egress_cidrs`, nên mirror Git repository nội bộ hoặc cấp allowlist CIDR đã review trước khi Argo sync. Kyverno chart lấy từ ECR OCI. Chạy lại renderer và áp dụng policies sau khi thay endpoint/subnet. Cho tới khi renderer chạy và policies được sync, egress HTTPS của các controller bị chặn và AWS WORM chưa hoạt động.

   Sau khi policies hệ thống đã được áp dụng, preflight account/region/endpoint, trạng thái add-on và so sánh từng policy với manifest trên cluster trước khi bật chế độ fail-closed. Lệnh preflight chỉ dùng `kubectl diff` (server-side dry-run, không lưu thay đổi); dùng đúng account ID đã xác nhận ở bước 4:

   ```powershell
   .\scripts\check-aws-cni-strict.ps1 -ClusterName $clusterName -Context $eksContext -Region $region -ExpectedAccountId $accountId -PreflightOnly
   ```

   `kubectl diff` trả khác biệt nếu policy hoặc namespace còn thiếu/lệch, và lỗi nếu API server từ chối dry-run. Operator cần quyền đọc và quyền PATCH/CREATE/UPDATE dry-run trên các manifest này. Chỉ khi preflight PASS mới đặt `NETWORK_POLICY_ENFORCING_MODE=strict`, đợi DaemonSet rollout rồi chạy verifier đầy đủ:

   ```powershell
   .\scripts\set-aws-cni-strict.ps1 -ClusterName $clusterName -Context $eksContext -Region $region -ExpectedAccountId $accountId
   ```

   Verifier kiểm tra caller account/region, endpoint context khớp chính xác EKS cluster, add-on `ACTIVE` ở phiên bản tối thiểu `1.21.0`, `enableNetworkPolicy=true`, `aws-eks-nodeagent` có đúng một cờ `--enable-network-policy=true`, mọi node `aws-node` đã Ready và mode là `strict`. Chạy lại verifier sau mỗi lần cập nhật VPC CNI add-on vì thay đổi trực tiếp trên DaemonSet có thể bị ghi đè.
Admission policies are deployed separately through Argo CD Applications. Sync `kyverno` first and wait for its controllers and CRDs to become ready; then sync `quantumshield-policies` and confirm the ValidatingPolicy resources are accepted; only after that sync `quantumshield-aws`. These applications have no automated sync. Kyverno 1.20.0 uses chart 3.10.0 according to the [official installation guide](https://kyverno.io/docs/installation/installation/).

7. Render a dedicated AWS GitOps workspace from the successful publisher report and Terraform outputs. This keeps generated account-specific values and image digests out of the source checkout. Enter the exact owner/repository that will receive the rendered tree and the intended branch or tag:

   ~~~powershell
   $gitRepository = Read-Host 'GitHub owner/repository for the GitOps tree'
   $targetRevision = Read-Host 'Git branch or tag for Argo CD'
   $renderedPath = Join-Path $env:TEMP ('qshield-aws-gitops-' + [guid]::NewGuid().ToString('N'))
   & ./scripts/render-aws-deployment.ps1 -PublishReportPath $publishReportPath -ExpectedAccountId $accountId -GitRepository $gitRepository -TargetRevision $targetRevision -OutputPath $renderedPath
   if ($LASTEXITCODE -ne 0) { throw 'AWS GitOps rendering failed.' }
   Get-Content -LiteralPath (Join-Path $renderedPath 'README.md')
   ~~~

   The renderer requires all 22 exact ECR repository@digest references and clean completed HIGH/CRITICAL scan counts. It verifies the current AWS caller account, resolves each publisher tag to the reported digest in ECR, and re-reads every digest's scan result before using the persistent and ephemeral Terraform outputs. Its AWS calls are STS/ECR reads only. It checks account/region/cluster consistency, substitutes image digests and AWS-specific values in a unique staging directory, rejects unresolved placeholders, and atomically publishes to a new output directory outside the source checkout. The Argo CD and Redis chart images use the same immutable `$releaseTag` from the publisher report. Review the generated diff, render overlays with kubectl kustomize, and run the configured policy scanners. Commit this generated tree to the owner-controlled GitOps repository before applying Argo CD Applications. The source checkout remains the place to update common manifests; regenerate this tree after changes to those sources or after publishing a new image release.

   After preparing and reviewing the output tree, install the pinned Argo CD chart and bootstrap its Kyverno ECR credential refresh using the generated files. All paths below are relative to the generated workspace:

   ~~~powershell
   Push-Location $renderedPath
   try {
     helm repo add argo https://argoproj.github.io/argo-helm --force-update
     if ($LASTEXITCODE -ne 0) { throw 'Could not configure the pinned Argo Helm repository.' }
     helm repo update argo
     if ($LASTEXITCODE -ne 0) { throw 'Could not refresh the pinned Argo Helm repository index.' }
     $argoChartDirectory = Join-Path $env:TEMP ('qshield-argo-chart-' + [guid]::NewGuid().ToString('N'))
     New-Item -ItemType Directory -Path $argoChartDirectory | Out-Null
     helm pull argo/argo-cd --version 10.20.4 --destination $argoChartDirectory
     if ($LASTEXITCODE -ne 0) { throw 'Could not download the pinned Argo CD chart.' }
     $argoChartPath = Join-Path $argoChartDirectory 'argo-cd-10.20.4.tgz'
     $argoChartSha256 = (Get-FileHash -LiteralPath $argoChartPath -Algorithm SHA256).Hash.ToLowerInvariant()
     if ($argoChartSha256 -ne 'e4bff97cb24481fdc6a55b5b9a9ce23df4e77b02e4d8319c3bd9c17d78038707') { throw 'Argo CD chart package SHA-256 mismatch; no cluster install was attempted.' }
     helm upgrade --install argocd $argoChartPath --namespace argocd --kube-context $eksContext --values argocd/bootstrap/helm-values.yaml --set-string global.image.tag=$releaseTag --set-string redis.image.tag=$releaseTag --wait --timeout 10m
     if ($LASTEXITCODE -ne 0) { throw 'Argo CD Helm installation failed; inspect Pods and events before retrying.' }
     kubectl --context $eksContext apply -f argocd/bootstrap/kyverno-ecr-credentials.yaml
     if ($LASTEXITCODE -ne 0) { throw 'Could not install the Kyverno ECR credential refresh RBAC, Secret and CronJob.' }
     $initialRefreshJob = 'argocd-ecr-credential-refresh-initial-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
     kubectl --context $eksContext create job $initialRefreshJob --from=cronjob/argocd-ecr-credential-refresh -n argocd
     if ($LASTEXITCODE -ne 0) { throw 'Could not start the initial ECR credential refresh.' }
     kubectl --context $eksContext wait --for=condition=complete "job/$initialRefreshJob" -n argocd --timeout=180s
     if ($LASTEXITCODE -ne 0) { throw 'The initial ECR credential refresh did not complete; do not start Argo reconciliation.' }
     kubectl --context $eksContext apply -f argocd/app-of-apps.yaml
     if ($LASTEXITCODE -ne 0) { throw 'Could not apply the Argo CD root Application.' }
   } finally { Pop-Location }
   ~~~

   Terraform output validation, AWS identity/ECR checks, and manifest generation are read-only. Review generated manifests and externally provisioned Secrets before cluster changes. Argo sync remains manual; deploy Kyverno first, then its policies, and finally workloads.

8. Xác minh CNI network policy, EBS CSI, node allocatable, OIDC/IRSA và Argo sync.
   Sau khi Argo đã đồng bộ Grafana và Secret `quantumshield-grafana-auth` tồn tại trong namespace `monitoring`, chỉ mở dashboard qua loopback:

   ```powershell
   kubectl --context $eksContext -n monitoring port-forward --address 127.0.0.1 svc/grafana 3000:3000
   ```

   Đăng nhập bằng `admin` và mật khẩu trong Secret đã nhập trước Argo sync. Không tạo public Ingress/LoadBalancer cho dashboard.

9. Xác minh TLS PQC từng hop, receipt WORM và kiểm tra restore. Không gửi credential qua chat.
10. Sau demo, dùng guide FinOps để teardown lớp ephemeral, kiểm kê và giữ evidence.

Assistant không chạy `terraform apply/destroy/import`, AWS mutation, cloud apply hoặc git push.

## Kyverno admission acceptance

After the AWS overlay is synced and the `boutique` namespace default-deny policy exists, run the admission probe with the explicit EKS context:

```powershell
.\scripts\probe-kyverno-admission.ps1 -Context $eksContext
```

The probe permits only a direct HTTPS EKS endpoint. It server-side dry-runs unique Pod manifests: the tag-only image must be denied by `require-image-digest`, while the non-root digest-pinned image must pass. It also impersonates `containment-mcp` to confirm a state-only paymentservice patch passes while a Pod-spec change and a non-paymentservice state change are denied. This requires operator permission to impersonate that service account and Ready active paymentservice/frontend Pods. All requests use server-side dry-run and persist no changes; record the API-server results in the handover evidence.


## Optional AWS Cloudflare Tunnel

Enable `cloudflare_tunnel_egress_enabled = true` in the ephemeral Terraform root and review the plan before applying. This adds only UDP/7844 egress to Cloudflare's 20 documented global Tunnel IPv4 endpoints. Create a remotely-managed tunnel and hostname route to `http://frontend.boutique.svc.cluster.local:80`; require a Cloudflare Access application and allow policy before exposing the hostname.

After the base AWS overlay has created namespace `boutique`, create the token Secret from a protected local file. Then change the existing `argocd/apps/quantumshield-aws.yaml` source path to `kustomize/overlays/aws-cloudflare` and let that same Application sync, so common resources retain a single GitOps owner.

```powershell
$tunnelTokenPath = Read-Host 'Path to the protected Cloudflare tunnel token file'
kubectl --context $eksContext -n boutique create secret generic cloudflare-tunnel-token `
  --from-file="token=$tunnelTokenPath" --dry-run=client -o yaml | `
  kubectl --context $eksContext apply -f -
if ($LASTEXITCODE -ne 0) { throw 'Could not create the Cloudflare tunnel Secret.' }
```

The tunnel path uses the ECR-mirrored digest from the publisher output. Its connector-to-Cloudflare hop requires post-quantum key agreement; verify tunnel health and each other TLS hop separately. The AWS Terraform, EKS, ECR, DNS, Access policy, and tunnel have not been deployed or tested from this workspace.
