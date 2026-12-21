# QuantumShield: Bổ sung GitHub egress cho EKS

Tài liệu này hướng dẫn cấp quyền HTTPS outbound cho Argo CD repo-server để đọc repository GitHub, đồng thời giữ egress TCP/443 trực tiếp của các worker EKS ở trạng thái bị chặn. Phương án dùng một proxy Squid EC2 AL2023 tùy chọn trong cùng VPC. Security Group chỉ cho worker EKS truy cập cổng proxy; Squid chỉ cho phép HTTPS CONNECT tới domain `github.com` và `githubusercontent.com`.

## Lưu ý bảo mật và chi phí

- Worker Security Group chỉ được egress TCP/3128 tới proxy Security Group. Giữ `general_https_egress_cidrs = []`.
- Proxy Security Group chỉ nhận ingress TCP/3128 từ worker Security Group. Không tạo luật SSH hoặc ingress từ Internet.
- Bản thân proxy có egress TCP/443 ra Internet để cài Squid ở lần khởi động đầu và mở kết nối CONNECT tới GitHub. Squid giới hạn domain mà client được proxy tới như mô tả ở trên. Nếu host proxy bị chiếm quyền, tiến trình trên host có thể có outbound rộng hơn client Squid.
- Proxy gồm một EC2 `t3.micro`, một ổ gốc gp3 8 GiB được mã hóa và một public IPv4 tại một AZ. Sẽ phát sinh phí EC2, lưu trữ, public IPv4 và truyền dữ liệu; đây cũng là một điểm lỗi đơn. AWS Budget hiện tại gửi cảnh báo, không tự dừng tài nguyên.
- Không tắt hoặc xóa proxy khi Argo CD còn cần làm mới nguồn GitHub. Phương án có thể giảm chi phí hơn là mirror repository GitOps vào dịch vụ nội bộ đã có private route được duyệt, nhưng cần thiết kế riêng về source of truth và đồng bộ.

Terraform lấy AMI AL2023 x86-64 mới nhất trong Region từ public Parameter Store. Xem [tài liệu AWS về public AMI parameters](https://docs.aws.amazon.com/systems-manager/latest/userguide/parameter-store-public-parameters-ami.html). AWS cho phép tham chiếu Security Group trong luật egress/ingress để giới hạn cổng proxy theo ENI gắn với worker Security Group; xem [tài liệu Security Group rules](https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html).

## 1. Cập nhật và rà soát source checkout

Chạy PowerShell từ thư mục gốc repository:

```powershell
Set-Location F:\microservices-demo
git diff -- terraform/aws/02-ephemeral-eks/main.tf terraform/aws/02-ephemeral-eks/variables.tf terraform/aws/02-ephemeral-eks/outputs.tf argocd/apps/01-argocd-egress.yaml argocd/bootstrap/helm-values.yaml scripts/render-aws-deployment.ps1 scripts/test-render-aws-deployment.ps1
terraform -chdir=terraform/aws/02-ephemeral-eks fmt -check
terraform -chdir=terraform/aws/02-ephemeral-eks validate -no-color
```

Kết quả mong đợi: kiểm tra format không báo diff và validate in `Success!`. Rà soát diff để bảo đảm chỉ có Terraform proxy, giá trị proxy của Argo, phần renderer và dữ liệu fixture tương ứng. Runbook này không chạy `terraform apply` và không thay đổi cluster.

Sau khi review, commit và push các thay đổi source lên GitHub repository mà Argo sẽ dùng. Không đưa Terraform plan, `terraform.tfvars.json` local, AWS credentials hoặc file Secret vào commit:

```powershell
git status --short
git add terraform/aws/02-ephemeral-eks/main.tf terraform/aws/02-ephemeral-eks/variables.tf terraform/aws/02-ephemeral-eks/outputs.tf terraform/aws/02-ephemeral-eks/README.md argocd/apps/01-argocd-egress.yaml argocd/bootstrap/helm-values.yaml scripts/render-aws-deployment.ps1 scripts/test-render-aws-deployment.ps1
git diff --cached --check
git diff --cached --stat
```

Kiểm tra danh sách và nội dung đã stage rồi mới tạo commit và push lên đúng GitOps branch. Không dùng `git add .` vì checkout có thể chứa file test/tạm không liên quan.

## 2. Bật proxy trong biến đầu vào EKS

Trước tiên đặt và xác minh AWS project cùng selected Region. Các giá trị dưới đây khớp triển khai hiện tại:

```powershell
$ErrorActionPreference = 'Stop'
$profile = 'quantumshield-project'
$region = 'ap-southeast-2'
$expectedAccountId = '310649434686'
$env:AWS_PROFILE = $profile
$env:AWS_REGION = $region
$env:AWS_DEFAULT_REGION = $region
$identity = aws sts get-caller-identity --profile $profile --region $region --output json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $identity.Account -ne $expectedAccountId) { throw 'Xác minh AWS caller/project thất bại.' }
```

File biến EKS hiện có là HCL `terraform/aws/02-ephemeral-eks/terraform.tfvars`, để local và không commit. Không tạo thêm `terraform.tfvars.json`. Kiểm tra file HCL và bảo đảm danh sách HTTPS trực tiếp vẫn rỗng:

```powershell
$eksVarsPath = Join-Path (Get-Location) 'terraform/aws/02-ephemeral-eks/terraform.tfvars'
if (!(Test-Path -LiteralPath $eksVarsPath -PathType Leaf)) { throw "Không tìm thấy file biến EKS: $eksVarsPath" }
$directEgressSetting = Select-String -LiteralPath $eksVarsPath -Pattern '^general_https_egress_cidrs\s*=' -ErrorAction SilentlyContinue
if ($directEgressSetting) { throw 'Rà soát general_https_egress_cidrs trong terraform.tfvars; cần là tập rỗng.' }
$emptyJsonPath = Join-Path (Get-Location) 'terraform/aws/02-ephemeral-eks/terraform.tfvars.json'
if (Test-Path -LiteralPath $emptyJsonPath) {
  if ((Get-Item -LiteralPath $emptyJsonPath).Length -ne 0) { throw 'terraform.tfvars.json đã có nội dung; không tự ghi đè, hãy rà soát thủ công.' }
  Remove-Item -LiteralPath $emptyJsonPath -Force
}
```

Chỉ bật proxy cho plan bằng `-var 'github_egress_proxy_enabled=true'`; không cần sửa `terraform.tfvars`.

## 3. Tạo và rà soát Terraform plan

Dùng cấu hình S3 backend và lockfile hiện có của EKS root. Terraform tự nạp file `terraform.tfvars` nằm trong root này; không truyền thêm `-var-file` cho file đó. Plan dự kiến tạo một EC2 proxy, Security Group proxy cùng hai luật của proxy, và thêm một luật worker egress tới proxy trên TCP/3128. Plan không được thay thế EKS cluster, worker group hoặc tài nguyên persistent root.

```powershell
$planDir = Join-Path $env:LOCALAPPDATA 'QuantumShield\terraform-plans'
New-Item -ItemType Directory -Path $planDir -Force | Out-Null
$proxyPlan = Join-Path $planDir '02-ephemeral-eks-github-proxy.tfplan'
terraform -chdir=terraform/aws/02-ephemeral-eks plan -var=github_egress_proxy_enabled=true "-out=$proxyPlan"
if ($LASTEXITCODE -ne 0) { throw 'EKS proxy plan thất bại; không apply.' }
terraform -chdir=terraform/aws/02-ephemeral-eks show -no-color $proxyPlan
if ($LASTEXITCODE -ne 0) { throw 'Không đọc được saved EKS proxy plan.' }
```

Đọc toàn bộ plan. Dừng nếu plan đề xuất thay thế EKS cluster/node group, xóa tài nguyên không liên quan, mở worker TCP/443 tới `0.0.0.0/0`, thêm SSH rule hoặc dùng sai subnet/Region. Plan này tạo public IPv4 và chi phí định kỳ. Chỉ sau khi chấp nhận plan đã rà soát, apply đúng saved plan đó:

```powershell
terraform -chdir=terraform/aws/02-ephemeral-eks apply $proxyPlan
if ($LASTEXITCODE -ne 0) { throw 'Terraform apply proxy thất bại.' }
```

## 4. Xác nhận Terraform output và EC2 proxy

```powershell
$proxyIp = terraform -chdir=terraform/aws/02-ephemeral-eks output -raw github_egress_proxy_private_ip
if ($LASTEXITCODE -ne 0 -or $proxyIp -notmatch '^10\.42\.(\d{1,3})\.(\d{1,3})$') { throw 'Thiếu proxy private IP hoặc IP nằm ngoài VPC QuantumShield.' }
"GitHub proxy private IP: $proxyIp"
```

Trong AWS Console ở `ap-southeast-2`, mở **EC2 → Instances** và xác nhận instance `quantumshield-github-egress-proxy` ở trạng thái `Running`, cả hai EC2 status checks đều đạt. Proxy không có SSH ingress. Nếu status checks đạt nhưng Argo sau đó báo lỗi kết nối proxy, kiểm tra system log/user-data completion của instance trong EC2 trước khi mở thêm egress.

## 5. Render GitOps tree với proxy IP

Renderer đọc Terraform output, từ chối IP thiếu hoặc nằm ngoài VPC, rồi điền proxy environment cho Argo repo-server và đích TCP/3128 trong NetworkPolicy. Renderer cũng xác minh publisher report và trạng thái scan ECR hiện tại. Dùng report thành công từ bước publish image:

```powershell
$publishReportPath = Read-Host 'Nhập đường dẫn tới report thành công qshield-ecr-publish-*.json'
if (!(Test-Path -LiteralPath $publishReportPath -PathType Leaf)) { throw 'Cần có publisher report thành công để render.' }
$renderedPath = Join-Path $env:LOCALAPPDATA ('Temp\qshield-aws-gitops-proxy-' + [guid]::NewGuid().ToString('N'))
.\scripts\render-aws-deployment.ps1 `
  -PublishReportPath $publishReportPath `
  -ExpectedAccountId $expectedAccountId `
  -GitRepository 'Tuananh165-art/QuantumShield' `
  -TargetRevision 'main' `
  -OutputPath $renderedPath
if ($LASTEXITCODE -ne 0) { throw 'GitOps renderer thất bại; không copy hoặc apply file được render.' }
```

Rà soát values và manifest đã render:

```powershell
Select-String -Path (Join-Path $renderedPath 'argocd/bootstrap/helm-values.yaml') -Pattern 'HTTP_PROXY|HTTPS_PROXY|NO_PROXY|10\.42\.'
Select-String -Path (Join-Path $renderedPath 'argocd/apps/01-argocd-egress.yaml') -Pattern '10\.42\.|3128|443'
kubectl kustomize (Join-Path $renderedPath 'kustomize/overlays/aws') | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Kustomize không render được AWS overlay.' }
```

Copy hai cây `argocd` và `kustomize/overlays/aws` đã render vào GitOps checkout do bạn quản lý, review chính xác diff rồi commit/push các file rendered. Không đưa workspace generated hoặc file local khác vào source repo nếu không được yêu cầu. Argo CD chưa thể đọc revision GitOps mới cho tới khi proxy được cấu hình ở bước tiếp theo.

## 6. Cài NetworkPolicy egress và cập nhật Argo CD

Xác nhận đúng context trước khi ghi vào Kubernetes:

```powershell
$env:KUBECONFIG = Join-Path $env:LOCALAPPDATA 'Temp\quantumshield-kubeconfig'
$eksContext = 'quantumshield-eks-quantumshield'
kubectl --context $eksContext get nodes
```

Apply NetworkPolicy đã render để repo-server được kết nối tới listener proxy TCP/3128, bên cạnh các luật Argo namespace, DNS và HTTPS hiện có. Sau đó upgrade Argo CD Helm release bằng values đã render và đúng chart/release tag đang dùng:

```powershell
kubectl --context $eksContext apply -f (Join-Path $renderedPath 'argocd/apps/01-argocd-egress.yaml')
if ($LASTEXITCODE -ne 0) { throw 'Không apply được Argo CD egress policy.' }
helm upgrade --install argocd $argoChartPath `
  --namespace argocd `
  --kube-context $eksContext `
  --values (Join-Path $renderedPath 'argocd/bootstrap/helm-values.yaml') `
  --set-string global.image.tag=$releaseTag `
  --set-string redis.image.tag=$releaseTag `
  --wait --timeout 10m
if ($LASTEXITCODE -ne 0) { throw 'Argo CD Helm upgrade thất bại.' }
kubectl --context $eksContext -n argocd rollout status deployment/argocd-repo-server --timeout=5m
```

Không đổi chart version hoặc image tag trong lần thay đổi egress này. Nếu biến `$argoChartPath` hoặc `$releaseTag` không còn trong PowerShell session, lấy lại từ đúng chart đã pin và publisher report thành công; không tự đoán giá trị.

## 7. Xác minh GitHub access thực tế qua Argo CD

```powershell
kubectl --context $eksContext -n argocd get networkpolicy argocd-egress -o yaml
kubectl --context $eksContext -n argocd get deploy argocd-repo-server -o yaml | Select-String -Pattern 'HTTP_PROXY|HTTPS_PROXY|NO_PROXY|10\.42\.' -Context 1,1
kubectl --context $eksContext -n argocd get pods -o wide
kubectl --context $eksContext -n argocd get applications
kubectl --context $eksContext -n argocd logs deployment/argocd-repo-server --since=10m
```

Điều kiện đạt: Deployment repo-server Available; environment trỏ tới `http://<proxy-private-ip>:3128`; `argocd-egress` cho TCP/3128 tới đúng `<proxy-private-ip>/32`; root/application repository refresh thành công; log repo-server không có `i/o timeout`, `connection refused` hoặc lỗi Git fetch. EC2 ở trạng thái `Running` riêng lẻ chưa chứng minh proxy hoạt động hay GitHub fetch thành công.

Sau khi đạt, tiếp tục trình tự Argo bootstrap hiện có: kiểm tra Applications đã render, sync application hạ tầng/system trước, tiếp đến Kyverno và policies, cuối cùng là workload QuantumShield. Chỉ coi triển khai hoàn tất sau khi Application health, probe lưu lượng thật của CNI, workload readiness và kiểm tra evidence path đều đạt.
