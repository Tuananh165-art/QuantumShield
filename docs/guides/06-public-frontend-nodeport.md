# Truy cập frontend AWS bằng public IP và NodePort

Hướng dẫn này công khai duy nhất storefront qua HTTPS NodePort `30443`. Argo CD, Grafana, Prometheus, Kubernetes API và các MCP vẫn ở nội bộ cluster.

## Luồng truy cập

```text
Browser -- HTTPS :30443 --> public IP của EKS worker
       --> NodePort 30443 --> qshield-pqc-nginx:8443
       --> HTTP nội bộ --> frontend.boutique.svc.cluster.local:80
```

Gateway dùng TLS 1.3 và cấu hình trao đổi khóa hybrid `X25519MLKEM768`. Frontend vẫn bật Secure Cookie vì browser kết nối HTTPS tới gateway. Kết nối gateway tới frontend trong cluster dùng HTTP và chỉ được NetworkPolicy cho phép.

## Bước 1: Cấu hình và áp dụng Terraform

Trong `terraform/aws/02-ephemeral-eks/terraform.tfvars`, đặt:

```hcl
github_egress_proxy_enabled      = true
cloudflare_tunnel_egress_enabled = false
public_frontend_nodeport_enabled = true
```

Mở PowerShell tại gốc repository:

```powershell
$ErrorActionPreference = 'Stop'
$env:AWS_PROFILE = 'quantumshield-project'
$env:AWS_REGION = 'ap-southeast-2'
$env:AWS_DEFAULT_REGION = 'ap-southeast-2'

$planDir = Join-Path $env:LOCALAPPDATA 'QuantumShield\terraform-plans'
New-Item -ItemType Directory -Path $planDir -Force | Out-Null
$plan = Join-Path $planDir '02-public-frontend-nodeport.tfplan'

terraform -chdir=terraform/aws/02-ephemeral-eks plan `
  -var-file=terraform.tfvars `
  "-out=$plan" `
  -no-color
if ($LASTEXITCODE -ne 0) { throw 'Terraform plan thất bại; chưa apply.' }

terraform -chdir=terraform/aws/02-ephemeral-eks show -no-color $plan
```

Đọc kỹ plan. Thay đổi dự kiến gồm một ingress rule TCP/30443 từ `0.0.0.0/0` và xóa 20 rule egress Cloudflare UDP/7844. Plan không được thay thế hoặc xóa EKS cluster, worker nodes, GitHub proxy, tài nguyên persistent hay rule security group khác. Nếu có thay đổi ngoài dự kiến, dừng và kiểm tra trước khi apply.

Nếu plan đúng như trên, áp dụng plan đã lưu:

```powershell
terraform -chdir=terraform/aws/02-ephemeral-eks apply $plan
if ($LASTEXITCODE -ne 0) { throw 'Terraform apply thất bại.' }
```

## Bước 2: Render và đưa AWS overlay vào GitOps

Manifest nguồn ở `kustomize/overlays/aws`. Render trước khi commit:

```powershell
$rendered = Join-Path $env:TEMP 'qshield-aws-public-frontend.yaml'
kubectl kustomize .\kustomize\overlays\aws | Set-Content -LiteralPath $rendered -Encoding utf8
if ($LASTEXITCODE -ne 0) { throw 'Render Kustomize thất bại.' }

Select-String -LiteralPath $rendered -Pattern 'qshield-pqc-nginx-public|nodePort: 30443|frontend-from-public-pqc-gateway|X25519MLKEM768|proxy_pass http://frontend'
```

Kiểm tra Service public duy nhất là `qshield-pqc-nginx-public`, chọn Deployment `qshield-pqc-nginx-public` ở cổng 8443. NetworkPolicy chỉ cho public traffic vào gateway; gateway chỉ được egress tới DNS và frontend TCP/8080; frontend chỉ nhận traffic từ gateway. Sau đó commit và push đúng các file thay đổi của AWS overlay cùng tài liệu này, rồi đợi Argo CD sync `quantumshield-aws` thành `Synced/Healthy`.

## Bước 3: Lấy public IP hiện tại của worker

```powershell
$nodes = aws ec2 describe-instances `
  --profile quantumshield-project `
  --region ap-southeast-2 `
  --filters 'Name=tag:eks:cluster-name,Values=quantumshield' 'Name=instance-state-name,Values=running' `
  --query 'Reservations[].Instances[].[InstanceId,PrivateIpAddress,PublicIpAddress]' `
  --output table
if ($LASTEXITCODE -ne 0) { throw 'Không đọc được public IP của worker.' }
$nodes
```

Mở `https://<public-worker-ip>:30443/` với IP của một worker Ready. NodePort phục vụ trên mỗi node. Nếu EKS thay worker, public IP có thể đổi; chạy lại lệnh để lấy IP mới.

## Bước 4: Kiểm tra endpoint live

```powershell
$ctx = 'quantumshield-eks-quantumshield'
$env:KUBECONFIG = Join-Path $env:LOCALAPPDATA 'Temp\quantumshield-kubeconfig'

kubectl --context $ctx -n pqc-edge get svc qshield-pqc-nginx-public
kubectl --context $ctx -n pqc-edge get endpoints qshield-pqc-nginx-public
kubectl --context $ctx -n boutique get pods -l app=frontend
kubectl --context $ctx -n argocd get applications
```

Kết quả mong đợi: Service type `NodePort`, cổng `8443:30443/TCP`, có endpoint, frontend pod Ready và Argo applications `Synced/Healthy`. Từ máy nằm ngoài VPC, mở URL public IP và xác nhận storefront hiển thị. Có thể kiểm tra route bằng curl, bỏ qua kiểm tra tin cậy của chứng chỉ tự ký:

```powershell
curl.exe -k -I "https://<public-worker-ip>:30443/"
```

Chỉ dùng `-k` cho bước chẩn đoán. Không nhập thông tin đăng nhập hay thanh toán trên endpoint public khi browser chưa tin cậy chứng chỉ.

## Giới hạn về chứng chỉ và độ sẵn sàng

TLS Secret hiện tại dùng chứng chỉ tự ký, được cấp cho DNS nội bộ và localhost, không phải public IP worker. Browser sẽ cảnh báo chứng chỉ không tin cậy và có thể báo sai tên IP. Không cần domain để truy cập NodePort, nhưng HTTPS được browser tin cậy thường cần hostname hoặc chứng chỉ IP được CA công khai cấp. Với demo, có thể xem cảnh báo chứng chỉ trước khi tiếp tục; đây không phải xác nhận TLS production.

Public IP worker không ổn định khi node bị thay thế. Muốn HTTPS ổn định và được tin cậy, nên dùng hostname với managed ingress/load balancer và chứng chỉ hợp lệ. NodePort trực tiếp tiết kiệm hơn nhưng mở cổng đã chọn trên public IP của mọi worker và không có health-check routing do AWS quản lý.
