# FinOps start/stop

## Trước khi chạy

- Chạy các script `.sh` trong Linux, WSL hoặc môi trường có Bash, AWS CLI v2, Terraform, kubectl và jq. Không đặt credentials trong tham số; dùng AWS CLI credential chain/profile đã được chủ account cấu hình.
- AWS identity dùng cho stop cần quyền read-only `logs:DescribeLogGroups` cho hậu kiểm tự động. Nếu thiếu quyền này, cluster destroy vẫn được báo hoàn tất nhưng wrapper sẽ in cảnh báo; các lệnh audit thủ công cũng cần quyền đọc tương ứng với từng AWS CLI command.
- Bootstrap state bucket riêng theo [AWS deployment guide](03-aws-terraform-deploy-guide.md). Chuẩn bị backend config và `terraform.tfvars` của `02-ephemeral-eks` bên ngoài repository; wrapper từ chối init trừ khi file backend có đúng một `key = "quantumshield/02-ephemeral-eks/terraform.tfstate"`.
- Lấy chính xác account ID từ người quản trị account, không suy ra từ current profile. `--expected-account-id`, `--expected-cluster-name` và `--region` phải khớp AWS caller, KMS ARN, Terraform variables, EKS ARN và kubeconfig context.
- Kiểm tra budget alerts, Spot capacity/price, quota, image scan, ECR mirror, Argo source, secrets, WORM retention và checklist trong `06-manual-handover-and-deploy-checklist.md`. Budget alert không dừng tài nguyên tự động.

## Start lớp EKS tạm thời

Lấy tên cluster/region từ đúng foundation state:

```bash
foundation=$(terraform -chdir=terraform/aws/01-persistent output -json foundation)
cluster_name=$(printf '%s' "$foundation" | jq -er '.name')
region=$(printf '%s' "$foundation" | jq -er '.region')
```

Trước tiên chạy chế độ chỉ xem plan:

```bash
bash scripts/aws-start.sh \
  --expected-account-id "$AWS_ACCOUNT_ID" \
  --expected-cluster-name "$cluster_name" \
  --region "$region" \
  --backend-config "$EKS_BACKEND_CONFIG" \
  --var-file "$EKS_TFVARS"
```

Chỉ sau khi đã xem plan, khối lượng Spot, endpoint private và tổng chi phí, operator có thể chạy lại với `--apply`. Script yêu cầu gõ đúng `START QUANTUMSHIELD EKS <cluster> <region> <account>`; Terraform tiếp tục hiển thị plan và yêu cầu xác nhận riêng. Script từ chối các biến môi trường có thể chèn đối số Terraform hoặc chọn workspace/data directory khác, xác minh caller account, đối chiếu region/KMS account trong Terraform, chỉ nhắm `02-ephemeral-eks`, và không mirror image hay sync Argo CD. Sau khi EKS tạo xong, tiếp tục thủ công theo [AWS deployment guide](03-aws-terraform-deploy-guide.md).

## Stop lớp EKS tạm thời

Tạo context alias chính xác như hướng dẫn deploy:

```bash
cluster_name=$(terraform -chdir=terraform/aws/02-ephemeral-eks output -raw cluster_name)
eks_context="quantumshield-eks-$cluster_name"
```

Mặc định script chỉ in destroy plan:

```bash
bash scripts/aws-stop.sh \
  --expected-account-id "$AWS_ACCOUNT_ID" \
  --expected-cluster-name "$cluster_name" \
  --region "$region" \
  --backend-config "$EKS_BACKEND_CONFIG" \
  --var-file "$EKS_TFVARS" \
  --context "$eks_context"
```

Sau khi lưu forensic receipt/version cần giữ và kiểm tra plan, thêm `--destroy` để thực hiện. Script xác minh context endpoint bằng EKS endpoint thật, yêu cầu xác nhận `STOP QUANTUMSHIELD EKS <cluster> <account>`, xóa các Argo Applications trong namespace `argocd` của context đã xác minh và chờ finalizer, rồi gọi `terraform destroy` có prompt tương tác. Nếu xóa Application thất bại, Terraform destroy không được gọi. Script chỉ nhắm root `02-ephemeral-eks`; S3 evidence bucket, Object Lock và KMS thuộc root persistent không bị nhắm tới. Không dùng `--auto-approve`.

## Audit sau stop

Sau `terraform destroy`, `aws-stop.sh --destroy` tự chạy một truy vấn read-only cho đúng control-plane log group và cảnh báo nếu group còn lại hoặc AWS không trả được kết quả. Đây không thay thế audit thủ công. Đặt `$region`/`$cluster_name` đúng với lần chạy và dùng bảy truy vấn read-only sau để rà tài nguyên theo cluster/project tags:

```bash
aws eks list-clusters --region "$region" --query "clusters[?@=='$cluster_name']" --output text
aws ec2 describe-instances --region "$region" --filters "Name=tag:QuantumShieldCluster,Values=$cluster_name" --query 'Reservations[].Instances[].InstanceId' --output text
aws ec2 describe-volumes --region "$region" --filters "Name=tag-key,Values=QuantumShieldCluster,eks-cluster-name" --query "Volumes[?Tags[?Key=='QuantumShieldCluster' && Value=='$cluster_name'] || Tags[?Key=='eks-cluster-name' && Value=='$cluster_name']].VolumeId" --output text
aws ec2 describe-vpc-endpoints --region "$region" --filters Name=tag:Project,Values=QuantumShield Name=tag:Layer,Values=ephemeral --query 'VpcEndpoints[].VpcEndpointId' --output text
aws ec2 describe-network-interfaces --region "$region" --filters "Name=tag-key,Values=QuantumShieldCluster,kubernetes.io/cluster/$cluster_name" --query "NetworkInterfaces[?TagSet[?Key=='QuantumShieldCluster' && Value=='$cluster_name'] || TagSet[?Key=='kubernetes.io/cluster/$cluster_name' && (Value=='shared' || Value=='owned')]].NetworkInterfaceId" --output text
aws resourcegroupstaggingapi get-resources --region "$region" --tag-filters Key=Project,Values=QuantumShield Key=Layer,Values=ephemeral --query 'ResourceTagMappingList[].ResourceARN' --output text
aws logs describe-log-groups --region "$region" --log-group-name-prefix "/aws/eks/$cluster_name/cluster" --query "logGroups[?logGroupName=='/aws/eks/$cluster_name/cluster'].{name:logGroupName,retentionDays:retentionInDays}" --output json
```

Terraform gắn ba tag `Project`, `Layer` và `QuantumShieldCluster` lên tài nguyên được quản lý; launch template gắn chúng cho instance, EBS volume và worker ENI. Truy vấn ENI cũng kiểm tra tag cluster do EKS tự quản lý. Các truy vấn EBS kiểm tra cả volume launch-template và CSI (`eks-cluster-name`). Lưu output của bảy truy vấn làm bằng chứng audit; mỗi truy vấn chỉ bao phủ các tag/key được nêu, nên rà soát mọi ID/ARN còn lại và các tài nguyên không gắn tag trước khi kết luận đã dọn sạch. AWS có thể tạo lại control-plane log group `/aws/eks/<cluster-name>/cluster` khi EKS còn xử lý log sau khi xóa cluster. Nếu truy vấn cuối còn group, trước tiên xác nhận cluster không còn trong `aws eks list-clusters`; sau đó operator có thể xóa đúng group này bằng `aws logs delete-log-group --region "$region" --log-group-name "/aws/eks/$cluster_name/cluster"` và chạy lại truy vấn cuối để xác nhận. Xác định owner trước khi xóa thủ công; không xóa resource chỉ dựa vào tên gần giống. Foundation S3/KMS được giữ lại; chi phí còn lại phụ thuộc storage, retention, log và request thực tế, không mặc định bằng `$0.03/tháng`.
