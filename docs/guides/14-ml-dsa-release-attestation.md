# Ký xác nhận bản phát hành bằng AWS KMS ML-DSA-65

Tài liệu này mô tả quy trình tạo manifest phát hành, ký manifest bằng AWS KMS ML-DSA-65, xác minh chữ ký/SBOM/image digest và chỉ sau đó mới yêu cầu Argo CD đồng bộ ứng dụng AWS.

## Phạm vi và giới hạn cần nói rõ

- Khóa ML-DSA-65 là khóa bất đối xứng riêng cho chữ ký bản phát hành. Khóa KMS hiện có dùng mã hóa S3 evidence là khóa khác, không thay thế khóa ký.
- Khóa riêng ML-DSA nằm trong KMS và không được xuất ra máy người vận hành. Máy chỉ nhận chữ ký và public key.
- Chữ ký bao phủ commit mã nguồn, commit GitOps, 23 image digest, SHA-256 của 23 SBOM CycloneDX, cùng kết quả probe TLS thật trên EKS.
- `promote-verified-aws-release.ps1` là cổng promotion phía operator: script xác minh trước, rồi mới gửi yêu cầu sync không prune cho Argo CD. Đây chưa phải policy enforcement nằm bên trong Argo CD. Người có quyền sync trực tiếp trên UI/kubectl có thể bỏ qua script. Muốn cưỡng chế ở cấp tổ chức, cần giới hạn Argo RBAC và/hoặc triển khai một admission/pre-sync verifier có nguồn artifact và trust pin được bảo vệ độc lập.
- Manifest/signature/public key hiện được tạo thành file cục bộ. Chưa có bước tự động tải chúng lên S3 Object Lock hoặc phát hành thành OCI artifact; cần giữ thư mục artifact an toàn và bổ sung kho lưu trữ bền vững trước khi coi đây là release service tự động.
- Probe phải xác nhận đúng digest `pqc-nginx` mà candidate release định triển khai. Nếu digest đang chạy trên EKS khác digest trong report mới, lệnh build manifest sẽ dừng. Không được bỏ qua kiểm tra này; cần kiểm tra candidate image trong môi trường staging riêng rồi bổ sung probe staging có định danh rõ trước khi ký.
- KMS ML-DSA hỗ trợ message tối đa 4 KiB ở chế độ `RAW`. Manifest 23 image lớn hơn giới hạn này, nên code tính FIPS 204 `mu` 64 byte và gửi bằng `EXTERNAL_MU`. Đây là chế độ AWS KMS hỗ trợ cho dữ liệu lớn; không cắt ngắn manifest.

## 1. Kiểm tra code và trạng thái Git

Mở PowerShell tại repo:

Trước khi chạy lệnh, xác nhận selected Region tại **AWS Settings → View all projects → Overview → Additional Info → Region** là `ap-southeast-2`. Nếu chưa xác nhận hoặc Region khác, dừng và không chạy các lệnh được pin theo Region này.

```powershell
Set-Location F:\microservices-demo
$ErrorActionPreference = 'Stop'
$profile = 'quantumshield-project'
$region = 'ap-southeast-2'
$projectId = '310649434686'
$ctx = 'quantumshield-eks-quantumshield'
$kubeconfig = Join-Path $env:LOCALAPPDATA 'Temp\quantumshield-kubeconfig'
$env:AWS_PROFILE = $profile
$env:AWS_REGION = $region
$env:AWS_DEFAULT_REGION = $region
$env:KUBECONFIG = $kubeconfig

aws sts get-caller-identity --profile $profile --region $region
if ($LASTEXITCODE -ne 0) { throw 'AWS sign-in chưa hợp lệ.' }
```

Xác nhận output có project `310649434686`. Không dán credential/session token vào log hoặc chat.

```powershell
git status --short
git rev-parse HEAD
```

Các bước ký và promotion bên dưới yêu cầu working tree sạch. Repo hiện có nhiều file thay đổi/xóa/untracked từ các lượt làm việc trước; phân loại từng file trước. Chỉ stage các file đã review, không dùng `git add .`, `git clean`, hoặc `git restore .`. Commit và push source/GitOps đã duyệt, chờ CI xanh, rồi mở PowerShell mới nếu cần và xác nhận `git status --short` rỗng.

Chạy kiểm tra cục bộ trước khi sửa hạ tầng:

```powershell
uv run --locked --project .\src\ai-agent-orchestrator python -m unittest discover -s .\src\ai-agent-orchestrator\tests -p test_release_attestation.py -v
.\scripts\probe-pqc-handshake.ps1 -SelfTest
terraform -chdir=terraform/aws/01-persistent fmt -check -recursive
```

Nếu Python test gặp lỗi ACL khi tạo thư mục tạm, đó chưa phải kết quả test pass/fail của logic; chạy lại ở máy/local workspace có quyền ghi vào thư mục test. Không thay ACL rộng trên repo để né lỗi.

## 2. Tạo plan cho khóa và role ký KMS

Thay đổi Terraform nằm trong root persistent `terraform/aws/01-persistent`. Nó tạo bốn resource: khóa ML-DSA-65, alias, role signer và inline policy. Key có `prevent_destroy`, single Region, cửa sổ xóa 30 ngày; user đã chọn giữ khóa sau demo. KMS key có chi phí định kỳ theo bảng giá/Region hiện hành.

```powershell
$planDir = Join-Path $env:LOCALAPPDATA 'QuantumShield\terraform-plans'
New-Item -ItemType Directory -Path $planDir -Force | Out-Null
$keyPlanPath = Join-Path $planDir 'release-ml-dsa-key.tfplan'
$planPath = Join-Path $planDir 'release-ml-dsa-signer-role.tfplan'
$planJsonPath = Join-Path $planDir 'release-ml-dsa-65-plan.json'

terraform -chdir=terraform/aws/01-persistent state list |
    Select-String 'aws_kms_key.release_signing'
```

Nếu output cho thấy key đã tồn tại trong Terraform state, bỏ qua bước tạo key bên dưới, đọc `terraform output -raw release_signing_key_arn`, rồi chuyển thẳng tới full plan. Nếu chưa có key:

```powershell
$terraformArgs = @(
    '-chdir=terraform/aws/01-persistent',
    'plan',
    '-var-file=terraform.tfvars',
    '-target=aws_kms_key.release_signing',
    '-target=aws_kms_alias.release_signing',
    "-out=$keyPlanPath",
    '-no-color'
)
$oldPreference = $ErrorActionPreference
try {
    $ErrorActionPreference = 'Continue'
    $planOutput = & terraform @terraformArgs 2>&1
    $planExit = $LASTEXITCODE
} finally { $ErrorActionPreference = $oldPreference }
$planOutput
if ($planExit -ne 0 -or -not (Test-Path -LiteralPath $keyPlanPath)) {
    throw "KMS key plan thất bại hoặc file plan không tồn tại (exit $planExit); chưa apply."
}

$showArgs = @('-chdir=terraform/aws/01-persistent', 'show', '-no-color', $keyPlanPath)
try {
    $ErrorActionPreference = 'Continue'
    $showOutput = & terraform @showArgs 2>&1
    $showExit = $LASTEXITCODE
} finally { $ErrorActionPreference = $oldPreference }
$showOutput
if ($showExit -ne 0) { throw 'Không đọc được KMS key plan; chưa apply.' }
```

Plan đầu tiên chỉ được có key và alias mới, không có destroy/replace. Terraform có thể cảnh báo dùng `-target`; ở đây target chỉ dùng để biết key ARN trước và tách bước policy review. Đọc plan, rồi apply đúng saved plan:

```powershell
terraform -chdir=terraform/aws/01-persistent apply $keyPlanPath
if ($LASTEXITCODE -ne 0) { throw 'Không tạo được ML-DSA key/alias.' }
$keyArn = terraform -chdir=terraform/aws/01-persistent output -raw release_signing_key_arn
if ($LASTEXITCODE -ne 0 -or !$keyArn) { throw 'Không đọc được KMS key ARN.' }
```

Key bắt đầu tính phí sau bước này và sẽ được giữ lại. Plan files có thể chứa dữ liệu nhạy cảm từ Terraform; giữ ngoài repo và không đưa nội dung plan lên chat/ticket. Tạo plan thứ hai cho toàn bộ cấu hình còn lại:

```powershell
$terraformArgs = @(
    '-chdir=terraform/aws/01-persistent',
    'plan',
    '-var-file=terraform.tfvars',
    "-out=$planPath",
    '-no-color'
)
$oldPreference = $ErrorActionPreference
try {
    $ErrorActionPreference = 'Continue'
    $planOutput = & terraform @terraformArgs 2>&1
    $planExit = $LASTEXITCODE
} finally { $ErrorActionPreference = $oldPreference }
$planOutput
if ($planExit -ne 0 -or -not (Test-Path -LiteralPath $planPath)) {
    throw "Signer-role plan thất bại hoặc file plan không tồn tại (exit $planExit); chưa apply."
}

$jsonArgs = @('-chdir=terraform/aws/01-persistent', 'show', '-json', $planPath)
try {
    $ErrorActionPreference = 'Continue'
    $planJson = & terraform @jsonArgs 2>&1
    $planJsonExit = $LASTEXITCODE
} finally { $ErrorActionPreference = $oldPreference }
if ($planJsonExit -ne 0 -or $null -eq $planJson -or $planJson.Count -eq 0) {
    throw 'Không tạo được Terraform plan JSON; dừng trước Access Analyzer và apply.'
}
$planJsonText = [string]::Join([Environment]::NewLine, @($planJson | ForEach-Object { [string]$_ }))
[IO.File]::WriteAllText($planJsonPath, $planJsonText, [Text.UTF8Encoding]::new($false))
if (-not (Test-Path -LiteralPath $planJsonPath) -or (Get-Item -LiteralPath $planJsonPath).Length -eq 0) {
    throw 'Terraform plan JSON rỗng hoặc không tồn tại; dừng trước Access Analyzer và apply.'
}
```

Plan thứ hai chỉ được thêm role signer và inline policy (hai resource); dừng nếu có thay đổi khác.

Đọc plan và dừng nếu có resource bị destroy/replace, key sai Region/spec, policy rộng hơn thiết kế, hoặc có thay đổi ngoài bốn resource dự kiến. Plan file có thể chứa dữ liệu nhạy cảm từ Terraform; giữ ngoài repo và không đưa nội dung plan lên chat/ticket.

### Bắt buộc kiểm tra IAM policy trước apply

Role policy trong Terraform là policy mới, chưa được xác nhận bởi IAM Access Analyzer trong môi trường Codex. **Policy chưa được validate — cần review thủ công trước khi attach/apply.** Không coi code review hoặc Terraform test là thay thế cho `validate-policy`.

Nếu `uvx iam-policy-autopilot@latest --version` chạy được, tạo policy baseline từ plan JSON theo quy trình IAM của dự án (không thêm `--upload-policies`):

```powershell
if (-not (Test-Path -LiteralPath $planJsonPath) -or (Get-Item -LiteralPath $planJsonPath).Length -eq 0) {
    throw 'Plan JSON không tồn tại hoặc rỗng; chưa chạy Autopilot/Access Analyzer.'
}
try {
    $planObject = Get-Content -LiteralPath $planJsonPath -Raw | ConvertFrom-Json
} catch {
    throw 'Plan JSON không parse được; chưa chạy Autopilot/Access Analyzer.'
}
if ($null -eq $planObject -or $null -eq $planObject.planned_values.root_module.resources) {
    throw 'Plan JSON thiếu root_module.resources; chưa chạy Autopilot/Access Analyzer.'
}

uvx iam-policy-autopilot@latest --version
if ($LASTEXITCODE -ne 0) { throw 'IAM Policy Autopilot chưa sẵn sàng; chưa apply.' }
uvx iam-policy-autopilot@latest generate-policies $planJsonPath `
    --region $region --account $projectId --pretty
if ($LASTEXITCODE -ne 0) { throw 'IAM Policy Autopilot thất bại; chưa apply.' }
```

Plan JSON cũng nhạy cảm như binary plan: không in toàn bộ, không commit, xóa sau khi hoàn tất review. Autopilot output là baseline cho quyền Terraform apply; nó không thay thế việc validate đúng inline signer policy. Trích policy đang nằm trong planned resource rồi chạy Access Analyzer:

```powershell
$signerPolicyResource = @($planObject.planned_values.root_module.resources | Where-Object {
    $_.type -eq 'aws_iam_role_policy' -and $_.name -eq 'release_signer'
})
if ($signerPolicyResource.Count -ne 1 -or [string]::IsNullOrWhiteSpace([string]$signerPolicyResource[0].values.policy)) {
    throw 'Không tìm thấy đúng planned signer policy hoặc policy JSON rỗng; chưa gọi Access Analyzer.'
}
$policyPath = Join-Path $planDir 'release-signer-policy.json'
try {
    $null = ConvertFrom-Json -InputObject ([string]$signerPolicyResource[0].values.policy)
} catch {
    throw 'Planned signer policy không phải JSON hợp lệ; chưa gọi Access Analyzer.'
}
[IO.File]::WriteAllText($policyPath, [string]$signerPolicyResource[0].values.policy, [Text.UTF8Encoding]::new($false))
if (-not (Test-Path -LiteralPath $policyPath) -or (Get-Item -LiteralPath $policyPath).Length -eq 0) {
    throw 'Signer policy JSON rỗng hoặc không tồn tại; chưa gọi Access Analyzer.'
}

$validationArgs = @(
    'accessanalyzer', 'validate-policy',
    '--policy-type', 'IDENTITY_POLICY',
    '--policy-document', "file://$policyPath",
    '--region', $region,
    '--profile', $profile,
    '--output', 'json'
)
$oldPreference = $ErrorActionPreference
try {
    $ErrorActionPreference = 'Continue'
    $validation = & aws @validationArgs 2>&1
    $validationExit = $LASTEXITCODE
} finally { $ErrorActionPreference = $oldPreference }
if ($validationExit -ne 0) { throw 'Access Analyzer validate-policy thất bại; chưa apply.' }
$validationText = [string]::Join([Environment]::NewLine, @($validation | ForEach-Object { [string]$_ }))
try {
    $validationObject = ConvertFrom-Json -InputObject $validationText
} catch {
    throw 'Access Analyzer trả JSON không hợp lệ; chưa apply.'
}
$validationObject.findings | Select-Object findingType, issueCode, findingDetails | Format-List
if (@($validationObject.findings | Where-Object { $_.findingType -eq 'ERROR' }).Count -gt 0) {
    throw 'IAM policy có ERROR; chưa apply.'
}
```

Review cả `SECURITY_WARNING` và `WARNING`; ghi nhận lý do trước khi tiếp tục. Nếu Autopilot hoặc Access Analyzer không chạy được, dừng trước `apply` và xử lý quyền/cache/tooling ở máy của bạn; không gắn nhãn policy là đã xác thực.

Sau khi review plan và IAM findings, apply đúng binary plan đã xem:

```powershell
terraform -chdir=terraform/aws/01-persistent apply $planPath
if ($LASTEXITCODE -ne 0) { throw 'Terraform apply thất bại.' }

$keyArn = terraform -chdir=terraform/aws/01-persistent output -raw release_signing_key_arn
$signerRoleArn = terraform -chdir=terraform/aws/01-persistent output -raw release_signer_role_arn
if ($LASTEXITCODE -ne 0 -or !$keyArn -or !$signerRoleArn) { throw 'Không đọc được KMS key/role output.' }
"KMS key ARN: $keyArn"
"Signer role ARN: $signerRoleArn"
```

ARN không phải private key nhưng vẫn là metadata của project; không đưa chúng vào public screenshot nếu không cần.

## 3. Publish image và tạo SBOM

Publisher cần AWS/ECR, Docker, Helm, Skaffold, Cosign và Trivy. Chỉ chạy khi đã review source commit sạch và AWS identity đúng.

```powershell
$releaseDir = Join-Path $env:USERPROFILE '.qshield-release-attestations'
New-Item -ItemType Directory -Path $releaseDir -Force | Out-Null
$runId = [guid]::NewGuid().ToString('N')
$publisherReport = Join-Path $releaseDir "publisher-$runId.json"

.\scripts\publish-aws-ecr-images.ps1 `
    -Region $region `
    -ExpectedAccountId $projectId `
    -Publish `
    -GenerateSboms `
    -OutputPath $publisherReport
if (-not $?) { throw 'Publisher thất bại; không ký release.' }

$sbomDir = "$publisherReport.sboms"
if (!(Test-Path -LiteralPath $publisherReport -PathType Leaf) -or
    !(Test-Path -LiteralPath $sbomDir -PathType Container)) {
    throw 'Publisher report hoặc SBOM directory chưa tồn tại.'
}
```

Publisher report có digest cho 23 repository và SBOM CycloneDX đã scan bằng Trivy. Report/SBOM là input evidence; riêng việc có file không chứng minh lỗ hổng bằng 0. Đọc finding/scan state trong report theo workflow hiện có.

Publisher chỉ bắt đầu `-Publish` khi `git status --porcelain` rỗng và ghi `sourceTreeClean=true` vào report. Release report được tạo trước khi có gate này, report từ `-ExistingTag`, hoặc report thiếu trường này không đủ điều kiện dựng manifest ML-DSA; hãy tạo publisher report/SBOM mới từ checkout sạch sau khi commit source đã duyệt. Điều này ngăn gắn image build từ file chưa commit vào một `sourceCommit` chỉ trỏ tới `HEAD`.

Tiếp theo dùng quy trình render đã có để tạo GitOps candidate với image digest từ report:

```powershell
$candidatePath = Join-Path $releaseDir "gitops-candidate-$runId"
.\scripts\render-aws-deployment.ps1 `
    -PublishReportPath $publisherReport `
    -ExpectedAccountId $projectId `
    -GitRepository 'Tuananh165-art/QuantumShield' `
    -TargetRevision main `
    -OutputPath $candidatePath
if (-not $?) { throw 'Render candidate thất bại; chưa commit/push.' }
```

Review candidate bằng `kubectl kustomize` và scanners CI. Đưa các thay đổi GitOps cần thiết vào checkout repo, kiểm tra `git diff --check`, commit/push có chọn lọc, chờ CI xanh. Argo CD app `quantumshield-aws` hiện dùng `main` và không bật automated sync; không nhấn Sync trên UI trong lúc đang tạo evidence.

Sau khi commit/push, đặt đúng commit GitOps:

```powershell
$gitopsCommit = (git rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $gitopsCommit -notmatch '^[0-9a-f]{40}$') { throw 'GitOps HEAD không hợp lệ.' }
if (git status --porcelain --untracked-files=all) { throw 'Working tree chưa sạch; chưa probe/ký.' }
```

`render-aws-deployment.ps1` tạo candidate riêng, không tự commit/push hoặc sửa source checkout. Chỉ chép/chọn các thay đổi đã review theo quy trình GitOps của repo.

## 4. Thu probe PQC runtime trên EKS

Với release mới, dùng `-PublisherReportPath`. Trước khi tạo tài nguyên, script xác minh AWS VPC CNI và `aws-eks-nodeagent` đang thực thi NetworkPolicy ở chế độ `strict`. Sau đó script xác thực publisher report, tạo một NetworkPolicy tạm deny-all cho đúng label candidate, rồi tạo Pod trong namespace `pqc-edge` từ Pod template hiện tại. Pod dùng đúng digest `pqc-nginx` trong report và label riêng để public NodePort Service không chọn nó; probe port-forward trực tiếp tới Pod. Script xác nhận Pod Ready và `imageID` đúng digest trước khi kiểm tra certificate chain, TLS 1.3 hybrid group và từ chối X25519-only. Khi kết thúc, script xóa Pod trước rồi xóa NetworkPolicy. Nếu xóa Pod thất bại, policy deny-all được giữ lại để cô lập Pod còn sót; nếu không xóa được bất kỳ tài nguyên tạm nào, report evidence bị loại bỏ và script trả lỗi. Gateway đang phục vụ không bị đổi image và Argo không được sync.

Probe candidate chứng minh image digest mới chạy được trong EKS với ConfigMap và TLS Secret hiện tại. Probe này không chứng minh đường public NodePort đã phục vụ image mới; sau promotion có thể chạy lại probe không truyền `-PublisherReportPath` để ghi nhận trạng thái gateway đang phục vụ. Script chỉ đọc trường public certificate; không yêu cầu hoặc đọc trường private key.

```powershell
$probePath = Join-Path $releaseDir "pqc-eks-runtime-$runId.json"
.\scripts\probe-pqc-eks-runtime.ps1 `
    -Profile $profile `
    -Region $region `
    -ExpectedProjectId $projectId `
    -Context $ctx `
    -KubeconfigPath $kubeconfig `
    -PublisherReportPath $publisherReport `
    -ReportPath $probePath
if (-not $?) { throw 'Probe PQC runtime thất bại; không ký release.' }
```

Kiểm tra probe ghi `scope=aws_eks_candidate_image_probe`, `X25519MLKEM768`, `certificate_chain_verified=true`, `classical_only_rejected=true`, và digest đúng với `pqc-nginx` trong publisher report. Trường `gitops_commit` trong probe là revision Argo đã triển khai thành công gần nhất; manifest release riêng rẽ ghim commit GitOps candidate. Không gắn probe từ local/self-test vào manifest production.

## 5. Build manifest bất biến

Manifest liên kết source commit mà publisher đã build, GitOps commit candidate, image digest, từng SBOM hash và probe. Chữ ký sẽ bao phủ canonical JSON nên đổi một trường sau ký sẽ làm verify thất bại.

```powershell
$manifestPath = Join-Path $releaseDir "release-$runId.json"
$signaturePath = Join-Path $releaseDir "release-$runId.mldsa-signature.json"
$publicKeyPath = Join-Path $releaseDir "release-$runId.mldsa-public.der"

uv run --locked --project .\src\ai-agent-orchestrator `
    python -m qshield.release_attestation build `
    --publisher-report $publisherReport `
    --sbom-dir $sbomDir `
    --pqc-probe $probePath `
    --gitops-commit $gitopsCommit `
    --output $manifestPath
if ($LASTEXITCODE -ne 0) { throw 'Không build được release manifest; chưa ký.' }
```

Kiểm tra manifest chỉ bằng field không nhạy cảm cần demo:

```powershell
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
"Schema: $($manifest.schema)"
"GitOps commit: $($manifest.gitops_commit)"
"Image count: $($manifest.images.PSObject.Properties.Count)"
"PQC group: $($manifest.pqc_probe.hybrid_group)"
```

Không sửa manifest sau bước này. Nếu cần sửa GitOps, build manifest mới với run ID mới.

## 6. Ký bằng KMS và xác minh

Signer assume role `${projectId}-release-signer` trong 15 phút. Role chỉ có `kms:Sign` với algorithm `ML_DSA_SHAKE_256` trên key được chỉ định, kèm `DescribeKey`/`GetPublicKey`; script khôi phục env AWS sau khi chạy và không in STS credentials.

```powershell
.\scripts\sign-qshield-release.ps1 `
    -Profile $profile `
    -Region $region `
    -ExpectedProjectId $projectId `
    -SignerRoleArn $signerRoleArn `
    -SigningKeyArn $keyArn `
    -ManifestPath $manifestPath `
    -PublisherReportPath $publisherReport `
    -SbomDirectoryPath $sbomDir `
    -PqcProbePath $probePath `
    -SignaturePath $signaturePath `
    -PublicKeyPath $publicKeyPath
if (-not $?) { throw 'KMS signing thất bại; không promotion.' }
```

Sau khi ký, script promotion sẽ gọi AWS KMS `Verify` với đúng ARN đã pin, đối chiếu public key fingerprint và kiểm tra toàn bộ SBOM file/hash. Không dùng riêng public key nằm cạnh signature làm trust anchor offline; khi verify offline phải pin fingerprint từ một kênh độc lập.

## 7. Verify-only rồi mới yêu cầu Argo CD sync

Trước hết chạy chế độ verify-only. Lệnh này chưa yêu cầu Argo sync:

```powershell
.\scripts\promote-verified-aws-release.ps1 `
    -Profile $profile `
    -Region $region `
    -ExpectedProjectId $projectId `
    -Context $ctx `
    -KubeconfigPath $kubeconfig `
    -ManifestPath $manifestPath `
    -SignaturePath $signaturePath `
    -SbomDirectoryPath $sbomDir `
    -ExpectedKmsKeyArn $keyArn
if (-not $?) { throw 'Verify-only thất bại; không thêm -Sync.' }
```

Verify-only yêu cầu checkout sạch, HEAD bằng GitOps commit đã ký, source commit tồn tại local, Argo source/repo/path/branch đúng, revision Argo đã đọc đúng commit, và mọi image trong AWS overlay đều có digest khớp trong manifest. Các image phụ trong signed inventory vẫn được kiểm tra SBOM/hash; overlay app chỉ deploy subset thuộc `kustomize/overlays/aws`.

Chỉ sau khi verify-only pass, thực hiện promotion:

```powershell
.\scripts\promote-verified-aws-release.ps1 `
    -Profile $profile `
    -Region $region `
    -ExpectedProjectId $projectId `
    -Context $ctx `
    -KubeconfigPath $kubeconfig `
    -ManifestPath $manifestPath `
    -SignaturePath $signaturePath `
    -SbomDirectoryPath $sbomDir `
    -ExpectedKmsKeyArn $keyArn `
    -Sync
if (-not $?) { throw 'Promotion chưa đạt Synced/Healthy; lưu lỗi cuối và điều tra.' }
```

Script yêu cầu Argo sync đúng revision, `prune=false`, rồi đợi `quantumshield-aws` Synced/Healthy. Sau đó xác nhận bốn application và workload:

```powershell
kubectl -n argocd get applications
kubectl -n security-ops rollout status deployment/ai-agent-orchestrator --timeout=10m
kubectl -n pqc-edge rollout status deployment/qshield-pqc-nginx-public --timeout=5m
```

## 8. Bằng chứng chụp màn hình/video

Chụp một ảnh terminal đã che thông tin nhận dạng không cần thiết, gồm:

1. `PASS` của verify-only với số lượng image overlay đã kiểm tra.
2. `PASS` của KMS ML-DSA signing/verify, không chụp key material hoặc credential.
3. Argo CD `quantumshield-aws` Synced/Healthy ở đúng revision.
4. Kết quả TLS probe ghi negotiated group `X25519MLKEM768` và certificate verification; bỏ qua/che đường dẫn local nếu muốn.

Trong video, giải thích rõ đây là chữ ký ML-DSA-65 cho **release attestation**, trong khi TLS handshake dùng hybrid key agreement `X25519MLKEM768`; hai bằng chứng PQC khác vai trò. TLS server certificate hiện vẫn RSA cổ điển, vì vậy không tuyên bố “toàn bộ TLS đã dùng chữ ký hậu lượng tử”.

## 9. Lưu giữ artifacts và xóa plan tạm

Artifact hiện nằm trong `$releaseDir` và chưa được tự động upload/WORM. Giữ lại manifest, signature, public key, SBOM và publisher report cho demo. Nếu cần evidence bấtimutability, triển khai bước upload riêng vào S3 Object Lock đã review (kèm retention/version ID); không tự ý dùng `COMPLIANCE` retention ngắn để thử vì object version có thể không xóa được.

Sau khi đã hoàn tất policy review và không cần plan JSON nữa:

```powershell
Remove-Item -LiteralPath $planJsonPath -Force
Remove-Item -LiteralPath $policyPath -Force
```

Chỉ xóa plan binary sau khi apply/review hoàn tất; không xóa artifacts release nếu đó là bằng chứng cần lưu.

## Acceptance checklist

- [ ] KMS key là enabled `ML_DSA_65`, `SIGN_VERIFY`, tại `ap-southeast-2`; alias và key ARN khớp.
- [ ] IAM policy đã được Access Analyzer validate và mọi warning được review.
- [ ] Publisher report có 23 image digest cùng 23 SBOM CycloneDX hash.
- [ ] Probe EKS pass certificate verification, `X25519MLKEM768`, X25519-only rejection và gateway digest khớp candidate.
- [ ] Manifest gắn source commit, GitOps commit, toàn bộ image/SBOM hashes và probe result.
- [ ] KMS ML-DSA signature verify pass trên manifest nguyên bản.
- [ ] Verify-only pass trước khi thêm `-Sync`.
- [ ] Argo CD target revision trùng manifest và application/workloads đạt Healthy/Ready.
- [ ] Giới hạn operator-side gate được nêu rõ; chưa tuyên bố Argo CD server-side enforcement.
