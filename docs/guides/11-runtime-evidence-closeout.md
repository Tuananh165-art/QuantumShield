# Checklist thu thập bằng chứng runtime QuantumShield trên AWS

Ngày cập nhật: 28-12-2026
Project/Region dự kiến: `310649434686` / `ap-southeast-2`
EKS context: `quantumshield-eks-quantumshield`

Tài liệu này hướng dẫn operator thu bằng chứng từ PowerShell 5.1. Các bước 1–3 là kiểm tra runtime và kiểm thử S3 có một object riêng. Bước 4 hiện **chưa có harness EKS an toàn trong repository**; không dùng các probe `kind` trên cluster thật. Bước 5 giữ DeepSeek ngoài EKS cho đến khi có egress, secret và kiểm soát dữ liệu được nghiệm thu.

Không in Secret, token, API key, private key, nội dung `.env` hoặc raw incident log vào terminal, ảnh hay video. Mã ủy quyền operator chỉ nhập vào prompt bảo mật khi script yêu cầu. Không tắt proxy của công ty để vượt chính sách mạng. Nếu CLI báo lỗi proxy, ghi nhận đó là lỗi đường kết nối của máy chạy lệnh, không kết luận cluster hỏng.

## 0. Chuẩn bị PowerShell

Mở PowerShell mới tại `F:\microservices-demo`. AWS CLI, kubectl và Git for Windows OpenSSL cần sẵn có. Nếu phiên AWS hết hạn, đăng nhập tương tác; không gửi token cho người khác:

```powershell
aws login --profile quantumshield-project
```

Thiết lập biến và kiểm tra đúng project/Region trước mọi lệnh đọc hoặc ghi AWS:

```powershell
$ErrorActionPreference = 'Stop'
$profile = 'quantumshield-project'
$region = 'ap-southeast-2'
$expectedProject = '310649434686'
$ctx = 'quantumshield-eks-quantumshield'
$env:AWS_PROFILE = $profile
$env:AWS_REGION = $region
$env:AWS_DEFAULT_REGION = $region
$env:KUBECONFIG = Join-Path $env:LOCALAPPDATA 'Temp\quantumshield-kubeconfig'

$identityJson = aws sts get-caller-identity --profile $profile --region $region --output json
if ($LASTEXITCODE -ne 0) { throw 'Không đọc được AWS identity; dừng, chưa chạy lệnh ghi.' }
$identity = $identityJson | ConvertFrom-Json
if ($identity.Account -ne $expectedProject) { throw 'Sai AWS project; dừng.' }

kubectl config use-context $ctx
if ($LASTEXITCODE -ne 0) { throw 'Không chọn được context EKS.' }
```

Nếu lệnh identity hoặc kubectl gặp proxy/DNS/timeout, dừng và xử lý đường kết nối từ máy operator. Không bỏ qua lỗi bằng cách tắt kiểm tra TLS hoặc gỡ proxy.

## 1. Chụp trạng thái EKS, image digest và storefront

### 1.1 Argo CD

```powershell
$appJson = kubectl -n argocd get applications -o json
if ($LASTEXITCODE -ne 0) { throw 'Không đọc được Argo Applications.' }
$apps = ($appJson | ConvertFrom-Json).items
$appRows = $apps | ForEach-Object {
    [pscustomobject]@{
        Name = $_.metadata.name
        Sync = $_.status.sync.status
        Health = $_.status.health.status
        Revision = $_.status.sync.revision
    }
}
$appRows | Format-Table -AutoSize
```

Điều kiện để chụp ảnh trạng thái tốt: có đủ `kyverno`, `quantumshield-aws`, `quantumshield-policies`, `quantumshield-root`; mỗi app là `Synced` và `Healthy`. Nếu thiếu app hoặc trạng thái khác, chụp đúng trạng thái lỗi rồi điều tra; không bấm Sync hàng loạt để làm xanh ảnh.

### 1.2 Pods và imageID

```powershell
$podsJson = kubectl get pods -A -o json
if ($LASTEXITCODE -ne 0) { throw 'Không đọc được Pods.' }
$pods = ($podsJson | ConvertFrom-Json).items
$podRows = foreach ($pod in $pods) {
    $containers = @($pod.status.containerStatuses)
    $readyCount = @($containers | Where-Object { $_.ready }).Count
    $restarts = 0
    if ($containers.Count -gt 0) {
        $restarts = ($containers | Measure-Object -Property restartCount -Sum).Sum
    }
    $runtimeIds = @($containers | ForEach-Object { "$($_.name)=$($_.imageID)" }) -join '; '
    [pscustomobject]@{
        Namespace = $pod.metadata.namespace
        Pod = $pod.metadata.name
        Phase = $pod.status.phase
        Ready = "$readyCount/$($pod.spec.containers.Count)"
        Restarts = $restarts
        RuntimeImageIDs = $runtimeIds
    }
}
$podRows | Sort-Object Namespace, Pod | Format-Table -Wrap -AutoSize
```

`spec.containers[].image` là image khai báo; `status.containerStatuses[].imageID` là digest mà runtime báo đang chạy. Chụp cả trạng thái Ready và imageID của các Pod ứng dụng, AI orchestrator, MCP, monitoring, Argo/Kyverno và gateway. Không chỉ chụp tag.

### 1.3 NodePort và public URL

```powershell
$serviceJson = kubectl -n pqc-edge get service qshield-pqc-nginx-public -o json
if ($LASTEXITCODE -ne 0) { throw 'Không đọc được public gateway Service.' }
$service = $serviceJson | ConvertFrom-Json
$nodePort = $service.spec.ports | Where-Object { $_.name -eq 'https' } | Select-Object -ExpandProperty nodePort
if ($service.spec.type -ne 'NodePort' -or $nodePort -ne 30443) {
    throw "Service/type/port không khớp; kiểm tra manifest trước, không tự đoán URL."
}

$nodeJson = kubectl get nodes -o json
if ($LASTEXITCODE -ne 0) { throw 'Không đọc được node inventory.' }
$privateIps = @((($nodeJson | ConvertFrom-Json).items | ForEach-Object {
    $_.status.addresses | Where-Object { $_.type -eq 'InternalIP' } | ForEach-Object { $_.address }
}) | Sort-Object -Unique)
if ($privateIps.Count -eq 0) { throw 'Không tìm được InternalIP của EKS nodes.' }

$instanceRows = @(foreach ($privateIp in $privateIps) {
    $publicIpOutput = aws ec2 describe-instances --profile $profile --region $region `
        --filters "Name=private-ip-address,Values=$privateIp" 'Name=instance-state-name,Values=running' `
        --query 'Reservations[0].Instances[0].PublicIpAddress' --output text
    if ($LASTEXITCODE -ne 0) { throw "Không tra được EC2 cho node $privateIp." }
    $publicIp = (@($publicIpOutput) -join '').Trim()
    if (-not [string]::IsNullOrWhiteSpace($publicIp) -and $publicIp -ne 'None') {
        [pscustomobject]@{PrivateIp=$privateIp; PublicIp=$publicIp}
    }
})
if ($instanceRows.Count -eq 0) { throw 'Không tìm thấy EC2 public IP cho EKS nodes.' }
$instanceRows | Format-Table -AutoSize

foreach ($instance in $instanceRows) {
    $url = 'https://{0}:{1}/' -f $instance.PublicIp, $nodePort
    "URL: $url"
    curl.exe -k --connect-timeout 5 --max-time 15 -sS -o NUL -w 'HTTP %{http_code}\n' $url
}
```

`curl.exe -k` ở đây chỉ kiểm tra khả năng truy cập HTTP qua certificate hiện tại; nó **bỏ qua xác thực certificate**, nên không phải bằng chứng TLS đáng tin cậy. Bản Windows có thể dùng Schannel; nếu `curl.exe` báo TLS alert/`HTTP 000`, chỉ kết luận lần curl đó không hoàn tất handshake. Không kết luận ứng dụng hỏng khi OpenSSL probe với group hybrid đã thành công; thử URL trong trình duyệt hiện đại hoặc dùng một HTTP probe có hỗ trợ đúng TLS group. Nếu không có EC2 public IP hoặc mọi TLS client đều timeout, ghi nhận lỗi và kiểm tra route/security group từ máy operator. IP của NodePort qua EC2 có thể đổi khi node được thay thế; ảnh cũ không chứng minh URL hiện tại.

## 2. Chứng minh hybrid PQC TLS trên public AWS gateway

Probe dưới đây lấy **certificate công khai** từ Kubernetes Secret `qshield-pqc-tls`; không đọc `tls.key`. Nó dùng certificate đó làm trust anchor và xác thực tên DNS nằm trong SAN. Vì endpoint hiện được truy cập bằng IP NodePort, phép thử xác thực tên nội bộ trong certificate, không biến certificate tự ký thành certificate public-domain đáng tin cậy cho trình duyệt.

Chọn một public IP vừa tìm được ở bước 1, rồi chạy:

```powershell
$publicIp = Read-Host 'Nhập một public IP vừa lấy từ EC2 ở bước 1'
if ($publicIp -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { throw 'Public IP không hợp lệ.' }
$tlsName = 'qshield-pqc-nginx.pqc-edge.svc.cluster.local'
$openssl = 'C:\Program Files\Git\usr\bin\openssl.exe'
if (!(Test-Path -LiteralPath $openssl)) { throw 'Không tìm thấy Git for Windows OpenSSL.' }
$certificateBase64 = kubectl -n pqc-edge get secret qshield-pqc-tls -o 'jsonpath={.data.tls\.crt}'
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($certificateBase64)) {
    throw 'Không đọc được public TLS certificate; không đọc tls.key.'
}
$certPath = Join-Path $env:TEMP ('qshield-public-gateway-cert-' + [guid]::NewGuid().ToString('N') + '.pem')
$reportPath = Join-Path $env:TEMP ('qshield-pqc-aws-' + [guid]::NewGuid().ToString('N') + '.json')
[IO.File]::WriteAllBytes($certPath, [Convert]::FromBase64String($certificateBase64.Trim()))
$certificateBase64 = $null

try {
    & $openssl x509 -in $certPath -noout -fingerprint -sha256 -subject -ext subjectAltName
    if ($LASTEXITCODE -ne 0) { throw 'Không đọc được certificate fingerprint/SAN.' }

    $oldPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $hybridOutput = @(& $openssl s_client -connect ("{0}:{1}" -f $publicIp, $nodePort) `
            -servername $tlsName -tls1_3 -brief -no-interactive -verify 3 -verify_return_error `
            -verify_hostname $tlsName -CAfile $certPath -groups X25519MLKEM768 2>&1)
        $hybridExit = $LASTEXITCODE
    } finally { $ErrorActionPreference = $oldPreference }

    $hybridText = $hybridOutput -join "`n"
    $groupMatched = $hybridText -match '(?i)Negotiated TLS1\.3 group:\s*X25519MLKEM768'
    $certVerified = $hybridText -match '(?i)Verification:\s*OK|Verify return code:\s*0\s*\(ok\)'
    $hybridOutput
    if ($hybridExit -ne 0 -or !$groupMatched -or !$certVerified) {
        throw 'Không đạt bằng chứng hybrid TLS: cần exit 0, certificate verify OK và group X25519MLKEM768.'
    }

    $evidence = [pscustomobject]@{
        observed_at_utc = [DateTime]::UtcNow.ToString('o')
        endpoint = ("{0}:{1}" -f $publicIp, $nodePort)
        server_name_verified = $tlsName
        trust_source = 'certificate public đọc từ Secret pqc-edge/qshield-pqc-tls'
        protocol = 'TLSv1.3'
        negotiated_group = 'X25519MLKEM768'
        certificate_verified = $true
        scope = 'AWS public NodePort; self-signed/internal SAN trust anchor'
    }
    $evidence | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $reportPath -Encoding utf8
    "Evidence report: $reportPath"
} finally {
    Remove-Item -LiteralPath $certPath -Force -ErrorAction SilentlyContinue
}
```

Đọc report và lưu output OpenSSL vào biên bản/ảnh. Chỉ đánh dấu PASS khi có cả `certificate_verified=true` và `negotiated_group=X25519MLKEM768`. Nếu certificate hoặc SAN khác, dừng và cập nhật đúng certificate/hostname; không dùng `-verify_return_error` bỏ đi hoặc thay bằng `-k`.

### Probe âm tùy chọn

Để chứng minh server không fallback sang X25519-only, lặp lệnh `s_client` ở trên với `-groups X25519`. Chỉ coi là từ chối classical-only nếu kết nối TCP tới endpoint đã hoạt động và output chỉ rõ TLS handshake bị từ chối; timeout, DNS, proxy hoặc connection refused là **probe lỗi**, không phải PASS. Không bắt buộc đưa probe âm vào ảnh 2.7 nếu output khó diễn giải.

## 3. Chứng minh S3 Object Lock bằng object test riêng

Terraform hiện khai báo retention mặc định 30 ngày cho evidence bucket. Trước tiên đọc trạng thái bucket thật; không suy luận từ Terraform state:

```powershell
$foundationJson = terraform -chdir=terraform/aws/01-persistent output -json foundation
if ($LASTEXITCODE -ne 0) { throw 'Không đọc được Terraform foundation outputs.' }
$foundation = $foundationJson | ConvertFrom-Json
$bucket = terraform -chdir=terraform/aws/01-persistent output -raw evidence_bucket_name
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($bucket)) { throw 'Không đọc được evidence bucket name.' }
$kmsArn = [string]$foundation.evidence_kms_key
if ([string]::IsNullOrWhiteSpace($kmsArn)) { throw 'Không đọc được evidence KMS ARN.' }

$versioningText = aws s3api get-bucket-versioning --profile $profile --region $region `
    --bucket $bucket --query Status --output text
if ($LASTEXITCODE -ne 0 -or $versioningText.Trim() -ne 'Enabled') { throw 'Bucket không xác nhận versioning Enabled.' }
$lockJson = aws s3api get-object-lock-configuration --profile $profile --region $region `
    --bucket $bucket --output json
if ($LASTEXITCODE -ne 0) { throw 'Không đọc được Object Lock configuration của bucket.' }
$lock = ($lockJson | ConvertFrom-Json).ObjectLockConfiguration
$default = $lock.Rule.DefaultRetention
[pscustomobject]@{Enabled=$lock.ObjectLockEnabled; DefaultMode=$default.Mode; DefaultDays=$default.Days} | Format-List
if ($lock.ObjectLockEnabled -ne 'Enabled' -or $default.Mode -ne 'COMPLIANCE') {
    throw 'Bucket không xác nhận Object Lock COMPLIANCE; chưa tạo object test.'
}
```

Để giảm thời gian khóa object test, lệnh dưới đây đặt retention **một ngày** cho đúng version test. Retention riêng của object được S3 ưu tiên hơn default bucket; bucket config 30 ngày vẫn được ghi nhận riêng ở bước trên. AWS yêu cầu checksum cho PUT có Object Lock retention; lệnh dùng `--checksum-algorithm SHA256`. Object đã khóa COMPLIANCE không xóa được trước hạn, kể cả bởi root user. Đọc [tài liệu cấu hình S3 Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-configure.html) và [tham chiếu AWS CLI put-object](https://docs.aws.amazon.com/cli/latest/reference/s3api/put-object.html) trước khi upload.

```powershell
$runId = [guid]::NewGuid().ToString('N')
$key = "evidence/validation/worm-proof-$runId.txt"
$payloadPath = Join-Path $env:TEMP "qshield-worm-proof-$runId.txt"
[IO.File]::WriteAllText($payloadPath, "QuantumShield WORM verification $runId", [Text.UTF8Encoding]::new($false))
$retainUntil = [DateTime]::UtcNow.AddDays(1).ToString('yyyy-MM-ddTHH:mm:ssZ')

$putJson = aws s3api put-object --profile $profile --region $region `
    --bucket $bucket --key $key --body $payloadPath `
    --server-side-encryption aws:kms --ssekms-key-id $kmsArn `
    --checksum-algorithm SHA256 `
    --object-lock-mode COMPLIANCE --object-lock-retain-until-date $retainUntil --output json
if ($LASTEXITCODE -ne 0) { throw 'PUT object test thất bại; kiểm tra lỗi, không lặp vô hạn.' }
$put = $putJson | ConvertFrom-Json
$versionId = [string]$put.VersionId
if ([string]::IsNullOrWhiteSpace($versionId)) { throw 'PUT không trả VersionId; không tiếp tục kiểm tra delete.' }
"Test key: $key"
"VersionId: $versionId"
"Requested retain-until UTC: $retainUntil"

$retentionJson = aws s3api get-object-retention --profile $profile --region $region `
    --bucket $bucket --key $key --version-id $versionId --output json
if ($LASTEXITCODE -ne 0) { throw 'Không đọc được retention của version test.' }
$retention = ($retentionJson | ConvertFrom-Json).Retention
[pscustomobject]@{Mode=$retention.Mode; RetainUntilDate=$retention.RetainUntilDate; VersionId=$versionId} | Format-List
if ($retention.Mode -ne 'COMPLIANCE' -or [DateTime]$retention.RetainUntilDate -le [DateTime]::UtcNow) {
    throw 'Retention read-back không đạt; giữ nguyên object và dừng.'
}
```

Sau đó thử xóa **đúng VersionId**, không gọi DeleteObject không có version ID (vì xóa không version có thể chỉ tạo delete marker):

```powershell
$oldPreference = $ErrorActionPreference
try {
    $ErrorActionPreference = 'Continue'
    $deleteOutput = @(& aws s3api delete-object --profile $profile --region $region `
        --bucket $bucket --key $key --version-id $versionId 2>&1)
    $deleteExit = $LASTEXITCODE
} finally { $ErrorActionPreference = $oldPreference }

$deleteText = $deleteOutput -join "`n"
if ($deleteExit -eq 0) { throw 'Version bị xóa trong khi đang khóa; WORM test FAIL.' }
if ($deleteText -notmatch '(?i)AccessDenied|ObjectLock') {
    throw 'Delete thất bại vì lý do chưa xác định; WORM enforcement chưa được chứng minh.'
}
$deleteText
```

`AccessDenied` tự nó chưa chứng minh Object Lock nếu IAM/bucket policy vốn không cho principal xóa version. Muốn kết luận WORM, xác nhận principal dùng trong probe có quyền xóa version không khóa trong cùng phạm vi hoặc có policy evaluation đủ để loại trừ IAM deny; đồng thời read-back phải cho thấy `COMPLIANCE` và hạn tương lai. Không gỡ lock, không đổi retention và không thử trên evidence thật. Version test sẽ tồn tại đến sau `RetainUntilDate`; sau hạn mới cân nhắc xóa đúng key/version.

## 4. Incident test trên EKS: hiện chưa có đường chạy an toàn

Không chạy các script sau trên EKS:

- `scripts/demo-qshield-agent-local.ps1`: MCP hạ tầng là fixture trong bộ nhớ.
- `scripts/test-demo-replay.ps1`: contract này giới hạn live honey-secret demo ở local kind.
- `scripts/probe-quarantine.ps1`: chỉ chấp nhận context `kind-quantumshield` và dải Pod `10.244.0.0/16`; nó không phải EKS packet probe.
- `scripts/probe-mcp-runtime.ps1`: cũng chỉ chấp nhận `kind-quantumshield`.

AWS overlay hiện đặt `QS_ALLOW_SYNTHETIC_REPLAY=false`. Không có bằng chứng Falco/Falcosidekick đang chạy và gửi alert thật trong snapshot gần đây. Vì vậy chưa có lệnh manual an toàn nào đủ để chứng minh trọn luồng AWS `Falco → orchestrator → MCP → approval → containment → network probe`. Không bật replay trên production và không cô lập Pod `paymentservice` đang phục vụ người dùng chỉ để lấy ảnh.

Để mở gate này, cần bổ sung và review trước một EKS-only canary harness: target Pod riêng có ownership marker, allowlist cụ thể trong containment MCP, test event tổng hợp được bật opt-in, operator approval bind UID/resourceVersion/evidence digest/expiry, positive/negative packet probes và kiểm tra EndpointSlice còn sibling healthy. Sau đó chạy trên cửa sổ có operator quan sát; chỉ ghi `ISOLATED_VERIFIED` khi packet probe và endpoint checks đều pass. Nếu hiện chưa có canary riêng, bước đúng là dừng ở **chưa chứng minh**, không dùng một probe local làm bằng chứng EKS.

## 5. Phạm vi DeepSeek trên EKS

Quyết định cho revision hiện tại: **giữ DeepSeek tắt trên EKS**. Local synthetic walkthrough đã có output `analysis_source=deepseek`, nhưng AWS overlay đặt `QS_ALLOW_SYNTHETIC_REPLAY=false`, không khai báo LLM mode/key và không có provider egress được nghiệm thu. Không lấy key từ `.env` để đưa vào Deployment/ConfigMap hoặc ảnh.

Nếu sau này muốn bật provider trên EKS, đây là thay đổi riêng cần review: Secret out-of-band, egress proxy/allowlist chỉ tới provider HTTPS, cost limit/alert, request chỉ synthetic aggregate, log redaction, opt-in và rollback. Sau deploy phải kiểm tra Pod imageID/config hiện tại mà không in secret, rồi chạy đúng một synthetic request và xác minh source/fallback. Chưa làm bước này trong checklist hiện tại.

## 6. Cập nhật tài liệu và Git an toàn

Tại lần rà soát 28-12-2026, local checkout có nhiều thay đổi không liên quan (`git status` đếm 239 mục deleted, 6 modified, 36 untracked trước cập nhật tài liệu). Hai file kiểm kê/AI và hướng dẫn này chỉ được stage theo tên rõ ràng; không chạy `git add .` và không restore/xóa hàng loạt artifact khi chưa biết chủ sở hữu.

Sau khi operator thu evidence, cập nhật report/ảnh với timestamp, revision, output đã redact và trạng thái PASS/FAIL/NOT PROVEN. Trước commit:

```powershell
git status --short
git diff --cached --name-status
git add -- docs/guides/07-quantumshield-product-audit-and-demo.md `
  docs/guides/10-ai-agent-deepseek-and-github-ci.md `
  docs/guides/11-runtime-evidence-closeout.md
git diff --cached --check
git diff --cached --name-status
git diff --cached -- docs/guides/07-quantumshield-product-audit-and-demo.md `
  docs/guides/10-ai-agent-deepseek-and-github-ci.md `
  docs/guides/11-runtime-evidence-closeout.md
```

Chỉ commit khi `git diff --cached --name-status` liệt kê đúng ba file docs. Không stage các xóa dưới thư mục pytest/test temp, `.env`, kubeconfig, Secret, report chứa dữ liệu nhạy cảm hoặc file người dùng chưa review. Push là bước riêng sau khi kiểm tra lại toàn bộ `git status`.

## Trạng thái bằng chứng theo log operator ngày 28-12-2026

- Bốn Argo Applications: `kyverno`, `quantumshield-aws`, `quantumshield-policies`, `quantumshield-root` đều `Synced/Healthy`; ba app Git-tracked ở revision `0c4f5e4305187030c1572e85632402ae590dacf5`.
- Pods/imageID: operator đã thu được imageID; các workload dài hạn và AI/MCP hiển thị Ready với 0 restart trong bảng gửi. `ai-agent-orchestrator` và năm MCP dùng runtime image digest `sha256:b76923e4ba1f5bcb44304d6a26c2fa56486df57a4d9c8a7c04f3b04c73b9339f`. Pod `argocd-ecr-credential-refresh-29974320-mwmt5` có phase `Succeeded`; Job `argocd-ecr-credential-refresh-29974320` là `Complete 1/1`. `0/1` là trạng thái bình thường của Pod Job đã kết thúc.
- NodePort/PQC: OpenSSL probe tới `3.25.98.192:30443` báo `Verification: OK`, đúng SAN và negotiated group `X25519MLKEM768`. Đây là bằng chứng handshake hybrid tại thời điểm probe, dùng self-signed certificate làm trust anchor; chưa đồng nghĩa certificate public-domain. Lần `curl.exe` Windows sau đó báo Schannel `SEC_E_ILLEGAL_MESSAGE` và HTTP `000`; vì vậy lần curl đó chưa chứng minh HTTP response, nhưng không phủ định OpenSSL handshake thành công.
- WORM: bucket read-back báo Object Lock `Enabled`, default `COMPLIANCE` 30 ngày. Object test riêng trả VersionId; retention read-back là `COMPLIANCE` tới `2026-12-29T14:39:24Z`; xóa đúng version bị S3 từ chối với thông báo object được bảo vệ bởi Object Lock. Không thử xóa version này trước thời hạn.
- Incident end-to-end trên EKS: chưa có harness an toàn; bước 4 là gap implementation, không phải thao tác manual có thể chạy ngay.
- DeepSeek: local synthetic path đã chạy; EKS hiện giữ disabled theo source configuration.
- Lệnh mapping EC2 trong phiên bản trước có bug xử lý nested JSON array và tạo URL chứa `System.Object[]`; bản checklist hiện tại đã đổi sang lookup từng private IP để tránh lỗi đó. Operator đã tự chọn IP `3.25.98.192` cho PQC probe thành công. Cần mở storefront qua trình duyệt hoặc probe HTTP tương thích hybrid để chốt trang hiện tại; không dùng riêng kết quả `curl.exe` Schannel này để kết luận gateway down.
