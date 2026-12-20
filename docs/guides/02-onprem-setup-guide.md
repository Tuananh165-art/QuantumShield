# Dựng vertical slice QuantumShield trên cluster local

## Phạm vi

Hướng dẫn này dùng riêng kind Kubernetes 1.35.0 với Cilium 1.20.5 để các probe nghiệm thu chạy qua CNI thực thi `NetworkPolicy`. Cluster K3s, Docker Desktop mặc định hoặc Calico chưa nằm trong gate này. Overlay hiện tại dùng WORM, LLM và GitHub adapter giả lập; Trivy đọc summary tạo từ report scan local theo digest. ML-DSA-65 và Kubernetes JSON Patch là thật. AWS overlay là mã cấu hình, chưa triển khai hoặc xác minh trên AWS.

Nếu Docker Engine không sẵn sàng, dừng tại bước cluster. Không đổi sang context GKE/EKS.

## Bật MinIO Object Lock thay adapter giả lập (tùy chọn)

Mặc định aggregate overlay dùng `QS_WORM_MODE=memory` để demo local không tự lưu bằng chứng như WORM. Để dùng Object Lock thật, cần một MinIO S3 endpoint do operator quản lý trong namespace `security-ops`, Service tên `minio`/port `9000`, HTTPS certificate hợp lệ cho `minio.security-ops.svc.cluster.local`, và Pod label `app=minio, quantumshield.io/network-state=active`. Overlay này không cài hoặc nâng cấp MinIO.

Dùng một bản phân phối MinIO đang được hỗ trợ và license phù hợp; Community Edition hiện phân phối source-only, các binary legacy không còn được cập nhật. Tạo bucket `quantumshield-forensics-worm` với Object Lock/Versioning bật ngay khi tạo, retention mặc định `COMPLIANCE` trong 7 ngày, rồi tạo user chỉ ghi/đọc prefix `evidence/*`. Cấp `s3:PutObject`, `s3:GetObject`, `s3:GetObjectVersion`, `s3:GetObjectRetention` và `s3:PutObjectRetention`; không cấp quyền delete, bypass-retention, quản trị bucket hoặc thay cấu hình Object Lock. Object-Lock/COMPLIANCE của server phải được xác nhận riêng; adapter fail-closed nếu object version trả về thiếu retention COMPLIANCE. Mã xác minh retention, không xác minh encryption-at-rest của MinIO; cấu hình mã hóa đĩa/KMS và sao lưu MinIO thuộc trách nhiệm operator.

Lưu access key và secret key (tối thiểu 32 ký tự) vào hai file ngoài repo, đồng thời lưu CA PEM của endpoint vào `minio-ca.crt`. Nạp chúng thành Secret rồi render overlay opt-in:

```powershell
$minioSecretPath = Read-Host 'Path to protected MinIO access-key file'
$minioSecretKeyPath = Read-Host 'Path to protected MinIO secret-key file'
$minioCaPath = Read-Host 'Path to MinIO CA PEM file'
kubectl --context=$context -n security-ops create secret generic qshield-minio-auth `
  --from-file="access-key=$minioSecretPath" --from-file="secret-key=$minioSecretKeyPath" --dry-run=client -o yaml |
  kubectl --context=$context apply -f -
if ($LASTEXITCODE -ne 0) { throw 'Could not apply MinIO credentials.' }
kubectl --context=$context -n security-ops create secret generic qshield-minio-ca `
  --from-file="ca.crt=$minioCaPath" --dry-run=client -o yaml |
  kubectl --context=$context apply -f -
if ($LASTEXITCODE -ne 0) { throw 'Could not apply the MinIO CA.' }
kubectl --context=$context apply -k kustomize/overlays/onprem-minio
if ($LASTEXITCODE -ne 0) { throw 'Could not apply the on-prem MinIO WORM overlay.' }
```

The overlay allows only forensics-MCP DNS and TCP/9000 egress to the labeled MinIO Pod. MinIO's NetworkPolicy must allow ingress from the forensics-MCP label on TCP/9000. This mode uses dedicated MinIO credentials and CA; AWS ambient credentials are not used. The default demo still uses memory mode unless the operator explicitly selects this overlay.

## Tạo cluster local có CNI

Script cần Docker Engine, `kind` v0.33.0, `kubectl`, Helm v4.3.3 và Cosign v3.1.6. Cài `kind` và Cosign bằng WinGet; tải Helm từ trang release chính thức và xác minh SHA-256 của archive Windows AMD64:

```powershell
winget install --exact --id Kubernetes.kind --version 0.33.0
winget install --exact --id Sigstore.Cosign --version 3.1.6
$helmArchive = Join-Path $env:TEMP 'helm-v4.3.3-windows-amd64.zip'
Invoke-WebRequest -Uri 'https://get.helm.sh/helm-v4.3.3-windows-amd64.zip' -OutFile $helmArchive
if ((Get-FileHash -LiteralPath $helmArchive -Algorithm SHA256).Hash -cne 'BA71DFD72058F833FDBDA342C8679AFE934E5685B453C8ADB5EEA32ED56B8D18') { throw 'Helm archive SHA-256 mismatch.' }
$helmDirectory = Join-Path $env:LOCALAPPDATA 'Programs\Helm\4.3.3'
Expand-Archive -LiteralPath $helmArchive -DestinationPath $helmDirectory -Force
$env:Path = "$(Join-Path $helmDirectory 'windows-amd64');$env:Path"
kind version
$cosign = Get-Command cosign -ErrorAction SilentlyContinue
if (!$cosign) { $cosign = Get-Command 'cosign-windows-amd64' -ErrorAction SilentlyContinue }
if (!$cosign) { throw 'Cosign command was not found after installation.' }
& $cosign.Source version
helm version --short
```
The `kubectl` client must be Kubernetes `1.34`, `1.35`, or `1.36` to stay within the supported one-minor version skew for this pinned `1.35.0` cluster; bootstrap rejects other client versions before creating the cluster.

Bootstrap từ chối chạy nếu `kind`, Helm hoặc Cosign không đúng phiên bản. Helm 4.3.3 được pin giống job CNI CI. Trước khi tạo cluster, bootstrap xác minh chữ ký chart OCI Cilium 1.20.5 theo identity/issuer của dự án, trích manifest digest và kiểm tra chart version; sau đó tạo cluster `kind-quantumshield` với node image Kubernetes 1.35.0 được ghim digest, tắt kindnet và cài đúng digest đã xác minh. Kubeconfig được tạo riêng dưới `$env:TEMP`; script từ chối cluster cùng tên hoặc kubeconfig đã tồn tại. Nếu cài CNI lỗi, cluster giữ nguyên để operator kiểm tra.

Pull request CI có workflow riêng dựng một kind cluster dùng một lần, áp dụng fixture BusyBox không có quyền, rồi gửi TCP probes thật qua Cilium; workflow cũng có thể chạy thủ công từ GitHub Actions. Nó cần positive controls để phân biệt policy block với lỗi ứng dụng, kiểm tra hai chiều, kết nối qua ClusterIP sau quarantine và xác nhận EndpointSlice loại đúng UID đã quarantine. Probe xác nhận listener của target qua Pod IP ngay trước và sau lần ingress bị chặn để connection refusal không bị tính nhầm là NetworkPolicy. Workflow xóa cluster riêng của runner khi kết thúc; đây là smoke test CNI, không phải nghiệm thu toàn bộ vertical slice.

```powershell
.\scripts\setup-local-cluster.ps1
$env:KUBECONFIG = Join-Path $env:TEMP 'quantumshield-kind-kubeconfig'
$context = 'kind-quantumshield'
.\scripts\check-local-context.ps1 -Context $context
# Required acceptance: prove real Cilium TCP policy enforcement before deploying workloads.
$cniEvidencePath = Join-Path $env:TEMP ('qshield-cni-evidence-' + [guid]::NewGuid().ToString('N') + '.json')
.\scripts\test-local-cni-enforcement.ps1 -Context $context -ReportPath $cniEvidencePath
Get-Content -LiteralPath $cniEvidencePath -Raw | ConvertFrom-Json | Format-List status, context, cni, namespace, probeCount, service
```

Live packet acceptance requires `-ReportPath`; the JSON receipt is written only after each real TCP check passes and the owned smoke namespace is deleted. It records SHA-256 hashes of the probe and its two manifests, the fully rolled-out Cilium DaemonSet images, initial and final Pod UID/IP/node/label/container state, probe source and listener identities, expected and observed connection results, the paymentservice ClusterIP endpoint identity, and cleanup result. Keep the receipt outside the repository; it is runtime evidence for this local cluster and is not a cryptographic signature.

Preflight chỉ chấp nhận HTTPS loopback và kubeconfig không dùng `exec` credential plugin, `auth-provider`, bearer token, `tokenFile` hoặc basic auth; điều này chặn các context AWS/GKE thông thường kể cả khi API endpoint được bọc qua tunnel localhost. Script không in giá trị credential, không thực thi plugin và không gọi Kubernetes API.

## Kiểm tra và render

```powershell
.\scripts\check-local-context.ps1 -Context $context
kubectl kustomize kustomize
```

Chỉ tiếp tục nếu guard in ra HTTPS endpoint local và render thành công. Mọi lệnh kubectl ghi phía dưới phải truyền `--context=$context` tường minh.

## Image và local secrets

Overlay on-prem build từ source cả chín Boutique service được giữ lại (`cartservice`, `checkoutservice`, `currencyservice`, `emailservice`, `frontend`, `paymentservice`, `productcatalogservice`, `recommendationservice`, `shippingservice`) cùng orchestrator. Các Pod ứng dụng dùng image `quantumshield/*:local-v1` với `imagePullPolicy: Never`; vì vậy workload không tải image first-party từ Google Artifact Registry. Redis vẫn là image bên thứ ba được pin digest. Base image và package build vẫn cần registry/package source tương ứng nếu chưa có trong cache.

Honey-Secret demo được mount chỉ đọc từ Secret `paymentservice-honey-secret` bất biến. Nội dung trong repo là marker `SIMULATED_NOT_A_CREDENTIAL`, không phải credential thật. Khi đồng bộ thay đổi Secret/volume, Deployment template của `paymentservice` thay đổi và Kubernetes sẽ rollout các Pod. Trước khi áp dụng lên cluster đang chạy, xác nhận incident của mọi Pod quarantine đã được điều tra, bằng chứng đã lưu/xác minh và không còn target cần giữ nguyên; không restart Pod đang giữ evidence chỉ để cập nhật demo marker.

Frontend mặc định phát cookie `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`. Overlay on-prem đặt `SECURE_COOKIES=false` chỉ để trình duyệt gửi cookie qua HTTP port-forward local; không giữ cấu hình này trong môi trường dùng HTTPS.

```powershell
.\scripts\build-local-images.ps1 -Context $context
```

The script rechecks the explicit local context, requires the dedicated `quantumshield` kind cluster, builds all nine local Boutique service images and the orchestrator, then loads them into kind. It never pushes images. The image builds need access to pinned Docker base images and package sources unless those are already cached.

For local use, an operator can build an unsigned, informational system inventory by supplying an OCI manifest digest and CycloneDX SBOM. The command records that digest but does not verify that the SBOM belongs to it; the operator must independently verify this association before use. The command creates no in-toto statement and makes no CI, signer, or release-provenance claim. The inventory is not suitable as release provenance.

```powershell
python scripts/build-local-system-cbom.py `
  --image-sha256 '<64-lowercase-hex-OCI-manifest-digest>' `
  --sbom 'C:\path\to\sbom.cdx.json' `
  --output "$env:TEMP\qshield-system-cbom.json"
```

Alternatively, use a CI `system-cbom.json` only with its accompanying in-toto statement. That statement uses a disposable PR key and is not a trusted release identity. Both local and CI static inventories report readiness score/runtime coverage 0 while retaining static inventory coverage. `/metrics` adds runtime credit only from the separate signed report and owner-managed trust ConfigMap described in the PQC section below. Metrics remain informational and must not be used as an admission or containment decision.

```powershell
$systemCbomPath = Read-Host 'Path to reviewed system-cbom.json from the CI evidence artifact'
kubectl --context=$context create namespace security-ops --dry-run=client -o yaml |
  kubectl --context=$context apply -f -
if ($LASTEXITCODE -ne 0) { throw 'Could not create the security-ops namespace for the optional CBOM.' }
kubectl --context=$context -n security-ops create configmap qshield-cbom `
  --from-file="cbom.json=$systemCbomPath" --dry-run=client -o yaml |
  kubectl --context=$context apply -f -
if ($LASTEXITCODE -ne 0) { throw 'Could not apply the optional CBOM ConfigMap.' }
```

Sinh 12 secret độc lập dưới `LOCALAPPDATA`, ngoài repository. Nếu ACL của `LOCALAPPDATA` cho nhóm không tin cậy quyền tạo/xóa thư mục, dùng fallback riêng `$env:USERPROFILE\.qshield-local-secrets`; script kiểm tra ACL cha trước khi tạo. Script từ chối ghi đè và junction/symlink, tạo thư mục leaf cùng ACL bảo vệ, rồi chỉ in đường dẫn file:

```powershell
$secretDir = Join-Path $env:USERPROFILE (Join-Path '.qshield-local-secrets' ([guid]::NewGuid().ToString('N')))
.\scripts\new-qshield-local-secrets.ps1 -Directory $secretDir
```

Nếu operator đã phê duyệt gửi alert ra Slack/Discord, đọc URL vào `SecureString` (không hiện URL trên màn hình) rồi truyền vào generator để tạo file tùy chọn trong cùng thư mục ACL-protected:

```powershell
$secretDir = Join-Path $env:USERPROFILE (Join-Path '.qshield-local-secrets' ([guid]::NewGuid().ToString('N')))
$alertWebhookUrl = Read-Host -Prompt 'Approved Slack/Discord incoming webhook URL' -AsSecureString
.\scripts\new-qshield-local-secrets.ps1 -Directory $secretDir -AlertWebhookUrl $alertWebhookUrl
```

Giữ các file được bảo vệ trong suốt quá trình nhập Secret, cài Falcosidekick và kiểm tra API operator bên dưới. Sau các bước đó, xóa file local theo quy trình xử lý secret của máy; nếu cần lưu lại để khôi phục, chỉ dùng kho mã hóa được phê duyệt. Không tạo bản sao lưu không mã hóa hoặc đưa giá trị secret vào Git:

- Secret `qshield-orchestrator-auth` trong `security-ops`: `operator-token`, `falco-webhook-secret`, `falco-forwarder-token` (mỗi giá trị riêng biệt, tối thiểu 32 byte ngẫu nhiên/64 ký tự hex ASCII, không có newline cuối; API từ chối giá trị yếu hoặc dùng lại).
- Secret `qshield-mcp-auth` trong `security-ops`: `k8s-mcp`, `forensics-mcp`, `github-mcp`, `containment-mcp`, `trivy-mcp` (mỗi file là 64 ký tự hex ASCII ngẫu nhiên, không có newline cuối; từng token phải khác nhau và khác mọi credential khác).
- Orchestrator fail-closed khi startup nếu bất kỳ token MCP nào thiếu, sai định dạng hoặc bị dùng lại giữa service/credential khác.
- Secret `qshield-evidence-key`: `evidence-seed` (32 byte ngẫu nhiên; dùng riêng cho demo) và `evidence-public-keys.json` (public keyring ML-DSA-65).
- File `readiness-seed` (32 byte ngẫu nhiên) chỉ ở máy operator để ký readiness report; tuyệt đối không đưa vào Kubernetes và không dùng lại `evidence-seed`.
- Forensics MCP giữ signer ổn định suốt process. Khi xoay seed, chạy helper bên dưới với seed mới và `--previous <old-ring>` để overlap; cập nhật Secret rồi rollout forensics MCP. Sau giai đoạn overlap, chạy helper với seed hiện hành và bỏ `--previous`, cập nhật Secret rồi rollout để revoke. Pod chỉ đọc public keys cũ; không đưa private seed cũ vào Secret.
- Secret `qshield-approval-key`: `approval-hmac` (tối thiểu 32 byte ngẫu nhiên).
- Secret `quantumshield-grafana-auth` trong `monitoring`: `admin-password` (32 byte ngẫu nhiên, mã hex riêng; chỉ dùng đăng nhập dashboard local).

Tạo namespace trước, sau đó nhập đường dẫn file cục bộ. Các lệnh chỉ đưa manifest Secret qua pipe vào `kubectl apply`, không in nội dung secret ra terminal:

```powershell
kubectl --context=$context create namespace security-ops --dry-run=client -o yaml |
  kubectl --context=$context apply -f -
if ($LASTEXITCODE -ne 0) { throw 'Could not create the security-ops namespace.' }
$operatorTokenPath = Join-Path $secretDir 'operator-token'
$falcoHmacPath = Join-Path $secretDir 'falco-webhook-secret'
$falcoForwarderTokenPath = Join-Path $secretDir 'falco-forwarder-token'
$k8sMcpTokenPath = Join-Path $secretDir 'k8s-mcp'
$forensicsMcpTokenPath = Join-Path $secretDir 'forensics-mcp'
$githubMcpTokenPath = Join-Path $secretDir 'github-mcp'
$containmentMcpTokenPath = Join-Path $secretDir 'containment-mcp'
$trivyMcpTokenPath = Join-Path $secretDir 'trivy-mcp'
$evidenceSeedPath = Join-Path $secretDir 'evidence-seed'
$readinessSeedPath = Join-Path $secretDir 'readiness-seed'
$evidencePublicKeysPath = Join-Path $secretDir 'evidence-public-keys.json'
$approvalKeyPath = Join-Path $secretDir 'approval-hmac'
$grafanaPasswordPath = Join-Path $secretDir 'grafana-admin-password'
uv run --locked --project .\src\ai-agent-orchestrator python .\scripts\export-qshield-evidence-keyring.py $evidenceSeedPath $evidencePublicKeysPath
if ($LASTEXITCODE -ne 0) { throw 'Could not derive the evidence public keyring.' }
kubectl --context=$context -n security-ops create secret generic qshield-orchestrator-auth `
  --from-file="operator-token=$operatorTokenPath" `
  --from-file="falco-webhook-secret=$falcoHmacPath" `
  --from-file="falco-forwarder-token=$falcoForwarderTokenPath" --dry-run=client -o yaml |
  kubectl --context=$context apply -f -
if ($LASTEXITCODE -ne 0) { throw 'Could not create orchestrator authentication secrets.' }
$alertWebhookPath = Join-Path $secretDir 'alert-webhook-url'
if (Test-Path -LiteralPath $alertWebhookPath) {
  kubectl --context=$context -n security-ops create secret generic qshield-alert-webhook `
    --from-file="url=$alertWebhookPath" --dry-run=client -o yaml |
    kubectl --context=$context apply -f -
  if ($LASTEXITCODE -ne 0) { throw 'Could not create the optional approval notification Secret.' }
}
kubectl --context=$context -n security-ops create secret generic qshield-mcp-auth `
  --from-file="k8s-mcp=$k8sMcpTokenPath" `
  --from-file="forensics-mcp=$forensicsMcpTokenPath" `
  --from-file="github-mcp=$githubMcpTokenPath" `
  --from-file="containment-mcp=$containmentMcpTokenPath" `
  --from-file="trivy-mcp=$trivyMcpTokenPath" --dry-run=client -o yaml |
  kubectl --context=$context apply -f -
if ($LASTEXITCODE -ne 0) { throw 'Could not create per-service MCP authentication secrets.' }
kubectl --context=$context -n security-ops create secret generic qshield-evidence-key `
  --from-file="evidence-seed=$evidenceSeedPath" `
  --from-file="evidence-public-keys.json=$evidencePublicKeysPath" --dry-run=client -o yaml |
  kubectl --context=$context apply -f -
if ($LASTEXITCODE -ne 0) { throw 'Could not create the evidence key secret.' }
kubectl --context=$context -n security-ops create secret generic qshield-approval-key `
  --from-file="approval-hmac=$approvalKeyPath" --dry-run=client -o yaml |
  kubectl --context=$context apply -f -
if ($LASTEXITCODE -ne 0) { throw 'Could not create the approval key secret.' }
kubectl --context=$context create namespace monitoring --dry-run=client -o yaml |
  kubectl --context=$context apply -f -
if ($LASTEXITCODE -ne 0) { throw 'Could not create the monitoring namespace.' }
kubectl --context=$context -n monitoring create secret generic quantumshield-grafana-auth `
  --from-file="admin-password=$grafanaPasswordPath" --dry-run=client -o yaml |
  kubectl --context=$context apply -f -
if ($LASTEXITCODE -ne 0) { throw 'Could not create the Grafana login Secret.' }
```

## Triển khai ban đầu và Trivy report

Áp dụng overlay local sau khi secrets đã sẵn. Trivy MCP sẽ chờ ConfigMap trong lúc operator lấy digest từ payment Pod:

The local root overlay also includes a Cilium-only rule that permits the three Kubernetes API MCP workloads to reach the `kube-apiserver` entity on TCP 443/6443. The AWS overlay omits this Cilium resource.

Optional Slack/Discord approval notifications use a separate Secret and a Cilium FQDN policy. To enable them, place the approved HTTPS incoming-webhook URL in the ACL-protected file `$alertWebhookPath` before running the Secret import block below. Leave that file absent to keep notifications inside `/ui`. Delivery is best-effort; the dashboard and incident database remain authoritative if the provider is unavailable. AWS intentionally has no webhook egress rule; do not create this Secret there until an approved egress proxy is configured.

Mỗi MCP yêu cầu bearer token riêng ở `/mcp`; chỉ `/healthz` mở cho probe Kubernetes. Orchestrator chỉ nhận credential tương ứng từ `qshield-mcp-auth`. Khi xoay token, chạy lại lệnh tạo Secret phía trên với năm file mới rồi restart cả sáu Deployment để nạp biến môi trường:

```powershell
kubectl --context=$context -n security-ops rollout restart deployment/ai-agent-orchestrator deployment/k8s-mcp deployment/forensics-mcp deployment/github-mcp deployment/containment-mcp deployment/trivy-mcp
```

```powershell
& .\scripts\apply-onprem.ps1 -Context $context
if ($LASTEXITCODE -ne 0) { throw 'Guarded on-prem apply failed.' }
kubectl --context=$context -n boutique get pods
```

The wrapper accepts only the dedicated `kind-quantumshield` local context and checks the live `paymentservice` Pod list before applying. It fails closed if the API/list is invalid or if any Pod is labeled `quantumshield.io/network-state=quarantined`; preserve that Pod's forensic evidence and close the incident before applying the aggregate overlay.

The Kyverno `protect-quarantined-pod-deletion` policy also denies Pod DELETE requests while a Boutique Pod is labeled `quarantined`. Complete the signed incident release first so the Pod returns to `active`; the policy then permits deletion by normal lifecycle controllers. Kyverno is not installed in the current local kind cluster, so this policy is not runtime enforcement there. Keep the guarded apply and do not delete or roll out the quarantined forensic target until the incident is closed.

Xác nhận PVC local đã bind đúng PV và orchestrator chạy trên worker được pin. Lệnh Python chỉ kiểm tra owner/khả năng ghi, không tạo file:

```powershell
$claim = kubectl --context=$context -n security-ops get pvc orchestrator-data -o json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $claim.status.phase -ne 'Bound' -or $claim.spec.volumeName -ne 'qshield-kind') {
  throw 'Orchestrator PVC is not bound to qshield-kind.'
}
$pods = kubectl --context=$context -n security-ops get pods -l app=ai-agent-orchestrator -o json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $pods.items.Count -ne 1 -or
    $pods.items[0].spec.nodeName -ne 'quantumshield-worker' -or
    $pods.items[0].status.phase -ne 'Running' -or
    $pods.items[0].status.containerStatuses[0].ready -ne $true) {
  throw 'Orchestrator is not Ready on quantumshield-worker.'
}
$podName = $pods.items[0].metadata.name
kubectl --context=$context -n security-ops exec $podName -c server -- python -c "import os; p='/var/lib/qshield'; s=os.stat(p); assert os.getuid()==10001 and s.st_uid==10001 and os.access(p,os.W_OK); print('PVC directory is writable by UID 10001')"
if ($LASTEXITCODE -ne 0) { throw 'Orchestrator cannot write its state volume as UID 10001.' }
```

This confirms binding and current mount permissions, not data survival across a Pod restart. Before demo use, run the explicit restart acceptance below; it requires at least one active Running/Ready payment replica and no quarantined or unexpected payment Pod both before writing a random mode-0600 marker and immediately before restart. It restarts only the orchestrator Deployment, verifies the marker from the replacement Pod, and removes it:

```powershell
.\scripts\test-local-state-volume.ps1 -Context $context
```

Do not run it during an active incident. The script refuses every context except `kind-quantumshield`, stops before touching the PVC while payment is quarantined or has no Ready active replica, and leaves the cluster in place if it cannot complete cleanup.

## Falco runtime detection

Falco uses the Modern eBPF CO-RE probe with the chart's least-privileged capability set; Falcosidekick forwards matching events to the orchestrator. The host kernel and container runtime must support this probe and its capabilities. The webhook uses a dedicated token header because Falcosidekick cannot calculate QuantumShield's body HMAC; `/webhook/falco` still requires its original per-body HMAC. The forwarder token is a separate secret from `falco-webhook-secret`:

```powershell
kubectl --context=$context create namespace falco --dry-run=client -o yaml |
  kubectl --context=$context apply -f -
if ($LASTEXITCODE -ne 0) { throw 'Could not create the Falco namespace.' }
$falcoForwarderTokenPath = Read-Host 'Path to the protected local falco-forwarder-token file'
kubectl --context=$context -n falco create secret generic qshield-falco-webhook-auth `
  --from-file="falco-forwarder-token=$falcoForwarderTokenPath" --dry-run=client -o yaml |
  kubectl --context=$context apply -f -
if ($LASTEXITCODE -ne 0) { throw 'Could not create Falcosidekick webhook credentials.' }
helm repo add falcosecurity https://falcosecurity.github.io/charts
if ($LASTEXITCODE -ne 0) { throw 'Could not add the Falco chart repository.' }
helm repo update falcosecurity
if ($LASTEXITCODE -ne 0) { throw 'Could not refresh the Falco chart index.' }
helm upgrade --install falcosidekick falcosecurity/falcosidekick --version 1.0.0-beta.1 --devel `
  --namespace falco --create-namespace --kube-context $context `
  --values kustomize/security/falco/falcosidekick-values.yaml `
  --wait --timeout 10m
if ($LASTEXITCODE -ne 0) { throw 'Falcosidekick did not install successfully; inspect its Pods and events.' }
helm upgrade --install falco falcosecurity/falco --version 9.2.2 `
  --namespace falco --create-namespace --kube-context $context `
  --values kustomize/security/falco/falco-values.yaml `
  --set-file 'customRules.quantumshield\.yaml=kustomize/security/falco/rules.yaml' `
  --wait --timeout 10m
if ($LASTEXITCODE -ne 0) { throw 'Falco did not install successfully; inspect its Pods and events.' }
kubectl --context=$context -n falco rollout status daemonset/falco --timeout=5m
if ($LASTEXITCODE -ne 0) { throw 'Falco DaemonSet is not ready.' }
kubectl --context=$context -n falco get pods,services
```

The Falco sensor and falcoctl images are pinned to verified multi-architecture digests in the Falco values. The driver-loader is disabled because Modern eBPF uses the probe bundled with Falco. The Falcosidekick v3 chart pins its slim runtime image and curl-based Helm test image by digest.

Falcosidekick v3 applies `runtime_defaults` from its core configuration to configured outputs; this setup uses `minimum_priority: warning`. The webhook output uses a separate `outputs.webhook` block, with the destination path in `endpoint` and its token header read from the mounted secret file, following the [v3 webhook schema](https://github.com/falcosecurity/falcosidekick/blob/v3.0.0-beta.1/docs/outputs/webhook.md).

Falcosidekick's v3 Helm chart is still a prerelease, so this local demo pins its beta version explicitly. It mounts the webhook token from the Kubernetes Secret, and only its Pods receive the label admitted by the existing ingress policy. On a supported local Linux kernel, the canary can be recreated after Falco is ready to emit its marker-read event:

```powershell
kubectl --context=$context -n boutique delete pod quantumshield-canary --ignore-not-found=true
kubectl --context=$context apply -f kustomize/security/falco/canary.yaml
```

Mở port-forward như phần chạy demo ở Terminal 1. Ở Terminal 2, liệt kê incident bằng operator token:

```powershell
$operatorTokenPath = Read-Host 'Path to the protected local operator-token file'
$token = [IO.File]::ReadAllText($operatorTokenPath)
Invoke-RestMethod -Uri 'http://127.0.0.1:8080/api/incidents' -Headers @{ Authorization = "Bearer $token" }
```

Falco needs kernel BPF support and the configured capabilities on every node. A Ready Falco Pod alone does not prove that the rule fired or that the webhook reached the orchestrator; confirm the incident and inspect Falco/Falcosidekick logs if it is absent. The four custom rules cover the canary marker, payment honey-secret, payment credential reads or suspicious child processes, and uncommon payment egress ports. The egress baseline is a starting point; review it against observed CNI flows before relying on it for alert triage.

Chọn một payment Pod đang chạy, scan đúng repository digest và dựng ConfigMap. Trivy cần vulnerability database và image đã có sẵn cục bộ hoặc truy cập được từ máy operator. Renderer chỉ xử lý report local, không cài package hoặc gọi mạng:

```powershell
$paymentPod = 'paymentservice-<suffix>'
$imageId = kubectl --context=$context -n boutique get pod $paymentPod -o jsonpath='{.status.containerStatuses[0].imageID}'
if ($LASTEXITCODE -ne 0) { throw 'Could not read payment Pod image ID.' }
$imageId = $imageId -replace '^[A-Za-z0-9+.-]+://', ''
$trivyReport = Join-Path $env:TEMP 'qshield-trivy-runtime-report.json'
$trivyConfigMap = Join-Path $env:TEMP 'qshield-trivy-report-configmap.json'
if ($imageId -match '^sha256:[0-9a-f]{64}$') {
  # kind/containerd reports the image config digest. Export that exact OCI image before scanning.
  $runtimeImageId = $imageId
  $archive = Join-Path $env:TEMP 'qshield-payment-runtime.tar'
  $node = 'quantumshield-worker'
  python scripts/export-kind-image.py --node $node --image 'docker.io/quantumshield/paymentservice:local-v1' --output $archive
  if ($LASTEXITCODE -ne 0) { throw 'Could not export the runtime image from kind containerd.' }
  trivy image --input $archive --format json --output $trivyReport --scanners vuln
  if ($LASTEXITCODE -ne 0) { throw 'Trivy scan failed.' }
  Push-Location src/ai-agent-orchestrator
  try {
    python -m qshield.trivy_report --report $trivyReport --runtime-image-id $runtimeImageId --output $trivyConfigMap
    $renderExitCode = $LASTEXITCODE
  }
  finally { Pop-Location }
} elseif ($imageId -match '@(?<digest>sha256:[0-9a-f]{64})$') {
  # Repository-digest runtimes can scan the immutable reference directly.
  $imageDigest = $Matches['digest']
  trivy image --format json --output $trivyReport $imageId
  if ($LASTEXITCODE -ne 0) { throw 'Trivy scan failed.' }
  Push-Location src/ai-agent-orchestrator
  try {
    python -m qshield.trivy_report --report $trivyReport --image-digest $imageDigest --output $trivyConfigMap
    $renderExitCode = $LASTEXITCODE
  }
  finally { Pop-Location }
} else { throw 'Runtime image ID is not an exact sha256 ID or repository digest.' }
if ($renderExitCode -ne 0) { throw 'Could not render Trivy ConfigMap.' }
}
finally { Pop-Location }
if ($renderExitCode -ne 0) { throw 'Không render được Trivy ConfigMap.' }
kubectl --context=$context apply -f $trivyConfigMap
if ($LASTEXITCODE -ne 0) { throw 'Không cập nhật được Trivy ConfigMap trên cluster local.' }
kubectl --context=$context -n security-ops get pods,services
```

Trivy hỗ trợ JSON output qua `trivy image --format json --output <file> <image>`; renderer QuantumShield kiểm tra report có đúng `RepoDigest` rồi rút gọn trước khi tạo ConfigMap. [Trivy image scan](https://trivy.dev/docs/latest/references/configuration/cli/trivy_image/)

Không dùng khóa demo cho dữ liệu thật. Mock WORM mất dữ liệu khi Pod restart; checkpoint LangGraph và SQLite incident được lưu trên PVC. Aggregate local `kubectl apply -k kustomize` binds claim này vào PV `local` trên `quantumshield-worker`; bootstrap tạo sẵn thư mục riêng với owner `10001:10001` và mode `0700`. Đây chỉ là backing store cho kind local, không phải cấu hình storage cho on-prem cluster tổng quát. Dữ liệu nằm trong node container và mất khi xóa kind cluster. Orchestrator đặt `umask 077`, tạo/mở SQLite file an toàn trước lần kết nối đầu, từ chối symlink file leaf/non-regular/hard-linked files và đặt file cùng WAL/SHM ở mode POSIX `0600`; giữ PVC chỉ gắn vào Pod orchestrator.

Aggregate local cũng cài Prometheus và Grafana lightweight trong namespace riêng `monitoring`. Prometheus giữ dữ liệu tối đa 24 giờ/256 MiB; cả hai dùng ephemeral storage, nên dashboard time-series mất khi xóa Pod/cluster. Chỉ port-forward Grafana trên loopback; không tạo Ingress/LoadBalancer. Sau khi apply và Pod Ready:

```powershell
kubectl --context=$context -n monitoring port-forward --address 127.0.0.1 svc/grafana 3000:3000
```

Đăng nhập `admin` bằng secret `quantumshield-grafana-auth` đã tạo ở bước secrets. Dashboard **QuantumShield Readiness & Response** hiển thị inventory từ CBOM và điểm từ report ký được owner pin; các số liệu là phép đo gần nhất đã được tin cậy, không phải live admission/security gate. Metrics chỉ thu allowlist aggregate; adapter mock/local không được xem là provider evidence. AWS overlay dùng cùng dashboard và policy; hai image phải được mirror vào ECR, scan và thay placeholder digest trước Argo sync.

## Chạy vertical slice

Authenticated forensics MCP smoke tạo một Pod pause tạm thời, không có token/service account, chỉ dùng image `registry.k8s.io/pause:3.10` đã cache. Script từ chối nếu Pod `quantumshield-canary` đã tồn tại, thu thập và xác minh receipt trong cùng process `forensics-mcp`, rồi xóa Pod bằng UID/resourceVersion precondition. Smoke không tạo incident record và không tác động paymentservice. `QS_WORM_MODE=memory` chỉ là mock trong process; không dùng kết quả này để khẳng định evidence còn đọc được sau khi forensics MCP restart.

```powershell
.\scripts\probe-mcp-forensics-capture.ps1 -Context kind-quantumshield
```

Để kiểm tra containment MCP mà không chạm payment workload, chạy probe với Pod pause tạm có UID/RV riêng. Probe tạo approval HMAC ngắn hạn, gửi yêu cầu cô lập cho Pod `quantumshield-canary`, yêu cầu MCP trả lỗi và xác nhận Pod vẫn giữ nguyên UID, resourceVersion, nhãn `active`; sau đó xóa đúng Pod bằng UID/RV precondition. Đây chỉ là kiểm tra request bị từ chối và không mutate; nó không chứng minh containment thành công trên payment.

```powershell
.\scripts\probe-mcp-containment-guard.ps1 -Context kind-quantumshield
```

```powershell
kubectl --context=$context -n boutique get pods,services,endpointslices
```

Kiểm tra health của services và tạo HMAC cho Falco bằng secret local. Để tạo syscall đọc marker giả lập rồi kiểm tra Falco, dùng `-ReadHoneySecret`; lệnh chỉ chạy trên `kind-quantumshield` và bỏ nội dung marker vào `/dev/null`. Dashboard `/ui` cần operator token; chỉ hiện nút approval sau khi bằng chứng và RCA được ghi. API lấy danh tính actor từ operator đã xác thực, không tin giá trị do client gửi.

Mở port-forward chỉ trên loopback. Demo runtime đọc marker, sau đó dùng operator token để xác nhận API nhận event Falco mới gắn đúng Pod UID; nếu không có event trong 30 giây, script báo lỗi thay vì tuyên bố thành công. Chỉ khi cần fallback tổng hợp, chạy replay riêng; sự kiện mang `source=synthetic_replay` và API yêu cầu operator token. Cả hai đường chỉ nhắm Pod payment đang chạy, trạng thái `active`; quyết định cách ly vẫn cần duyệt thủ công.

Sau khi packet probe và live Kubernetes checks đưa incident tới `ISOLATED_VERIFIED`, dashboard mới hiện nút **Gỡ cách ly**. Live check yêu cầu target đúng UID/resourceVersion vẫn Running, Ready, chưa bị xóa và còn nhãn quarantine; EndpointSlice loại target và chỉ còn sibling Ready/active. Operator xác nhận thao tác; API dùng approval release riêng gắn với Pod UID/resourceVersion hiện tại và evidence digest. Kết quả `RELEASED_UNVERIFIED` chỉ xác nhận Kubernetes API đã trả label `active`; không thay thế packet probe để chứng minh kết nối đã khôi phục.

```powershell
kubectl --context=$context -n security-ops port-forward svc/ai-agent-orchestrator 8080:8080
# Terminal thứ hai:
.\scripts\demo-attack.ps1 -Context kind-quantumshield -PaymentPod paymentservice-<suffix> -ReadHoneySecret
# Fallback nếu Falco driver không hoạt động:
.\scripts\demo-attack.ps1 -Context $context -PaymentPod paymentservice-<suffix>
```

Sau buổi demo, reset chỉ xóa Pod canary và ConfigMap marker nếu cả hai còn đúng tên, namespace, label và annotation sở hữu. Incident/evidence trong SQLite được giữ lại; script không xóa dữ liệu điều tra.

```powershell
.\scripts\reset-demo.ps1 -Context $context
```

## Probe containment

Chọn Pod paymentservice đã được duyệt và có nhãn `quantumshield.io/network-state=quarantined`. Chạy probe packet trực tiếp:

```powershell
$targets = kubectl --context $context -n boutique get pods `
  -l 'app=paymentservice,quantumshield.io/network-state=quarantined' -o json |
  ConvertFrom-Json
if ($targets.items.Count -ne 1) { throw 'Cần đúng một paymentservice quarantined; không chạy probe.' }
$targetPod = $targets.items[0]
if (-not $targetPod.metadata.uid) { throw 'Pod không có UID; không chạy probe.' }

.\scripts\probe-quarantine.ps1 `
  -Context $context `
  -TargetPod $targetPod.metadata.name `
  -TargetUid $targetPod.metadata.uid `
  -ProbeImage busybox:1.38.0@sha256:dc2d74b28e4cf8984fa52af1f39bc7c3d9c73760b41a74d629f5d11b1ab28616 `
  -ApiUrl http://127.0.0.1:8080 `
  -IncidentId <incident-uuid> `
  -Cluster local
```

Thay placeholder bằng giá trị thật; giữ port-forward ở loopback đang chạy và dùng `Cluster` đúng với `QS_CLUSTER_ID`. Probe cần quyền tạo/xóa Pod tạm trong `security-ops` và thêm ephemeral container vào Pod payment. Nó kiểm tra TCP tới Pod IP theo cả hai chiều. Trước và sau probe ingress, ephemeral container trong network namespace của target xác nhận socket payment local đang lắng nghe; positive control từ source tới sibling xác nhận source egress và sibling listener. Kiểm tra socket local không tự chứng minh ingress path bên ngoài; isolated kind/Cilium smoke kiểm tra ingress path thật bằng source Pod, cho phép tạm thời qua một NetworkPolicy riêng trong namespace disposable rồi xóa policy để so sánh kết nối thành công với packet bị chặn. Probe production xác nhận EndpointSlice không còn UID bị cách ly và source Pod đã được xóa. Listener probe tạm thời nhận kết nối từ payment Pod ở cả hai state để phép thử egress đo policy của target; Pod sink không lưu payload và bị xóa theo UID/resourceVersion. Chỉ exit code kết nối thất bại của `nc` mới được tính là packet bị chặn; lỗi `kubectl exec`, thiếu sentinel hay lỗi command làm probe fail. Script hỏi operator token dạng secure prompt và chỉ gửi tới URL loopback; trước khi nâng trạng thái `APPLIED_UNVERIFIED`, API gọi k8s-mcp kiểm tra lại UID/resourceVersion, target còn quarantined, EndpointSlice loại target và sibling vẫn Ready/active. Nếu k8s-mcp unavailable thì report không được ghi nhận.

Probe image bắt buộc dùng digest BusyBox 1.38.0 đã pin trong base Boutique; có thể thay registry bằng mirror nội bộ nếu giữ nguyên digest. Script từ chối digest khác vì image chạy trong process namespace của Pod payment.

Smoke test kind dùng Pod CIDR `10.244.0.0/16` và Service CIDR `10.96.0.0/12`; packet probe từ chối mọi địa chỉ Pod/Service nằm ngoài các mạng này để lỗi API không biến probe thành lưu lượng tới mạng ngoài.

The production quarantine probe is restricted to `kind-quantumshield` and the same Pod CIDR. It refuses any other context or Pod address before opening a TCP connection.

Nếu bỏ `ApiUrl`, `IncidentId` và `Cluster`, script chỉ in kết quả packet probe; incident vẫn ở `APPLIED_UNVERIFIED`. Khi API xác nhận report, operator attestation được lưu cùng incident và dashboard hiển thị trong trường `verification`. Đây là xác nhận của operator chạy probe, không phải remote attestation của binary/script.

## Gateway PQC và handshake hybrid tùy chọn

Gateway này là endpoint HTTPS local riêng trên `pqc-edge:8443`; nó không thay frontend và không public ra ngoài. Trước khi deploy, phải chạy thành công CNI packet acceptance ở trên. Dựng image và tạo certificate demo trong thư mục `$secretDir` đã được generator bảo vệ ACL:

```powershell
$gatewayImage = 'quantumshield/pqc-nginx:local-v1'
docker build -t $gatewayImage -f kustomize/components/pqc-nginx/Dockerfile kustomize/components/pqc-nginx
if ($LASTEXITCODE -ne 0) { throw 'PQC NGINX image build failed.' }
kind load docker-image $gatewayImage --name quantumshield
if ($LASTEXITCODE -ne 0) { throw 'Could not load the PQC NGINX image into kind.' }

$gatewayTlsDir = Join-Path $secretDir 'pqc-gateway-tls'
if (Test-Path -LiteralPath $gatewayTlsDir) { throw 'PQC TLS directory already exists; refusing to overwrite it.' }
New-Item -ItemType Directory -Path $gatewayTlsDir | Out-Null
$gatewayCert = Join-Path $gatewayTlsDir 'tls.crt'
$gatewayKey = Join-Path $gatewayTlsDir 'tls.key'
openssl req -x509 -newkey rsa:3072 -nodes -keyout $gatewayKey -out $gatewayCert `
  -days 30 -subj '/CN=localhost' `
  -addext 'basicConstraints=critical,CA:TRUE' `
  -addext 'keyUsage=critical,digitalSignature,keyCertSign,cRLSign' `
  -addext 'extendedKeyUsage=serverAuth' `
  -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1'
if ($LASTEXITCODE -ne 0) { throw 'Could not create the local demo TLS certificate.' }

kubectl --context=$context create namespace pqc-edge --dry-run=client -o yaml |
  kubectl --context=$context apply -f -
if ($LASTEXITCODE -ne 0) { throw 'Could not create the pqc-edge namespace.' }
kubectl --context=$context -n pqc-edge create secret tls qshield-pqc-tls `
  --cert=$gatewayCert --key=$gatewayKey --dry-run=client -o yaml |
  kubectl --context=$context apply -f -
if ($LASTEXITCODE -ne 0) { throw 'Could not apply qshield-pqc-tls.' }

kubectl --context=$context apply -k kustomize/overlays/pqc-nginx
if ($LASTEXITCODE -ne 0) { throw 'Could not apply the optional PQC NGINX overlay.' }
kubectl --context=$context -n pqc-edge rollout status deployment/qshield-pqc-nginx --timeout=3m
if ($LASTEXITCODE -ne 0) { throw 'PQC NGINX did not become Ready.' }
```

Overlay này cũng áp dụng lại Boutique và `security-ops`; hãy tạo Secret bắt buộc và nạp các image của stack trước khi dùng. Nó dùng self-signed RSA certificate chỉ cho demo handshake local, không xác lập danh tính public. Giữ `tls.key` trong thư mục đã bảo vệ và không commit file này.

Dùng wrapper local để chỉ đọc Deployment/Pod/Service/EndpointSlice, xác minh imageID digest của một Pod Ready, port-forward loopback tạm thời, chạy cả hai handshake rồi xác minh UID/image digest/endpoint không đổi trước và sau probe:

```powershell
$runtimePqcEvidence = Join-Path $env:TEMP "qshield-pqc-runtime-$([guid]::NewGuid().ToString('N')).json"
$openssl = Get-Command openssl -ErrorAction SilentlyContinue
if ($openssl) {
  $hybridGroups = @(& $openssl.Source list -tls1_3 -tls-groups 2>&1) -join "`n"
  if ($LASTEXITCODE -ne 0 -or $hybridGroups -notmatch '(?:^|:)X25519MLKEM768(?:$|:)') {
    throw 'OpenSSL does not expose the required X25519MLKEM768 group.'
  }
} else {
  $clientImage = 'quantumshield/pqc-nginx:local-v1'
  $clientImageId = @(& docker image inspect $clientImage --format '{{.Id}}' 2>&1)
  if ($LASTEXITCODE -ne 0 -or $clientImageId[-1] -notmatch '^sha256:[0-9a-f]{64}$') {
    throw 'Host OpenSSL is unavailable and the PQC client image is not cached; no pull/build is attempted.'
  }
}
.\scripts\probe-pqc-deployment.ps1 -Context $context -CaFile $gatewayCert -ReportPath $runtimePqcEvidence
```
The wrapper requires kubectl to report `Forwarding from 127.0.0.1:<port> -> 8443` and checks that the same port-forward process is still alive after the handshake, so a different loopback listener cannot be mistaken for the deployed gateway. It prefers host OpenSSL 3.5+; when absent, it runs OpenSSL from the already-cached `quantumshield/pqc-nginx:local-v1` image pinned to its immutable Docker image ID. The container is non-root, read-only, resource limited, drops all capabilities and receives only the public CA file read-only. Its bridge-network client connects only to `host.docker.internal:<port>` while retaining SNI/hostname verification for `localhost`; the receipt records that client image ID. No image pull/build occurs. Both paths require the CA and `Verification: OK`, verify the chain and hostname, and enforce hybrid negotiation plus classical-only refusal. The JSON receipt records the exact Pod UID, runtime image digest, EndpointSlice UID, probe/manifest hashes and handshake output hashes. Keep the report outside the repository; the wrapper refuses to overwrite an existing report. It is an unsigned operator attestation for this gateway Pod only; it does not prove HBONE, Cloudflare or other application hops. The wrapper makes no Kubernetes resource changes and stops its temporary loopback `kubectl port-forward` in `finally`.

To make the NGINX probe count toward Quantum Readiness, inspect the report and sign it with the separate operator-side `readiness-seed`. The issuer accepts only context `kind-quantumshield`, binds the deployment ID to the observed `kube-system` namespace UID plus image and Deployment template digests, and writes the exact report hash into a separate trust file. For the separate 0.10 DFIR signer credit, first export a current disposable-canary receipt and provide the public DFIR keyring. That slot proves local ML-DSA signer operation only; `local_mock` does not prove WORM. Review generated files before publishing; never upload either seed:

```powershell
$readinessReport = Join-Path $env:TEMP ("qshield-readiness-report-$([guid]::NewGuid().ToString('N')).json")
$readinessTrust = Join-Path $env:TEMP ("qshield-readiness-trust-$([guid]::NewGuid().ToString('N')).json")
$issuerArgs = @(
  '.\scripts\issue_readiness_report.py', '--probe-report', $runtimePqcEvidence,
  '--readiness-seed-file', $readinessSeedPath, '--report-output', $readinessReport,
  '--trust-output', $readinessTrust, '--confirm-probe-reviewed'
)
# Optional Cloudflare strict-PQ proof; enable only after configuring a real tunnel.
$includeCloudflareProof = $false
if ($includeCloudflareProof) {
  $cloudflareProbeReport = Join-Path $env:TEMP ("qshield-cloudflare-pqc-$([guid]::NewGuid().ToString('N')).json")
  .\scripts\probe-cloudflare-pqc.ps1 -Context $context -ReportPath $cloudflareProbeReport
  if ($LASTEXITCODE -ne 0) { throw 'Cloudflare strict-PQ runtime probe failed.' }
  $issuerArgs += @('--cloudflare-probe-report', $cloudflareProbeReport)
}
# Optional DFIR signer proof. Reuse the locally generated public-only keyring, never the seed.
$forensicsPublicKeyring = $evidencePublicKeysPath
if ($forensicsPublicKeyring) {
  $forensicsReceipt = Join-Path $env:TEMP ("qshield-forensics-receipt-$([guid]::NewGuid().ToString('N')).json")
  .\scripts\probe-mcp-forensics-capture.ps1 -Context $context -ReceiptOutput $forensicsReceipt
  if ($LASTEXITCODE -ne 0) { throw 'Forensics signer capture failed.' }
  $issuerArgs += @('--forensics-receipt', $forensicsReceipt, '--forensics-public-keyring', $forensicsPublicKeyring)
}
uv run --locked --project .\src\ai-agent-orchestrator python @issuerArgs
if ($LASTEXITCODE -ne 0) { throw 'Could not sign the reviewed readiness report.' }
kubectl --context=$context -n security-ops create configmap qshield-readiness-report `
  --from-file="report.json=$readinessReport" --dry-run=client -o yaml |
  kubectl --context=$context apply -f -
if ($LASTEXITCODE -ne 0) { throw 'Could not apply the readiness report ConfigMap.' }
kubectl --context=$context -n security-ops create configmap qshield-readiness-trust `
  --from-file="trust.json=$readinessTrust" --dry-run=client -o yaml |
  kubectl --context=$context apply -f -
if ($LASTEXITCODE -ne 0) { throw 'Could not apply the separately reviewed readiness trust ConfigMap.' }
```

The Cloudflare probe requires one ready `cloudflared` Pod, the declared `--post-quantum --protocol quic` command and a live HTTP 200 from its loopback-forwarded `/ready` endpoint. It binds the measurement to the cluster incarnation, Deployment/ReplicaSet/Pod UIDs, runtime image digest and command hash before and after the request. It reads neither tunnel Secret nor logs, creates no Kubernetes object, and reports only hashes and bounded identity metadata. Cloudflare documents strict post-quantum mode as forbidding classical fallback and `/ready` as healthy only after a tunnel connection is established. The probe is still an operator attestation, not remote attestation; no Cloudflare score is issued if a real tunnel is absent or unhealthy.

The trust ConfigMap is a public-key trust root despite containing no secret. Restrict who may change it through the owner-controlled GitOps/RBAC process. Each accepted slot earns only its fixed weight: Cloudflare 0.20, NGINX 0.20, and DFIR signer 0.10; Ambient HBONE and Go runtime slots remain zero until their own collectors exist. The trust file expires the report after one hour and pins its raw hash, deployment identity and expected subjects. Invalidate/update trust when starting a rollout, then issue a fresh report after the new image/template is verified; the metric is the latest pinned measurement, not a live Kubernetes query.

Probe chỉ PASS khi TLS 1.3 thương lượng nhóm `X25519MLKEM768` và tùy chọn classical-only `X25519` bị từ chối. Sau khi kiểm tra, xóa Secret và xử lý file khóa theo quy trình của máy; không coi xóa file trên SSD là xóa an toàn chắc chắn.

## Tunnel Cloudflare tùy chọn

Overlay mặc định không public frontend. Chỉ dùng tunnel nếu đã tạo remotely-managed tunnel, route hostname tới `http://frontend.boutique.svc.cluster.local:80`, và gắn Cloudflare Access application/policy để xác thực người dùng trước khi route hoạt động. Không bật route công khai không có Access.

`cloudflared` dùng QUIC và `--post-quantum`; connector không được phép fallback sang key agreement cổ điển. Policy chỉ cho DNS và UDP/7844 tới IP tunnel endpoint toàn cầu của Cloudflare, đồng thời chỉ cho connector vào frontend TCP/8080. Không mở ingress từ Internet vào cluster. Địa chỉ egress được pin từ [tài liệu firewall Cloudflare](https://developers.cloudflare.com/tunnel/configuration/) và phải được đối chiếu khi cập nhật.

Tạo Secret từ file token được bảo vệ bên ngoài repo, rồi deploy overlay opt-in:

```powershell
$tunnelTokenPath = Read-Host 'Path to the protected Cloudflare tunnel token file'
kubectl --context=$context -n boutique create secret generic cloudflare-tunnel-token `
  --from-file="token=$tunnelTokenPath" --dry-run=client -o yaml |
  kubectl --context=$context apply -f -
if ($LASTEXITCODE -ne 0) { throw 'Could not create the Cloudflare tunnel Secret.' }
kubectl --context=$context apply -k kustomize/overlays/onprem-cloudflare
if ($LASTEXITCODE -ne 0) { throw 'Could not apply the optional Cloudflare Tunnel overlay.' }
kubectl --context=$context -n boutique rollout status deployment/cloudflared --timeout=3m
```

Kiểm tra tunnel connection và PQ mode trong Cloudflare dashboard trước khi chia sẻ hostname. Tunneling này chỉ xác nhận hop `cloudflared`–Cloudflare; nó không chứng minh PQC cho hop browser–Cloudflare hay connector–origin. AWS overlay chưa triển khai connector và không mở worker egress 7844.
