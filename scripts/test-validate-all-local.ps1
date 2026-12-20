$ErrorActionPreference = 'Stop'
$output = & (Join-Path $PSScriptRoot 'validate-all-local.ps1') -SelfTest
if (($output | Out-String) -notmatch 'Validator result self-tests passed\.') {
    throw 'Local validator self-test failed.'
}
$validator = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'validate-all-local.ps1') -Raw
$yamlLintConfig = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\.yamllint') -Raw
foreach ($rule in @('extends: relaxed', 'indentation:', 'key-duplicates: enable', 'new-line-at-end-of-file: enable', 'trailing-spaces: enable')) {
    if (!$yamlLintConfig.Contains($rule)) {
        throw "YAML lint configuration omits required rule: $rule"
    }
}
foreach ($workflow in @(
    '.github/workflows/ci-pr.yaml',
    '.github/workflows/ci-main.yaml',
    '.github/workflows/helm-chart-ci.yaml',
    '.github/workflows/kubevious-manifests-ci.yaml',
    '.github/workflows/kustomize-build-ci.yaml',
    '.github/workflows/quantumshield-ci.yaml',
    '.github/workflows/quantumshield-cni-ci.yaml',
    '.github/workflows/dast-pqc-verify.yaml',
    '.github/workflows/quantumshield-aws-foundation-audit.yaml',
    '.github/workflows/terraform-validate-ci.yaml'
)) {
    if ($validator -notmatch [regex]::Escape("'$workflow'")) {
        throw "Local workflow lint omits required workflow: $workflow"
    }
}
if ($validator -notmatch "test-local-cni-enforcement\.ps1'\),'-SelfTest'") {
    throw 'Local validator omits the CNI probe address self-test.'
}
if (!$validator.Contains("Invoke-LocalCheck 'AWS deployment renderer fixtures' 'powershell.exe' @('-NoProfile','-File',(Join-Path `$root 'scripts/test-render-aws-deployment.ps1'))")) {
    throw 'Local validator omits the offline AWS deployment renderer success and cleanup fixtures.'
}
if (!$validator.Contains("Invoke-LocalCheck 'PVC state-volume quarantine guard fixtures' 'powershell.exe' @('-NoProfile','-File',(Join-Path `$root 'scripts/test-state-volume-guard.ps1'))")) {
    throw 'Local validator omits the fail-closed guard fixture for the orchestrator PVC restart acceptance.'
}
if (!$validator.Contains("Invoke-LocalCheck 'Authenticated MCP runtime probe fixtures' 'powershell.exe' @('-NoProfile','-File',(Join-Path `$root 'scripts/test-probe-mcp-runtime.ps1'))")) {
    throw 'Local validator omits the authenticated MCP runtime probe safety fixtures.'
}
if (!$validator.Contains("Invoke-LocalCheck 'Authenticated forensic receipt verification fixtures' 'powershell.exe' @('-NoProfile','-File',(Join-Path `$root 'scripts/test-probe-mcp-evidence-verification.ps1'))")) {
    throw 'Local validator omits the read-only authenticated forensic receipt verification fixtures.'
}
if (!$validator.Contains("Invoke-LocalCheck 'Cloudflare strict-PQ runtime probe fixtures' 'powershell.exe' @('-NoProfile','-File',(Join-Path `$root 'scripts/test-probe-cloudflare-pqc.ps1'))")) {
    throw 'Local validator omits the fail-closed Cloudflare strict-PQ runtime probe fixtures.'
}
if (!$validator.Contains("Invoke-LocalCheck 'Disposable authenticated forensics MCP capture fixtures' 'powershell.exe' @('-NoProfile','-File',(Join-Path `$root 'scripts/test-probe-mcp-forensics-capture.ps1'))")) {
    throw 'Local validator omits the disposable authenticated forensics MCP capture fixtures.'
}
if (!$validator.Contains("Invoke-LocalCheck 'Disposable authenticated containment MCP guard fixtures' 'powershell.exe' @('-NoProfile','-File',(Join-Path `$root 'scripts/test-probe-mcp-containment-guard.ps1'))")) {
    throw 'Local validator omits the disposable authenticated containment MCP guard fixtures.'
}
$quantumShieldWorkflow = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\.github\workflows\quantumshield-ci.yaml') -Raw
if (!$quantumShieldWorkflow.Contains('uv run --project src/ai-agent-orchestrator --locked --extra dev python kustomize/overlays/onprem/test_overlay.py')) {
    throw 'QuantumShield CI omits the on-prem image builder overlay contract test.'
}
if (!$validator.Contains('function Get-QsGitBashExecutable') -or
    !$validator.Contains("Invoke-LocalCheck 'AWS FinOps shell syntax' `$gitBash @('-n','scripts/lib/aws-finops.sh','scripts/aws-start.sh','scripts/aws-stop.sh')")) {
    throw 'Local validator must use Git Bash for syntax checks instead of a Windows WSL bash shim.'
}
if ($validator -notmatch "Invoke-LocalCheck 'Semgrep crypto rule fixtures' 'semgrep' @\(\s*'--metrics=off','--test','--config','security/semgrep/weak-crypto\.yaml','security/semgrep/tests'\s*\)") {
    throw 'Local validator omits offline Semgrep crypto rule fixtures.'
}
if ($validator -notmatch "Invoke-LocalCheck 'Falco rule validation' 'falco' @\('--validate','kustomize/security/falco/rules\.yaml'\)") {
    throw 'Local validator omits Falco rule syntax validation.'
}
if ($validator -notmatch "Invoke-LocalCheck 'Semgrep crypto source scan' 'semgrep' @\(\s*'scan','--metrics=off','--error','--strict','--config','security/semgrep/weak-crypto\.yaml','src'\s*\)") {
    throw 'Local validator omits the strict offline Semgrep scan of source code.'
}
if ($validator -notmatch "Invoke-QsPinnedTrivyCheck 'Trivy source dependency scan \(cached database only\)' @\(\s*'fs','--offline-scan','--skip-db-update','--skip-java-db-update','--scanners','vuln','--severity','HIGH,CRITICAL','--exit-code','1','src'\s*\)") {
    throw 'Local validator must run the pinned HIGH/CRITICAL source scan without network or database updates.'
}
if ($validator -notmatch "Invoke-QsPinnedTrivyCheck 'Trivy Terraform config scan \(cached checks only\)' @\(\s*'config','--skip-check-update','--severity','HIGH,CRITICAL','--exit-code','1','terraform/aws'\s*\)") {
    throw 'Local validator must scan Terraform configuration without downloading Trivy checks.'
}
$pinnedTrivy = [regex]::Match($validator, '(?s)function Invoke-QsPinnedTrivyCheck.*?(?=^function Invoke-QsTerraformCachedChecks)', 'Multiline').Value
if (!$pinnedTrivy.Contains('--version') -or !$pinnedTrivy.Contains('0\.61\.1') -or
    !$pinnedTrivy.Contains('Invoke-LocalCheck $Name ''trivy'' $Arguments')) {
    throw 'Local Trivy scans must use version 0.61.1 to match the pinned CI scanner.'
}
$renderedTrivy = [regex]::Match($validator, '(?s)function Invoke-QsRenderedKustomizeConfigScans.*?(?=^if \(\$SelfTest\))', 'Multiline').Value
if ($validator -notmatch '(?m)^\s+Invoke-QsRenderedKustomizeConfigScans\s*$') {
    throw 'Local validator never invokes the rendered Kubernetes Trivy gate.'
}
if (!$renderedTrivy.Contains("'config','--skip-check-update','--severity','HIGH,CRITICAL','--exit-code','1'")) {
    throw 'Rendered Kubernetes scan must use cached Trivy checks and the CI severity threshold.'
}
if ($renderedTrivy.Contains('kubectl apply') -or $renderedTrivy.Contains('kubectl delete') -or
    !$renderedTrivy.Contains('Remove-Item -LiteralPath $renderRoot -Recurse -Force -ErrorAction Stop') -or
    !$renderedTrivy.Contains('Trivy rendered Kustomize temporary files cleanup')) {
    throw 'Rendered Kubernetes scan must remain render-only and clean only its temporary directory.'
}
foreach ($overlay in @(
    'kustomize/overlays/onprem', 'kustomize/overlays/pqc-nginx', 'kustomize/overlays/ambient-pqc-nginx',
    'kustomize/overlays/onprem-cloudflare', 'kustomize/overlays/onprem-minio', 'kustomize',
    'kustomize/overlays/aws', 'kustomize/overlays/aws-cloudflare', 'kustomize/overlays/security-ops'
)) {
    if (!$renderedTrivy.Contains("Path = '$overlay'")) { throw "Rendered Trivy scan omits CI overlay: $overlay" }
}
if ($validator -notmatch "Invoke-LocalCheck 'Security-ops Kustomize render' 'kubectl' @\('kustomize','kustomize/overlays/security-ops'\)") {
    throw 'Local validator omits direct rendering of the separately deployed security-ops workloads.'
}
$kustomizeContracts = [regex]::Match($validator, '(?s)function Invoke-QsKustomizeContractTests.*?(?=^function )', 'Multiline').Value
if (!$kustomizeContracts -or !$validator.Contains('Invoke-QsKustomizeContractTests')) {
    throw 'Local validator omits the standalone offline Kustomize and overlay contract suite.'
}
foreach ($contract in @(
    'kustomize/test_quantumshield_render.py', 'kustomize/security/monitoring/test_monitoring.py',
    'kustomize/components/test_pqc_nginx.py', 'kustomize/components/test_minio_worm.py',
    'kustomize/components/test_aws_overlay.py', 'kustomize/components/test_ambient_pqc.py',
    'kustomize/overlays/onprem-cloudflare/test_cloudflared.py', 'kustomize/overlays/onprem/test_overlay.py',
    'kustomize/overlays/onprem/test_security_ops.py', 'kustomize/overlays/aws-cloudflare/test_aws_cloudflare_overlay.py'
)) {
    if (!$kustomizeContracts.Contains("Path = '$contract'")) {
        throw "Local Kustomize contract suite omits $contract."
    }
}
if (!$kustomizeContracts.Contains("Add-Result `"Kustomize contract `$(`$test.Name)`" 'BLOCKED' 'kubectl is not installed; contract test was not attempted.'") -or
    !$kustomizeContracts.Contains("Invoke-LocalCheck `"Kustomize contract `$(`$test.Name)`" 'python' @(`$test.Path)")) {
    throw 'Local Kustomize contract suite must execute Python contracts offline and classify missing kubectl as BLOCKED.'
}
if ($validator -notmatch "Invoke-LocalCheck 'Secret scan \(redacted\)' 'gitleaks' @\('dir','--redact','\.'\)") {
    throw 'Local validator must redact Gitleaks findings.'
}
if ($validator -notmatch "Invoke-LocalCheck 'QuantumShield Dockerfile lint' 'hadolint'") {
    throw 'Local validator omits Hadolint for QuantumShield-owned images.'
}
foreach ($dockerfile in @(
    'src/frontend/Dockerfile', 'src/checkoutservice/Dockerfile', 'src/productcatalogservice/Dockerfile',
    'src/shippingservice/Dockerfile', 'src/ai-agent-orchestrator/Dockerfile', 'kustomize/components/pqc-nginx/Dockerfile'
)) {
    if (!$validator.Contains($dockerfile)) { throw "Local validator omits Hadolint target: $dockerfile" }
}
if ($validator -notmatch "Invoke-LocalCheck 'On-prem Kustomize render' 'kubectl' @\('kustomize','kustomize/overlays/onprem'\)") {
    throw 'Local validator omits direct rendering of the primary on-prem deployment overlay.'
}
if ($validator -notmatch "Invoke-LocalCheck 'PQC NGINX Kustomize render' 'kubectl' @\('kustomize','kustomize/overlays/pqc-nginx'\)") {
    throw 'Local validator omits rendering of the strict PQC edge overlay.'
}
if ($validator -notmatch "Invoke-LocalCheck 'Ambient PQC Kustomize render' 'kubectl' @\('kustomize','kustomize/overlays/ambient-pqc-nginx'\)") {
    throw 'Local validator omits rendering of the Ambient PQC overlay.'
}
if ($validator -notmatch "Invoke-LocalCheck 'Online Boutique Helm chart render' 'helm' @\('template','quantumshield','helm-chart','--namespace','boutique','--set','networkPolicies\.create=true'\)") {
    throw 'Local validator omits an offline render of the Online Boutique Helm chart.'
}
if ($validator -notmatch "Invoke-LocalCheck 'Deployment YAML lint' 'yamllint' @\('-c','.yamllint','.github/workflows','argocd','helm-chart','istio-manifests','kubernetes-manifests','kustomize','release','terraform/aws','skaffold\.yaml','cloudbuild\.yaml','.pre-commit-config\.yaml'\)") {
    throw 'Local validator omits YAML lint for the deployment, chart, workflow and release configuration trees.'
}
if ($validator -notmatch "new-qshield-local-secrets\.ps1'\),'-SelfTest'") {
    throw 'Local validator omits the secret generator self-test.'
}
$secretGenerator = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'new-qshield-local-secrets.ps1') -Raw
$webhookPreflight = $secretGenerator.IndexOf('if ($PSBoundParameters.ContainsKey(''AlertWebhookUrl'')) { Assert-SecureApprovalWebhookUrl $AlertWebhookUrl }', [StringComparison]::Ordinal)
$secretDirectoryCreation = $secretGenerator.IndexOf('[QShieldPathIdentity]::CreateExclusive($target, $securityDescriptor)', [StringComparison]::Ordinal)
if ($webhookPreflight -lt 0 -or $secretDirectoryCreation -lt 0 -or $webhookPreflight -gt $secretDirectoryCreation) {
    throw 'Local secret generator must validate the optional webhook before creating its secret directory.'
}
foreach ($check in @(
    "test_cloudflared\.py",
    "test_aws_cloudflare_overlay\.py",
    "On-prem Cloudflare Kustomize render",
    "AWS Cloudflare Kustomize render",
    "test_minio_worm\.py",
    "On-prem MinIO Kustomize render"
)) {
    if ($validator -notmatch $check) {
        throw "Local validator omits a required Cloudflare contract or render check: $check"
    }
}
if ($validator -notmatch "Local orchestrator PVC restart persistence' 'BLOCKED'.*test-local-state-volume\.ps1") {
    throw 'Local validator must classify the live PVC restart acceptance as BLOCKED and name its manual command.'
}
if ($validator -notmatch "Local image builder fixtures'.*test-build-local-images\.ps1") {
    throw 'Local validator omits the offline image builder preflight and failure-path fixtures.'
}
if (!$validator.Contains("docker info --format '{{.ServerVersion}}'") -or
    !$validator.Contains("'(?i)access is denied|permission denied|E_ACCESSDENIED'") -or
    !$validator.Contains('Docker Engine denied access to this process')) {
    throw 'Local validator must distinguish Docker daemon permission errors from an unavailable daemon.'
}
$terraformCheck = [regex]::Match($validator, '(?s)function Invoke-QsTerraformCachedChecks.*?(?=^if \(\$SelfTest\))', 'Multiline').Value
if (!$terraformCheck.Contains('provider_installation {') -or
    !$terraformCheck.Contains('filesystem_mirror {') -or
    $terraformCheck.Contains('direct {') -or
    !$terraformCheck.Contains("Invoke-LocalCheck `"Terraform init `$RootName`" 'terraform' @('init','-backend=false','-get=false','-input=false','-lockfile=readonly') `$TfRoot") -or
    !$terraformCheck.Contains("`$env:CHECKPOINT_DISABLE = '1'") -or
    !$terraformCheck.Contains("@('test','-no-color')") -or
    $terraformCheck.IndexOf("@('init','-backend=false','-get=false','-input=false','-lockfile=readonly')") -gt $terraformCheck.IndexOf("@('validate','-no-color')") -or
    $terraformCheck.IndexOf("@('validate','-no-color')") -gt $terraformCheck.IndexOf("@('test','-no-color')") -or
    !$terraformCheck.Contains('registry.terraform.io/hashicorp/aws/$($versionMatch.Groups[''version''].Value)')) {
    throw 'Local Terraform checks must initialize offline with the exact cached AWS provider before validation/tests.'
}
if ($validator -notmatch 'The exact locked AWS provider is absent from the root-local cache; no init/download was attempted\.') {
    throw 'Local validator must report Terraform contract tests BLOCKED without the locked provider cache.'
}
if (!$validator.Contains('Invoke-LocalCheck "Terraform TFLint $rootName" ''tflint'' @(''--chdir'',$tfRoot,''--config'',(Join-Path $root ''terraform/aws/.tflint.hcl''))') -or
    $validator.Contains('tflint --init')) {
    throw 'Local validator must run TFLint with the pinned AWS ruleset config without initializing plugins.'
}
if ($validator -notmatch 'Failed to initialize plugins|plugin not found') {
    throw 'Local validator must classify a missing cached TFLint plugin as BLOCKED.'
}
if (!$validator.Contains("Invoke-LocalCheck 'AWS FinOps shell syntax' `$gitBash @('-n','scripts/lib/aws-finops.sh','scripts/aws-start.sh','scripts/aws-stop.sh')") -or
    !$validator.Contains("Add-Result 'AWS FinOps shell syntax' 'BLOCKED' 'Git Bash is not installed; no WSL or WindowsApps bash shim was used.'")) {
    throw 'Local validator must run AWS FinOps syntax via Git Bash or report that Git Bash is unavailable.'
}
$failureClassifier = [regex]::Match($validator, '(?s)function Get-QsCheckFailureStatus.*?\n}', 'Multiline').Value
if ($failureClassifier -notmatch 'couldn.t create signal pipe') {
    throw 'Local validator must classify Git for Windows signal-pipe startup failures as BLOCKED.'
}
if ($validator -notmatch "Invoke-LocalCheck 'AWS FinOps ShellCheck' 'shellcheck' @\('scripts/lib/aws-finops\.sh','scripts/aws-start\.sh','scripts/aws-stop\.sh'\)") {
    throw 'Local validator omits AWS FinOps ShellCheck validation.'
}
if (!$validator.Contains("Invoke-LocalCheck 'Security contract tests' 'python' @('-m','unittest','discover','-s','security/tests')") -or
    $validator.Contains("bash is unavailable; release-input boundary checks cannot run.")) {
    throw 'Python security contract tests must run independently of Bash availability.'
}
if (!$validator.Contains("Invoke-LocalCheck 'Cached-image orchestrator tests (supplemental)'") -or
    !$validator.Contains('scripts/test-orchestrator-cached-image.ps1') -or
    $validator -notmatch 'Cached image is unavailable') {
    throw 'The validator must report supplemental cached-image test coverage separately and classify an absent image as BLOCKED.'
}
foreach ($module in @('Frontend', 'Checkout service', 'Product catalog service', 'Shipping service')) {
    if (!$validator.Contains("Name = '$module'")) {
        throw "Local Go test inventory omits module: $module"
    }
}
if (!$validator.Contains('$env:GOTOOLCHAIN = ''local''') -or
    !$validator.Contains('$env:GOPROXY = ''off''') -or
    !$validator.Contains('$env:GOSUMDB = ''off''') -or
    !$validator.Contains("@('test','-mod=readonly','./...')") -or
    !$validator.Contains("@('vet','-mod=readonly','./...')") -or
    !$validator.Contains('Invoke-QsGoModuleChecks')) {
    throw 'Go tests and vet must disable downloads and keep go.mod/go.sum read-only.'
}
if (!$validator.Contains('function Resolve-QsGoExecutable') -or
    !$validator.Contains('toolchain@v0.0.1-go$required.windows-amd64') -or
    !$validator.Contains('Resolve-QsGoExecutable $modulePath')) {
    throw 'Offline Go validation must select a compatible toolchain from the local Go module cache when PATH is too old.'
}
Write-Output 'Local validator fixture tests passed.'
