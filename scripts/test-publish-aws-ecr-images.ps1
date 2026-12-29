$ErrorActionPreference = 'Stop'
$publisher = Join-Path $PSScriptRoot 'publish-aws-ecr-images.ps1'
$output = & $publisher -SelfTest
if (($output | Out-String) -notmatch 'AWS ECR scan gate self-tests passed\.') {
    throw 'AWS ECR publisher self-tests failed.'
}
$regionRejected = $false
try { & $publisher -Region '' -ExpectedAccountId '310649434686' | Out-Null } catch {
    $regionRejected = $_.Exception.Message -match 'Region is required'
}
if (!$regionRejected) { throw 'ECR publisher must reject an absent Region before contacting AWS.' }
$publisherSource = Get-Content -LiteralPath $publisher -Raw
if (!$publisherSource.Contains('function Assert-QsCleanSourceWorkingTree([string]$RepositoryRoot)') -or
    !$publisherSource.Contains('status --porcelain=v1 --untracked-files=all') -or
    !$publisherSource.Contains('AWS ECR publish requires a clean source working tree; no release images were built.') -or
    !$publisherSource.Contains('if ($Publish) { Assert-QsCleanSourceWorkingTree -RepositoryRoot $repoRoot }') -or
    !$publisherSource.Contains('sourceTreeClean = [bool]$Publish')) {
    throw 'AWS ECR publish must reject dirty source trees before building and record the source-tree cleanliness in the release report.'
}
$cleanSourceGateIndex = $publisherSource.IndexOf('if ($Publish) { Assert-QsCleanSourceWorkingTree -RepositoryRoot $repoRoot }')
$terraformStateReadIndex = $publisherSource.IndexOf('$microservicesJson = & terraform')
$awsIdentityReadIndex = $publisherSource.IndexOf('$caller = (& aws sts get-caller-identity')
if ($cleanSourceGateIndex -lt 0 -or $terraformStateReadIndex -le $cleanSourceGateIndex -or
    $awsIdentityReadIndex -le $cleanSourceGateIndex) {
    throw 'Dirty source must be rejected before reading AWS/Terraform state for a publish.'
}
$runtimeAlpineDockerfiles = @(
    '..\src\currencyservice\Dockerfile',
    '..\src\grafana\Dockerfile',
    '..\src\paymentservice\Dockerfile',
    '..\src\redis\Dockerfile',
    '..\src\emailservice\Dockerfile',
    '..\src\recommendationservice\Dockerfile',
    '..\src\loadgenerator\Dockerfile',
    '..\src\adservice\Dockerfile',
    '..\kustomize\components\pqc-nginx\Dockerfile'
)
foreach ($dockerfile in $runtimeAlpineDockerfiles) {
    $dockerfilePath = Join-Path $PSScriptRoot $dockerfile
    $dockerfileText = Get-Content -LiteralPath $dockerfilePath -Raw
    if ($dockerfileText -notmatch '(?m)^RUN apk upgrade --no-cache(?:\s|$)') {
        throw "Runtime Alpine image must upgrade signed OS packages before release: $dockerfilePath"
    }
    if ($dockerfilePath -match 'src\\(emailservice|recommendationservice|loadgenerator)\\Dockerfile' -and
        $dockerfileText -notmatch '(?ms)^FROM .* AS base\s+\s*RUN apk upgrade --no-cache(?:\s|$)') {
        throw "Runtime Alpine package upgrade must be inherited from the base stage: $dockerfilePath"
    }
}
$skaffoldSource = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\skaffold.yaml') -Raw
if ([regex]::Matches($skaffoldSource, 'platforms:\s*\["linux/amd64"\]').Count -ne 2 -or
    $skaffoldSource.Contains('linux/arm64')) {
    throw 'The AWS publisher must build only linux/amd64 images for the configured t3a EKS worker nodes.'
}
$kyvernoApplicationPath = Join-Path $PSScriptRoot '..\argocd\apps\kyverno.yaml'
$kyvernoApplicationSource = Get-Content -LiteralPath $kyvernoApplicationPath -Raw
foreach ($setting in @{
    'crds.migration.enabled=false' = '(?ms)^        crds:\s*(?:\r?\n          #.*)*\r?\n          migration:\s*\r?\n            enabled:\s*false\s*$'
    'backgroundController.enabled=false' = '(?ms)^        backgroundController:\s*\r?\n          enabled:\s*false\s*$'
    'cleanupController.enabled=false' = '(?ms)^        cleanupController:\s*\r?\n          enabled:\s*false\s*$'
}.GetEnumerator()) {
    if (!$publisherSource.Contains("--set $($setting.Key)") -or $kyvernoApplicationSource -notmatch $setting.Value) {
        throw "Kyverno chart scan and Argo CD deployment must both apply $($setting.Key)."
    }
}
$trivyScanStart = $publisherSource.IndexOf('function Invoke-QsTrivyConfigScan')
$trivyScanEnd = $publisherSource.IndexOf('function Set-QsRegistryAuthConfig', $trivyScanStart)
if ($trivyScanStart -lt 0 -or $trivyScanEnd -le $trivyScanStart) {
    throw 'Trivy scan wrapper could not be located for stderr handling checks.'
}
$trivyScanFunction = $publisherSource.Substring($trivyScanStart, $trivyScanEnd - $trivyScanStart)
if (!$trivyScanFunction.Contains("`$ErrorActionPreference = 'Continue'") -or
    !$trivyScanFunction.Contains('$activeErrorPreference') -or
    !$trivyScanFunction.Contains('$LASTEXITCODE') -or
    !$trivyScanFunction.Contains('$ErrorActionPreference = $activeErrorPreference')) {
    throw 'Trivy scan wrapper must capture native stderr without treating it as a terminating PowerShell error and must restore error preference.'
}
$trivyVersionCommandIndex = $publisherSource.IndexOf('$trivyVersionOutput = & docker run')
$trivyVersionCheckStart = $publisherSource.LastIndexOf('$activeErrorPreference = $ErrorActionPreference', $trivyVersionCommandIndex)
$trivyVersionCheckEnd = $publisherSource.IndexOf('$buildxVersion =', $trivyVersionCheckStart)
if ($trivyVersionCheckStart -lt 0 -or $trivyVersionCheckEnd -le $trivyVersionCheckStart) {
    throw 'Trivy Docker preflight could not be located for daemon error handling checks.'
}
$trivyVersionCheck = $publisherSource.Substring($trivyVersionCheckStart, $trivyVersionCheckEnd - $trivyVersionCheckStart)
if (!$trivyVersionCheck.Contains("`$ErrorActionPreference = 'Continue'") -or
    !$trivyVersionCheck.Contains('$LASTEXITCODE') -or
    !$trivyVersionCheck.Contains('$ErrorActionPreference = $activeErrorPreference')) {
    throw 'Trivy Docker preflight must capture daemon errors and restore error preference before throwing a clear message.'
}
if (!$publisherSource.Contains('function Invoke-QsCosignVerify([string[]]$Arguments, [string]$DockerConfig)') -or
    !$publisherSource.Contains("`$argocdVersion = 'v3.6.7'") -or
    !$publisherSource.Contains('image-reuse\.yaml@refs/tags/v3\.6\.7') -or
    !$publisherSource.Contains('function ConvertFrom-QsCosignVerification([object[]]$Output, [string]$SourceImage)') -or
    !$publisherSource.Contains('ConvertFrom-QsCosignVerification -Output $argocdVerification -SourceImage $argocdSourceImage') -or
    !$publisherSource.Contains('$env:DOCKER_CONFIG = $DockerConfig') -or
    !$publisherSource.Contains('Invoke-QsCosignVerify -DockerConfig $previousDockerConfig -Arguments @(') -or
    !$publisherSource.Contains('$ErrorActionPreference = ''Continue''') -or
    !$publisherSource.Contains('$env:DOCKER_CONFIG = $activeDockerConfig')) {
    throw 'Cosign source signature checks must use the original Docker configuration and restore the temporary ECR auth configuration afterward.'
}
if (!$publisherSource.Contains('function Test-QsKyvernoTrivyConfigGate([string]$JsonOutput)') -or
    !$publisherSource.Contains("`$_.AVDID -eq 'AVD-KSV-0114'") -or
    !$publisherSource.Contains("ClusterRole ''kyverno:admission-controller:core'' should not have access to resources") -or
    !$publisherSource.Contains("'--format', 'json'")) {
    throw 'The Kyverno chart gate must parse JSON and scope its documented exception to the exact upstream webhook RBAC finding.'
}
if (!$publisherSource.Contains('release-publish\.yaml@refs/tags/$kyvernoVersion$') -or
    !$publisherSource.Contains("'--certificate-github-workflow-repository', 'kyverno/kyverno'")) {
    throw 'Kyverno image verification must match the observed release-publish workflow identity and repository.'
}
$disabledKyvernoControllerFlags = @(
    '--set crds.migration.enabled=false',
    '--set backgroundController.enabled=false',
    '--set cleanupController.enabled=false'
)
foreach ($flag in $disabledKyvernoControllerFlags) {
    if ([regex]::Matches($publisherSource, [regex]::Escape($flag)).Count -lt 2) {
        throw "Both publisher modes must render the Kyverno chart with $flag."
    }
}
if (!$publisherSource.Contains('function Invoke-QsAwsCli([string[]]$Arguments)') -or
    !$publisherSource.Contains('function Invoke-QsHelm([string[]]$Arguments)') -or
    !$publisherSource.Contains("`$ErrorActionPreference = 'Continue'") -or
    !$publisherSource.Contains('Get-QsVerifiedEcrChart -ChartPackage $chartPackage') -or
    !$publisherSource.Contains('Invoke-QsAwsCli -Arguments @(') -or
    !$publisherSource.Contains('$existingChartResult.ExitCode') -or
    !$publisherSource.Contains('$existingChartResult.Output') -or
    !$publisherSource.Contains('$existingVersionResult = Invoke-QsAwsCli -Arguments @(') -or
    !$publisherSource.Contains('$existingVersionResult.ExitCode') -or
    !$publisherSource.Contains('$existingVersionResult.Output') -or
    !$publisherSource.Contains('$scanResult = Invoke-QsAwsCli -Arguments @(') -or
    !$publisherSource.Contains('$scanResult.ExitCode') -or
    !$publisherSource.Contains('$scanResult.Output') -or
    !$publisherSource.Contains("'--query'") -or
    !$publisherSource.Contains('findings[].{name:name,severity:severity}')) {
    throw 'Expected ECR image-not-found responses must preserve AWS CLI output and exit code under PowerShell Stop mode.'
}
$awsCliStart = $publisherSource.IndexOf('function Invoke-QsAwsCli([string[]]$Arguments)')
$awsCliEnd = $publisherSource.IndexOf('function Invoke-QsHelm', $awsCliStart)
if ($awsCliStart -lt 0 -or $awsCliEnd -le $awsCliStart) {
    throw 'AWS CLI wrapper could not be located for Unicode output encoding checks.'
}
$awsCliFunction = $publisherSource.Substring($awsCliStart, $awsCliEnd - $awsCliStart)
if (!$awsCliFunction.Contains("`$env:AWS_CLI_OUTPUT_ENCODING = 'UTF-8'") -or
    !$awsCliFunction.Contains('$activeAwsCliOutputEncoding') -or
    !$awsCliFunction.Contains("Remove-Item Env:AWS_CLI_OUTPUT_ENCODING")) {
    throw 'AWS CLI output must use UTF-8 for Unicode ECR findings and restore the previous environment setting.'
}
$argocdDockerfilePath = Join-Path $PSScriptRoot '..\src\argocd\Dockerfile'
$argocdDockerfileText = Get-Content -LiteralPath $argocdDockerfilePath -Raw
if (!$publisherSource.Contains("`$argocdExpectedSignedDigest = 'sha256:a7a33ec4006a976e962585ba7333777e5c065ba92e7860b4d5f8a91f6e826910'") -or
    !$argocdDockerfileText.Contains('FROM quay.io/argoproj/argocd:v3.6.7@sha256:a7a33ec4006a976e962585ba7333777e5c065ba92e7860b4d5f8a91f6e826910') -or
    !$argocdDockerfileText.Contains('apt-get upgrade -y --no-install-recommends') -or
    !$argocdDockerfileText.Contains('USER 999:999')) {
    throw 'Argo CD must derive from its pinned Cosign-verified source digest, update OS packages, and retain its non-root runtime UID.'
}
if (!$publisherSource.Contains('function Get-QsVerifiedEcrChart(') -or
    !$publisherSource.Contains('$attempt -le 4') -or
    !$publisherSource.Contains('$actualSha256 -eq $ExpectedSha256') -or
    !$publisherSource.Contains('Get-QsVerifiedEcrChart -ChartPackage $chartPackage')) {
    throw 'Kyverno ECR chart pulls must retry transient transport failures while keeping the pinned SHA-256 check mandatory.'
}
if (!$publisherSource.Contains('function Invoke-QsDocker([string[]]$Arguments)') -or
    !$publisherSource.Contains('$output = & docker @Arguments 2>&1') -or
    !$publisherSource.Contains('$exitCode = $LASTEXITCODE') -or
    !$publisherSource.Contains('$ErrorActionPreference = $activeErrorPreference')) {
    throw 'Docker stderr must be captured under PowerShell 5.1 while the native exit code remains authoritative.'
}
if (!$publisherSource.Contains("'ecr', 'batch-get-image'") -or
    !$publisherSource.Contains('$_.platform.os -eq ''linux'' -and $_.platform.architecture -eq ''amd64''') -or
    !$publisherSource.Contains('scanDigests = [ordered]@{}')) {
    throw 'ECR image indexes must be gated using the exact linux/amd64 child manifest while preserving the deployment index digest.'
}
if (!$publisherSource.Contains("'redis', 'grafana', 'emailservice'") -or
    !(Test-Path -LiteralPath (Join-Path $PSScriptRoot '..\src\redis\Dockerfile')) -or
    !(Test-Path -LiteralPath (Join-Path $PSScriptRoot '..\src\grafana\Dockerfile')) -or
    !(Test-Path -LiteralPath (Join-Path $PSScriptRoot '..\src\prometheus\Dockerfile')) -or
    !(Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\src\prometheus\Dockerfile') -Raw).Contains('distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5') -or
    !$publisherSource.Contains("'buildx', 'build', '--platform', 'linux/amd64', '--provenance=false'") -or
    !(Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\kustomize\security\monitoring\prometheus.yaml') -Raw).Contains('fsGroup: 65534') -or
    !$publisherSource.Contains('cloudflare/cloudflared:2026.12.2@sha256:1984c699f48667554b8249e4f4953bf3d217ec20a9f6974a3770fb79712087e4') -or
    !$publisherSource.Contains("findings:imageScanFindings.findings[].{name:name,severity:severity}")) {
    throw 'The Prometheus derivative must use pinned distroless with a scannable single-platform manifest and shared-volume group.'
}
$grafanaDockerfile = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\src\grafana\Dockerfile') -Raw
if ($publisherSource.Contains('$grafanaSourceImage = $monitoringSourceImages.grafana') -or
    $publisherSource.Contains('Could not push the pinned Grafana image to ECR.') -or
    !$grafanaDockerfile.Contains('grafana/grafana:13.4.0@sha256:0dcf4655bb133fe9f477dadc16c89b28d3da234b4598221ea693c391ac0d68b2') -or
    !$grafanaDockerfile.Contains('RUN apk upgrade --no-cache')) {
    throw 'Grafana must be built and pushed exactly once from the pinned hardened Dockerfile.'
}
$cartserviceDockerfile = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\src\cartservice\src\Dockerfile') -Raw
if (!$cartserviceDockerfile.Contains('sdk:10.0.405-noble@sha256:75e4e163eab3277548a21815b44d3ac4aef3ecfd86150ab7543ba9074555dc2e') -or
    !$cartserviceDockerfile.Contains('runtime-deps:10.0.16-noble@sha256:14ef568e29509363c849d0817d7cce71220d0c8b14d30911546320c956c09329') -or
    !$cartserviceDockerfile.Contains('USER 1000')) {
    throw 'Cartservice must use the pinned .NET runtime base with the Ubuntu CVE fix and run as a non-root user.'
}
$orchestratorDockerfile = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\src\ai-agent-orchestrator\Dockerfile') -Raw
if (!$orchestratorDockerfile.Contains('python:3.14.11-slim-trixie@sha256:f184ac0582d6fbb935f7398493e0e2dc0a378afb0ee0ce9fe9cf42529e419f76')) {
    throw 'The AI agent orchestrator must use the pinned Python 3.14 build image.'
}
if (!$orchestratorDockerfile.Contains('cgr.dev/chainguard/glibc-dynamic:latest@sha256:8d154854285799e1f29d173513103a977f92d5445dd67477cda6d81c63f6042d') -or
    !$orchestratorDockerfile.Contains('libsqlite3.so.0') -or
    !$orchestratorDockerfile.Contains('libstdc++.so.6') -or
    !$orchestratorDockerfile.Contains('rm -f /usr/local/lib/python3.14/lib-dynload/_uuid*.so') -or
    !$orchestratorDockerfile.Contains('rm -rf /usr/local/lib/python3.14/ensurepip/_bundled') -or
    !$orchestratorDockerfile.Contains('/usr/local/lib/python3.14/site-packages/pip') -or
    !$orchestratorDockerfile.Contains('LD_LIBRARY_PATH=/usr/local/lib/python-shared') -or
    !$orchestratorDockerfile.Contains('COPY --from=build /usr/local/ /usr/local/') -or
    !$orchestratorDockerfile.Contains('ENTRYPOINT ["/usr/local/bin/python3.14"]')) {
    throw 'The AI agent orchestrator must use the pinned minimal glibc Python 3.14 runtime without bundled Python installation tools.'
}
$securityOpsManifest = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\kustomize\overlays\security-ops\security-ops.yaml') -Raw
if ($securityOpsManifest.Contains('/bin/sh') -or
    !$securityOpsManifest.Contains('qshield.serve_api') -or
    !$securityOpsManifest.Contains('/usr/local/bin/python3.14')) {
    throw 'Security operations workloads must start Python directly on the distroless runtime.'
}
if (!$publisherSource.Contains('DOCKER_CONFIG') -or
    !$publisherSource.Contains('HELM_REGISTRY_CONFIG') -or
    !$publisherSource.Contains('[IO.Path]::GetTempPath()') -or
    !$publisherSource.Contains('[IO.File]::SetUnixFileMode($authConfigRoot, $ownerOnly)') -or
    !$publisherSource.Contains('$authDirectoryAcl.SetAccessRuleProtection($true, $false)') -or
    !$publisherSource.Contains('[Security.Principal.WindowsIdentity]::GetCurrent().User') -or
    !$publisherSource.Contains("@('auths', 'credsStore', 'credHelpers')") -or
    !$publisherSource.Contains("@('contexts', 'buildx')") -or
    !$publisherSource.Contains('Remove-Item -LiteralPath $resolvedAuthConfigRoot -Recurse -Force') -or
    !$publisherSource.Contains('[IO.Path]::GetDirectoryName($resolvedAuthConfigRoot)') -or
    !$publisherSource.Contains('[IO.FileAttributes]::ReparsePoint') -or
    !$publisherSource.Contains('docker buildx imagetools inspect --raw $argocdSourceDigestImage') -or
    !$publisherSource.Contains('docker buildx version')) {
    throw 'ECR publisher must keep Docker and Helm registry login state in a removed temporary configuration root.'
}
if (!$publisherSource.Contains('pqc-nginx') -or
    !$publisherSource.Contains('kustomize\components\pqc-nginx') -or
    !$publisherSource.Contains('qshield-pqc-nginx')) {
    throw 'ECR publisher must build and publish the repository PQC NGINX gateway as a scanned immutable image.'
}
if (!$publisherSource.Contains("`$skaffoldArgs = @('build', '--push', '--cache-artifacts=false'")) {
    throw 'ECR publisher must force Skaffold to rebuild source images instead of tagging cached artifacts.'
}
if (!$publisherSource.Contains('function Set-QsRegistryAuthConfig') -or
    !$publisherSource.Contains('Set-QsRegistryAuthConfig -Path (Join-Path $dockerConfigDirectory ''config.json'')') -or
    !$publisherSource.Contains('Set-QsRegistryAuthConfig -Path $helmRegistryConfig') -or
    $publisherSource.Contains('helm registry login $registry') -or
    $publisherSource.Contains('docker login --username AWS --password-stdin $registry')) {
    throw 'ECR registry credentials must use the protected temporary config files without the Windows credential helper.'
}
$chartTemplate = $publisherSource.IndexOf('helm template kyverno $chartPackage --namespace kyverno --include-crds')
$chartScan = $publisherSource.IndexOf('Invoke-QsTrivyConfigScan -ManifestPath $chartRenderedManifest')
$chartPush = $publisherSource.IndexOf("Invoke-QsHelm -Arguments @('push', `$chartPackage")
$argocdPush = $publisherSource.IndexOf("`$argocdBuild = Invoke-QsDocker -Arguments @(")
if (!$publisherSource.Contains("`$trivyVersion = '0.61.1'") -or
    !$publisherSource.Contains("`$trivyImage = 'ghcr.io/aquasecurity/trivy:0.61.1@sha256:70d578bceabb5afe0412b794ab857c4c69f2d176a5d86b98828f5ac52a352e74'") -or
    !$publisherSource.Contains("`$requiredCommands = @('terraform', 'aws', 'docker', 'cosign', 'helm')") -or
    !$publisherSource.Contains("if (`$Publish) { `$requiredCommands += @('skaffold', 'git') }") -or
    !$publisherSource.Contains("`$trivyVersionOutput = & docker run --rm `$trivyImage --version 2>&1") -or
    !$publisherSource.Contains("'config', '--skip-check-update', '--severity', 'HIGH,CRITICAL', '--exit-code', '1'") -or
    !$publisherSource.Contains('target=/work,readonly') -or
    !$publisherSource.Contains('(?m)^Version:\s*$([regex]::Escape($trivyVersion))\s*$') -or
    !$publisherSource.Contains("`$argocdPush = Invoke-QsDocker -Arguments @('push', `$argocdReleaseImage)") -or
    $chartTemplate -lt 0 -or $chartScan -lt $chartTemplate -or $chartPush -lt $chartScan -or $argocdPush -lt $chartScan) {
    throw 'The pinned Kyverno Helm chart must render and pass the pinned Trivy HIGH/CRITICAL config scan before ECR push.'
}
$kyvernoGuide = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\docs\guides\03-aws-terraform-deploy-guide.md') -Raw
if ($kyvernoGuide -notmatch 'AVD-KSV-0114' -or $kyvernoGuide -notmatch 'kyverno:admission-controller:core') {
    throw 'The narrowly scoped Kyverno webhook RBAC exception must be documented in the AWS deployment guide.'
}
$temporaryConfigSetup = $publisherSource.IndexOf('New-Item -ItemType Directory -Path $authConfigRoot')
$temporaryConfigTry = $publisherSource.LastIndexOf('try {', $temporaryConfigSetup)
$dockerAuthWrite = $publisherSource.IndexOf('Set-QsRegistryAuthConfig -Path (Join-Path $dockerConfigDirectory ''config.json'')')
$helmAuthWrite = $publisherSource.IndexOf('Set-QsRegistryAuthConfig -Path $helmRegistryConfig')
$authCleanup = $publisherSource.LastIndexOf('} finally {')
$cleanupPathGuard = $publisherSource.IndexOf('[string]::Equals([IO.Path]::GetDirectoryName($resolvedAuthConfigRoot), $temporaryDirectory')
$cleanupDelete = $publisherSource.IndexOf('Remove-Item -LiteralPath $resolvedAuthConfigRoot -Recurse -Force')
if ($temporaryConfigSetup -lt 0 -or $temporaryConfigTry -lt 0 -or $temporaryConfigTry -ge $temporaryConfigSetup -or
    $dockerAuthWrite -lt $temporaryConfigSetup -or $helmAuthWrite -lt $dockerAuthWrite -or
    $authCleanup -lt $helmAuthWrite -or
    $cleanupPathGuard -lt $authCleanup -or $cleanupDelete -lt $cleanupPathGuard) {
    throw 'ECR publisher must scope direct Docker and Helm auth files to the temporary config and guard cleanup in the enclosing finally block.'
}
Write-Output 'AWS ECR publisher fixture tests passed.'
