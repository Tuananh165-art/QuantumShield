[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory)][string] $Profile,
    [Parameter(Mandatory)][string] $Region,
    [Parameter(Mandatory)][string] $ExpectedProjectId,
    [Parameter(Mandatory)][string] $Context,
    [Parameter(Mandatory)][string] $KubeconfigPath,
    [Parameter(Mandatory)][string] $ManifestPath,
    [Parameter(Mandatory)][string] $SignaturePath,
    [Parameter(Mandatory)][string] $SbomDirectoryPath,
    [Parameter(Mandatory)][string] $ExpectedKmsKeyArn,
    [switch] $Sync
)

$ErrorActionPreference = 'Stop'
if ($Region -cne 'ap-southeast-2' -or $ExpectedProjectId -cne '310649434686' -or
    $Context -cne 'quantumshield-eks-quantumshield') {
    throw 'Release promotion is pinned to the QuantumShield project, selected Region, and EKS context.'
}
if ($ExpectedKmsKeyArn -notmatch "^arn:aws:kms:$Region`:$ExpectedProjectId`:key/[0-9a-f-]+$") {
    throw 'Expected KMS key ARN does not match the selected project and Region.'
}
foreach ($path in @($ManifestPath, $SignaturePath, $KubeconfigPath)) {
    if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw "Required release input is missing: $([IO.Path]::GetFileName($path))" }
}
if (!(Test-Path -LiteralPath $SbomDirectoryPath -PathType Container)) { throw 'Signed release SBOM directory is missing.' }
$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$env:AWS_PROFILE = $Profile
$env:AWS_REGION = $Region
$env:AWS_DEFAULT_REGION = $Region
$env:KUBECONFIG = (Resolve-Path -LiteralPath $KubeconfigPath).Path

$identity = & aws sts get-caller-identity --profile $Profile --region $Region --output json
if ($LASTEXITCODE -ne 0) { throw 'AWS identity check failed; release was not promoted.' }
if (($identity | ConvertFrom-Json).Account -cne $ExpectedProjectId) { throw 'AWS identity belongs to a different project.' }

$untrustedManifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
if ($untrustedManifest.schema -cne 'quantumshield.release-attestation.v1' -or
    [string]$untrustedManifest.gitops_commit -notmatch '^[0-9a-f]{40}$') {
    throw 'Release manifest schema or GitOps commit is invalid.'
}
$expectedRevision = [string]$untrustedManifest.gitops_commit
$attestationArguments = @(
    'run', '--locked', '--project', (Join-Path $repoRoot 'src/ai-agent-orchestrator'),
    'python', '-m', 'qshield.release_attestation', 'verify',
    '--manifest', [IO.Path]::GetFullPath($ManifestPath),
    '--signature', [IO.Path]::GetFullPath($SignaturePath),
    '--sbom-dir', [IO.Path]::GetFullPath($SbomDirectoryPath),
    '--kms-verify',
    '--expected-key-arn', $ExpectedKmsKeyArn,
    '--expected-gitops-commit', $expectedRevision,
    '--expected-region', $Region,
    '--expected-project-id', $ExpectedProjectId
)
& uv @attestationArguments
if ($LASTEXITCODE -ne 0) { throw 'AWS KMS ML-DSA verification or signed release fields did not verify; Argo CD was not refreshed or synced.' }

$head = (& git -C $repoRoot rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $head -cne $expectedRevision) {
    throw "Local checkout HEAD does not match the signed GitOps commit $expectedRevision."
}
$gitStatus = & git -C $repoRoot status --porcelain --untracked-files=all
if ($LASTEXITCODE -ne 0) { throw 'Could not inspect Git working-tree status.' }
if (-not [string]::IsNullOrWhiteSpace(($gitStatus | Out-String))) {
    throw 'Promotion requires a clean working tree matching the signed GitOps commit.'
}

# Compare the local, committed AWS overlay to the signed release before making
# any Kubernetes request. A valid signature alone does not authorize a different image.
$rendered = & kubectl kustomize (Join-Path $repoRoot 'kustomize/overlays/aws')
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace(($rendered | Out-String))) {
    throw 'Could not render the AWS overlay for release digest verification.'
}
$signedImages = $untrustedManifest.images
$renderedEcr = @{}
$renderedImageCount = 0
foreach ($line in $rendered) {
    if ($line -notmatch '^\s*image:\s*(\S+)\s*$') { continue }
    $renderedImageCount++
    $reference = $Matches[1].Trim('"', "'")
    $imageMatch = [regex]::Match($reference, '^' + [regex]::Escape("$ExpectedProjectId.dkr.ecr.$Region.amazonaws.com/quantumshield/") + '(.+)@(sha256:[0-9a-f]{64})$')
    if (!$imageMatch.Success) { throw "Rendered AWS overlay contains an unpinned or unexpected image reference: $reference" }
    $imageName = $imageMatch.Groups[1].Value
    $imageDigest = $imageMatch.Groups[2].Value
    if (!$signedImages.PSObject.Properties[$imageName]) { throw "Rendered ECR image is absent from the signed release manifest: $imageName" }
    $signedDigest = [string]$signedImages.PSObject.Properties[$imageName].Value[0]
    if ($signedDigest -cne $imageDigest) { throw "Rendered image digest differs from signed release: $imageName" }
    $renderedEcr[$imageName] = $imageDigest
}
if ($renderedImageCount -eq 0 -or $renderedEcr.Count -eq 0) { throw 'Rendered AWS overlay contains no digest-pinned QuantumShield ECR images.' }
$expectedOverlayImages = @(
    'ai-agent-orchestrator', 'cartservice', 'checkoutservice', 'currencyservice',
    'emailservice', 'frontend', 'grafana', 'paymentservice', 'pqc-nginx',
    'productcatalogservice', 'prometheus', 'recommendationservice', 'redis', 'shippingservice'
)
$actualOverlayImages = @($renderedEcr.Keys | Sort-Object) -join ','
$expectedOverlayImageList = @($expectedOverlayImages | Sort-Object) -join ','
if ($actualOverlayImages -cne $expectedOverlayImageList) {
    throw 'Rendered AWS overlay image inventory does not match the expected 14 digest-pinned workload images.'
}

$kubectl = Get-Command kubectl -ErrorAction Stop
& $kubectl.Source config use-context $Context | Out-Null
if ($LASTEXITCODE -ne 0 -or (& $kubectl.Source config current-context) -cne $Context) {
    throw 'Could not select the expected EKS context.'
}
& $kubectl.Source -n argocd annotate application quantumshield-aws argocd.argoproj.io/refresh=hard --overwrite | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not refresh the Argo CD target revision.' }

$app = $null
for ($attempt = 0; $attempt -lt 24; $attempt++) {
    $appJson = & $kubectl.Source -n argocd get application quantumshield-aws -o json
    if ($LASTEXITCODE -ne 0) { throw 'Could not read Argo CD Application status.' }
    $app = $appJson | ConvertFrom-Json
    $origin = (& git -C $repoRoot remote get-url origin).Trim().TrimEnd('/') -replace '(?i)\.git$', ''
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($origin)) {
        throw 'Could not establish the expected GitOps origin URL.'
    }
    $argoRepository = ([string]$app.spec.source.repoURL).Trim().TrimEnd('/') -replace '(?i)\.git$', ''
    if ($argoRepository -ine $origin -or
        [string]$app.spec.source.path -cne 'kustomize/overlays/aws' -or
        [string]$app.spec.source.targetRevision -cne 'main') {
        throw 'Argo CD quantumshield-aws source does not match the verified Git origin, path, and main revision.'
    }
    if ($app.spec.syncPolicy.automated) {
        throw 'Argo CD automated sync is enabled; it can deploy before this operator-side signature gate runs.'
    }
    if ([string]$app.status.sync.revision -ceq $expectedRevision) { break }
    Start-Sleep -Seconds 5
}
if ([string]$app.status.sync.revision -cne $expectedRevision) {
    throw "Argo CD has not resolved the signed GitOps commit. Current revision: $($app.status.sync.revision)"
}
Write-Output "PASS: KMS ML-DSA signature, GitOps HEAD, Argo revision, and $($renderedEcr.Count) rendered ECR image digests match the signed release."

if (!$Sync) {
    Write-Output 'Verification only; Argo CD sync was not requested. Add -Sync to submit the verified sync operation.'
    return
}

$patchPath = Join-Path $env:TEMP ("qshield-verified-sync-$([guid]::NewGuid().ToString('N')).json")
try {
    $syncOperation = @{ operation = @{ sync = @{ revision = $expectedRevision; prune = $false } } } | ConvertTo-Json -Compress -Depth 4
    [IO.File]::WriteAllText($patchPath, $syncOperation, [Text.Encoding]::ASCII)
    & $kubectl.Source -n argocd patch application quantumshield-aws --type=merge "--patch-file=$patchPath"
    if ($LASTEXITCODE -ne 0) { throw 'Argo CD rejected the verified sync request.' }

    for ($attempt = 0; $attempt -lt 120; $attempt++) {
        $appJson = & $kubectl.Source -n argocd get application quantumshield-aws -o json
        if ($LASTEXITCODE -ne 0) { throw 'Could not read Argo CD sync status.' }
        $app = $appJson | ConvertFrom-Json
        if ($app.status.sync.status -ceq 'Synced' -and $app.status.health.status -ceq 'Healthy' -and
            [string]$app.status.sync.revision -ceq $expectedRevision) { break }
        Start-Sleep -Seconds 5
    }
    if ($app.status.sync.status -cne 'Synced' -or $app.status.health.status -cne 'Healthy' -or
        [string]$app.status.sync.revision -cne $expectedRevision) {
        throw "Argo CD sync did not reach Synced/Healthy for the signed revision. Sync=$($app.status.sync.status), Health=$($app.status.health.status)"
    }
    Write-Output 'PASS: quantumshield-aws is Synced and Healthy at the signed GitOps revision.'
} finally {
    Remove-Item -LiteralPath $patchPath -Force -ErrorAction SilentlyContinue
}
