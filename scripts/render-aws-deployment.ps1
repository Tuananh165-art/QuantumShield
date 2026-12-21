[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory)][string] $PublishReportPath,
    [Parameter(Mandatory)][string] $ExpectedAccountId,
    [Parameter(Mandatory)][string] $GitRepository,
    [string] $TargetRevision = 'main',
    [Parameter(Mandatory)][string] $OutputPath
)

$ErrorActionPreference = 'Stop'
$repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))

function Get-QsTerraformOutputs([string] $TerraformRoot) {
    $output = @(& terraform "-chdir=$TerraformRoot" output -json 2>$null)
    if ($LASTEXITCODE -ne 0) { throw "Could not read Terraform outputs from $TerraformRoot." }
    try { return (($output -join [Environment]::NewLine) | ConvertFrom-Json) }
    catch { throw "Terraform returned invalid output JSON from $TerraformRoot." }
}

function Get-QsAwsJson {
    param([Parameter(Mandatory)][string[]] $Arguments, [Parameter(Mandatory)][string] $Description)
    $output = @(& aws @Arguments 2>$null)
    if ($LASTEXITCODE -ne 0) { throw "AWS read failed for $Description." }
    try { return (($output -join [Environment]::NewLine) | ConvertFrom-Json) }
    catch { throw "AWS returned invalid JSON for $Description." }
}

function Get-QsSeverityCount([object] $Counts, [string] $Name, [string] $ImageName) {
    if ($null -eq $Counts) { throw "Scan result is missing severity counts for image '$ImageName'." }
    $property = $Counts.PSObject.Properties[$Name]
    if (!$property) { return [long]0 }
    if ([string]$property.Value -notmatch '\A[0-9]+\z') { throw "Scan returned an invalid $Name count for image '$ImageName'." }
    return [long]$property.Value
}

function Get-QsOutputValue([object] $Outputs, [string] $Name) {
    $property = $Outputs.PSObject.Properties[$Name]
    if (!$property -or $null -eq $property.Value.value) { throw "Terraform output is missing: $Name" }
    return $property.Value.value
}

function Assert-QsNoReparsePath([string] $Path, [string] $Description) {
    $current = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    while ($current) {
        if (($current.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "$Description cannot use a junction or symbolic link: $($current.FullName)"
        }
        $parent = [IO.Directory]::GetParent($current.FullName)
        $current = if ($parent) { Get-Item -LiteralPath $parent.FullName -Force } else { $null }
    }
}

function Replace-QsLiteral([string] $Content, [string] $Old, [string] $New, [int] $ExpectedCount) {
    $count = [regex]::Matches($Content, [regex]::Escape($Old)).Count
    if ($count -ne $ExpectedCount) { throw "Expected $ExpectedCount occurrence(s) of deployment placeholder '$Old'; found $count." }
    return $Content.Replace($Old, $New)
}

function Set-QsFileLiteral([string] $Path, [string] $Old, [string] $New, [int] $ExpectedCount) {
    $content = [IO.File]::ReadAllText($Path)
    $content = Replace-QsLiteral $content $Old $New $ExpectedCount
    [IO.File]::WriteAllText($Path, $content, [Text.UTF8Encoding]::new($false))
}

function Set-QsImageDigest([string] $Path, [string] $Name, [string] $Repository, [string] $Digest) {
    $content = [IO.File]::ReadAllText($Path)
    $newline = if ($content.Contains("`r`n")) { "`r`n" } else { "`n" }
    $old = "newName: replace-with-ecr-registry.invalid/quantumshield/$Name$newline    digest: sha256:$('0' * 64)"
    $new = "newName: $Repository$newline    digest: $Digest"
    $content = Replace-QsLiteral $content $old $new 1
    [IO.File]::WriteAllText($Path, $content, [Text.UTF8Encoding]::new($false))
}

function Get-QsImageReference([object] $Report, [string] $Name, [string] $AccountId, [string] $Region) {
    $property = $Report.images.PSObject.Properties[$Name]
    if (!$property -or $property.Value -isnot [string]) { throw "Publisher report is missing image '$Name'." }
    $match = [regex]::Match([string]$property.Value,
        "\A(?<registry>${AccountId}\.dkr\.ecr\.${Region}\.amazonaws\.com)/quantumshield/(?<repository>[a-z0-9][a-z0-9./-]*)@(?<digest>sha256:[0-9a-f]{64})\z")
    if (!$match.Success -or $match.Groups['repository'].Value -cne $Name) {
        throw "Publisher image '$Name' does not match the expected account, region, repository, and digest."
    }
    return [pscustomobject]@{
        Repository = "$($match.Groups['registry'].Value)/quantumshield/$Name"
        Digest = $match.Groups['digest'].Value
    }
}

function Get-QsScanDigest([object] $Report, [string] $Name, [string] $AccountId, [string] $Region) {
    $property = $Report.scanDigests.PSObject.Properties[$Name]
    if (!$property -or $property.Value -isnot [string]) { throw "Publisher report is missing the ECR scan digest for image '$Name'." }
    $match = [regex]::Match([string]$property.Value,
        "\A${AccountId}\.dkr\.ecr\.${Region}\.amazonaws\.com/quantumshield/(?<repository>[a-z0-9][a-z0-9./-]*)@(?<digest>sha256:[0-9a-f]{64})\z")
    if (!$match.Success -or $match.Groups['repository'].Value -cne $Name) {
        throw "Publisher scan digest for '$Name' does not match the expected account, region, and repository."
    }
    return $match.Groups['digest'].Value
}

if ($ExpectedAccountId -notmatch '\A[0-9]{12}\z') { throw 'ExpectedAccountId must be a 12-digit AWS account ID.' }
if ($GitRepository -notmatch '\A[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\z') { throw 'GitRepository must be an exact owner/repository pair.' }
if ($TargetRevision -notmatch '\A[A-Za-z0-9._/-]{1,128}\z' -or $TargetRevision.Contains('..')) {
    throw 'TargetRevision must be a valid branch or tag name.'
}
Assert-QsNoReparsePath $repoRoot 'Source repository'

$publishReportFullPath = (Resolve-Path -LiteralPath $PublishReportPath -ErrorAction Stop).Path
Assert-QsNoReparsePath $publishReportFullPath 'Publisher report'
try { $report = [IO.File]::ReadAllText($publishReportFullPath) | ConvertFrom-Json }
catch { throw 'Publisher report is not valid JSON.' }
if ($report.account -cne $ExpectedAccountId -or $report.region -notmatch '\A[a-z]{2}(-gov)?-[a-z]+-[0-9]\z' -or
    $report.tag -notmatch '\Aqs-\d{14}-[0-9a-f]{7,12}-[0-9a-f]{8}\z') {
    throw 'Publisher report account, region, or immutable release tag is invalid.'
}
$caller = Get-QsAwsJson -Arguments @('sts', 'get-caller-identity', '--region', [string]$report.region, '--output', 'json') -Description 'caller identity'
if ($caller.Account -cne $ExpectedAccountId) { throw 'Current AWS caller account does not match ExpectedAccountId.' }

$expectedImages = @(
    'ai-agent-orchestrator', 'argocd', 'cartservice', 'checkoutservice', 'cloudflared', 'currencyservice',
    'emailservice', 'frontend', 'grafana', 'paymentservice', 'pqc-nginx', 'productcatalogservice', 'prometheus',
    'recommendationservice', 'redis', 'shippingservice', 'kyverno/background-controller',
    'kyverno/cleanup-controller', 'kyverno/kyverno', 'kyverno/kyverno-cli', 'kyverno/kyvernopre',
    'kyverno/readiness-checker', 'kyverno/reports-controller'
)
$actualImages = @($report.images.PSObject.Properties.Name | Sort-Object) -join ','
if ($actualImages -cne (@($expectedImages | Sort-Object) -join ',')) {
    throw 'Publisher report does not contain the exact 23 expected ECR image references.'
}
$actualScans = @($report.findings.PSObject.Properties.Name | Sort-Object) -join ','
if ($actualScans -cne (@($expectedImages | Sort-Object) -join ',')) { throw 'Publisher report does not contain a completed scan summary for every image.' }
foreach ($name in $expectedImages) {
    $image = Get-QsImageReference $report $name $ExpectedAccountId $report.region
    $scanDigest = Get-QsScanDigest $report $name $ExpectedAccountId $report.region
    $findings = $report.findings.PSObject.Properties[$name].Value
    $reportedCritical = Get-QsSeverityCount $findings 'CRITICAL' $name
    $reportedHigh = Get-QsSeverityCount $findings 'HIGH' $name
    if ($reportedCritical -gt 0 -or $reportedHigh -gt 0) { throw "Publisher report contains HIGH/CRITICAL findings for image '$name'." }

    $repository = "quantumshield/$name"
    $tagResult = Get-QsAwsJson -Arguments @(
        'ecr', 'describe-images', '--region', [string]$report.region, '--registry-id', $ExpectedAccountId,
        '--repository-name', $repository, '--image-ids', "imageTag=$($report.tag)", '--output', 'json'
    ) -Description "ECR release tag for $name"
    if (@($tagResult.imageDetails).Count -ne 1 -or $tagResult.imageDetails[0].imageDigest -cne $image.Digest) {
        throw "ECR release tag does not resolve to the reported digest for image '$name'."
    }

    $liveScan = Get-QsAwsJson -Arguments @(
        'ecr', 'describe-image-scan-findings', '--region', [string]$report.region, '--registry-id', $ExpectedAccountId,
        '--repository-name', $repository, '--image-id', "imageDigest=$scanDigest", '--output', 'json'
    ) -Description "ECR digest scan for $name"
    if ($liveScan.imageId.imageDigest -cne $scanDigest -or
        [string]$liveScan.imageScanStatus.status -notin @('COMPLETE', 'ACTIVE') -or
        $null -eq $liveScan.imageScanFindings.imageScanCompletedAt) {
        throw "ECR scan is incomplete or does not match the reported digest for image '$name'."
    }
    $liveCounts = $liveScan.imageScanFindings.findingSeverityCounts
    $liveCritical = Get-QsSeverityCount $liveCounts 'CRITICAL' $name
    $liveHigh = Get-QsSeverityCount $liveCounts 'HIGH' $name
    if ($liveCritical -gt 0 -or $liveHigh -gt 0) { throw "Current ECR scan has HIGH/CRITICAL findings for image '$name'." }
}

$persistentRoot = Join-Path $repoRoot 'terraform/aws/01-persistent'
$ephemeralRoot = Join-Path $repoRoot 'terraform/aws/02-ephemeral-eks'
$persistent = Get-QsTerraformOutputs $persistentRoot
$ephemeral = Get-QsTerraformOutputs $ephemeralRoot
$foundation = Get-QsOutputValue $persistent 'foundation'
$clusterName = [string](Get-QsOutputValue $ephemeral 'cluster_name')
$forensicsRole = [string](Get-QsOutputValue $ephemeral 'forensics_role_arn')
$argocdRole = [string](Get-QsOutputValue $ephemeral 'argocd_ecr_role_arn')
$githubProxyIp = [string](Get-QsOutputValue $ephemeral 'github_egress_proxy_private_ip')
$evidenceBucket = [string](Get-QsOutputValue $persistent 'evidence_bucket_name')
$chartRepository = [string](Get-QsOutputValue $persistent 'kyverno_chart_repository_url')
$region = [string]$foundation.region
$retentionDays = [string]$foundation.retention_days
$kmsKeyArn = [string]$foundation.evidence_kms_key

if ($region -cne $report.region -or $foundation.name -notmatch '\A[a-z][a-z0-9-]{1,30}\z' -or
    $clusterName -cne $foundation.name -or $retentionDays -notmatch '\A[1-9][0-9]{0,4}\z' -or [int]$retentionDays -gt 36500 -or
    $evidenceBucket -notmatch '\A[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\z') {
    throw 'Terraform foundation and EKS outputs do not describe the publisher region and expected QuantumShield cluster.'
}
$expectedKms = "\Aarn:aws:kms:${region}:${ExpectedAccountId}:key/[0-9a-fA-F-]{36}\z"
if ($kmsKeyArn -notmatch $expectedKms) { throw 'Terraform evidence KMS key ARN does not match the publisher account and region.' }
foreach ($role in @($forensicsRole, $argocdRole)) {
    if ($role -notmatch "\Aarn:aws:iam::${ExpectedAccountId}:role/[A-Za-z0-9+=,.@_/-]+\z") {
        throw 'Terraform IRSA role ARN does not match the publisher account.'
    }
}
if ($chartRepository -cnotmatch "\A${ExpectedAccountId}\.dkr\.ecr\.${region}\.amazonaws\.com/quantumshield/kyverno\z") {
    throw 'Terraform Kyverno chart repository does not match the publisher account and region.'
}
if ($githubProxyIp -cnotmatch '\A(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}\z' -or
    $githubProxyIp -notmatch '\A10\.42\.') {
    throw 'Terraform EKS output does not contain the private IPv4 address of an enabled GitHub egress proxy in the QuantumShield VPC.'
}
$registry = "$ExpectedAccountId.dkr.ecr.$region.amazonaws.com"
$chartRepositoryBase = "$registry/quantumshield"

$outputFullPath = [IO.Path]::GetFullPath($OutputPath)
$repoPrefix = $repoRoot.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
if ([string]::Equals($outputFullPath, $repoRoot, [StringComparison]::OrdinalIgnoreCase) -or
    $outputFullPath.StartsWith($repoPrefix, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Rendered deployment output must be outside the source repository.'
}
if (Test-Path -LiteralPath $outputFullPath) { throw "Refusing to overwrite rendered deployment output: $outputFullPath" }
$outputParent = [IO.Path]::GetDirectoryName($outputFullPath)
if (!(Test-Path -LiteralPath $outputParent -PathType Container)) { throw "Output parent directory must already exist: $outputParent" }
Assert-QsNoReparsePath $outputParent 'Rendered deployment output parent'
$stagePath = "$outputFullPath.stage-$([guid]::NewGuid().ToString('N'))"

$copyPaths = @(
    'argocd', 'kustomize/base', 'kustomize/components', 'kustomize/overlays/aws',
    'kustomize/overlays/aws-cloudflare', 'kustomize/overlays/onprem',
    'kustomize/overlays/onprem-cloudflare', 'kustomize/overlays/security-ops',
    'kustomize/security/kyverno', 'kustomize/security/monitoring'
)
New-Item -ItemType Directory -Path $stagePath | Out-Null
try {
foreach ($relative in $copyPaths) {
    $source = Join-Path $repoRoot $relative
    if (!(Test-Path -LiteralPath $source -PathType Container)) { throw "Required deployment source directory is missing: $relative" }
    Assert-QsNoReparsePath $source "Deployment source '$relative'"
    $reparsePoint = Get-ChildItem -LiteralPath $source -Force -Recurse | Where-Object {
        ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0
    } | Select-Object -First 1
    if ($reparsePoint) { throw "Refusing to copy a deployment source containing a reparse point: $relative" }
    $destination = Join-Path $stagePath $relative
    $destinationParent = Split-Path -Parent $destination
    if (!(Test-Path -LiteralPath $destinationParent -PathType Container)) { New-Item -ItemType Directory -Path $destinationParent -Force | Out-Null }
    Copy-Item -LiteralPath $source -Destination $destination -Recurse
}

$awsKustomization = Join-Path $stagePath 'kustomize/overlays/aws/kustomization.yaml'
$cloudflareKustomization = Join-Path $stagePath 'kustomize/overlays/aws-cloudflare/kustomization.yaml'
$awsImages = @(
    'cartservice', 'checkoutservice', 'currencyservice', 'emailservice', 'frontend', 'paymentservice',
    'productcatalogservice', 'recommendationservice', 'redis', 'shippingservice', 'ai-agent-orchestrator', 'pqc-nginx',
    'grafana', 'prometheus'
)
foreach ($name in $awsImages) {
    $image = Get-QsImageReference $report $name $ExpectedAccountId $region
    Set-QsImageDigest $awsKustomization $name $image.Repository $image.Digest
}
$cloudflared = Get-QsImageReference $report 'cloudflared' $ExpectedAccountId $region
Set-QsImageDigest $cloudflareKustomization 'cloudflared' $cloudflared.Repository $cloudflared.Digest

Set-QsFileLiteral $awsKustomization 'replace-with-forensics-irsa-role-arn' $forensicsRole 1
Set-QsFileLiteral $awsKustomization 'replace-with-foundation-region' $region 1
Set-QsFileLiteral $awsKustomization 'replace-with-foundation-retention-days' $retentionDays 1
Set-QsFileLiteral $awsKustomization 'replace-with-evidence-bucket-name' $evidenceBucket 1
Set-QsFileLiteral $awsKustomization 'replace-with-evidence-kms-key-arn' $kmsKeyArn 1
Set-QsFileLiteral $awsKustomization 'replace-with-eks-cluster-name' $clusterName 4

$repositoryUrl = "https://github.com/$GitRepository.git"
foreach ($path in @('argocd/app-of-apps.yaml', 'argocd/apps/quantumshield-policies.yaml', 'argocd/apps/quantumshield-aws.yaml')) {
    $file = Join-Path $stagePath $path
    Set-QsFileLiteral $file 'https://github.com/REPLACE_WITH_OWNER/REPLACE_WITH_REPOSITORY.git' $repositoryUrl 1
    Set-QsFileLiteral $file 'targetRevision: main' "targetRevision: $TargetRevision" 1
}

$kyvernoApp = Join-Path $stagePath 'argocd/apps/kyverno.yaml'
Set-QsFileLiteral $kyvernoApp 'REPLACE_WITH_ECR_CHART_REPOSITORY' $chartRepositoryBase 1
Set-QsFileLiteral $kyvernoApp 'REPLACE_WITH_ECR_REGISTRY/quantumshield' $chartRepositoryBase 1
$helmValues = Join-Path $stagePath 'argocd/bootstrap/helm-values.yaml'
$argocdImage = Get-QsImageReference $report 'argocd' $ExpectedAccountId $region
$redisImage = Get-QsImageReference $report 'redis' $ExpectedAccountId $region
Set-QsFileLiteral $helmValues 'REPLACE_WITH_PRIVATE_ECR_ARGOCD_IMAGE_REPOSITORY' $argocdImage.Repository 1
Set-QsFileLiteral $helmValues 'REPLACE_WITH_PRIVATE_ECR_REDIS_IMAGE_REPOSITORY' $redisImage.Repository 1
Set-QsFileLiteral $helmValues 'REPLACE_WITH_GITHUB_EGRESS_PROXY_PRIVATE_IP' $githubProxyIp 2
$argocdEgress = Join-Path $stagePath 'argocd/apps/01-argocd-egress.yaml'
Set-QsFileLiteral $argocdEgress 'REPLACE_WITH_GITHUB_EGRESS_PROXY_PRIVATE_IP' $githubProxyIp 1

$credentials = Join-Path $stagePath 'argocd/bootstrap/kyverno-ecr-credentials.yaml'
$orchestratorImage = Get-QsImageReference $report 'ai-agent-orchestrator' $ExpectedAccountId $region
Set-QsFileLiteral $credentials 'REPLACE_WITH_ARGOCD_ECR_ROLE_ARN' $argocdRole 1
Set-QsFileLiteral $credentials 'REPLACE_WITH_ECR_CHART_REPOSITORY' $chartRepositoryBase 1
Set-QsFileLiteral $credentials 'REPLACE_WITH_ORCHESTRATOR_IMAGE' "$($orchestratorImage.Repository)@$($orchestratorImage.Digest)" 1
Set-QsFileLiteral $credentials 'REPLACE_WITH_AWS_REGION' $region 1
Set-QsFileLiteral $credentials 'REPLACE_WITH_AWS_ACCOUNT_ID' $ExpectedAccountId 1

$unresolved = @()
$generatedManifests = Get-ChildItem -LiteralPath (Join-Path $stagePath 'argocd'), (Join-Path $stagePath 'kustomize') -Recurse -File |
    Where-Object { $_.Extension -in @('.yaml', '.yml') }
foreach ($file in $generatedManifests) {
    $content = [IO.File]::ReadAllText($file.FullName)
    if ($content -match 'REPLACE_WITH_|replace-with-ecr-registry[.]invalid|sha256:0{64}') { $unresolved += $file.FullName }
}
if ($unresolved.Count) { throw "Generated deployment contains unresolved placeholders: $($unresolved -join ', ')" }

$readme = @'
# Rendered QuantumShield AWS deployment

Generated from the source repository without modifying it.

- AWS account: @@ACCOUNT@@
- AWS region: @@REGION@@
- EKS cluster: @@CLUSTER@@
- Immutable image release: @@TAG@@
- GitOps source: @@REPOSITORY@@ (@@REVISION@@)

Review every generated manifest and commit this tree to the owner-controlled GitOps repository before syncing Argo CD. This renderer does not apply Kubernetes resources or mutate AWS. It does not include Secrets or credentials.

The workload overlay is `kustomize/overlays/aws`; the opt-in Cloudflare path is `kustomize/overlays/aws-cloudflare`. Render each with `kubectl kustomize` and run the configured policy scanners before Argo sync.
'@
$readme = $readme.Replace('@@ACCOUNT@@', $ExpectedAccountId).Replace('@@REGION@@', $region).
    Replace('@@CLUSTER@@', $clusterName).Replace('@@TAG@@', [string]$report.tag).
    Replace('@@REPOSITORY@@', $repositoryUrl).Replace('@@REVISION@@', $TargetRevision)
[IO.File]::WriteAllText((Join-Path $stagePath 'README.md'), $readme, [Text.UTF8Encoding]::new($false))
if (Test-Path -LiteralPath $outputFullPath) { throw "Refusing to overwrite rendered deployment output: $outputFullPath" }
[IO.Directory]::Move($stagePath, $outputFullPath)
Write-Output "Rendered manifest workspace: $outputFullPath"
Write-Output "Review $outputFullPath\kustomize\overlays\aws before committing to $repositoryUrl."
} finally {
    if (Test-Path -LiteralPath $stagePath) {
        Remove-Item -LiteralPath $stagePath -Recurse -Force -ErrorAction Stop
    }
}
