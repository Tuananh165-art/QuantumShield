[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory)][string] $Profile,
    [Parameter(Mandatory)][string] $Region,
    [Parameter(Mandatory)][string] $ExpectedProjectId,
    [Parameter(Mandatory)][string] $SignerRoleArn,
    [Parameter(Mandatory)][string] $SigningKeyArn,
    [Parameter(Mandatory)][string] $ManifestPath,
    [Parameter(Mandatory)][string] $PublisherReportPath,
    [Parameter(Mandatory)][string] $SbomDirectoryPath,
    [Parameter(Mandatory)][string] $PqcProbePath,
    [Parameter(Mandatory)][string] $SignaturePath,
    [Parameter(Mandatory)][string] $PublicKeyPath
)

$ErrorActionPreference = 'Stop'
if ($Region -cne 'ap-southeast-2' -or $ExpectedProjectId -cne '310649434686') {
    throw 'Release signing is pinned to the QuantumShield project and selected Region.'
}
if ($SignerRoleArn -notmatch "^arn:aws:iam::$ExpectedProjectId`:role/quantumshield-release-signer$" -or
    $SigningKeyArn -notmatch "^arn:aws:kms:$Region`:$ExpectedProjectId`:key/[0-9a-f-]+$") {
    throw 'Signer role or KMS key ARN does not match the expected project and Region.'
}
$requiredInputFiles = @(
    @{ Path = $ManifestPath; Name = 'manifest' },
    @{ Path = $PublisherReportPath; Name = 'publisher report' },
    @{ Path = $PqcProbePath; Name = 'PQC runtime probe' }
)
foreach ($inputFile in $requiredInputFiles) {
    if (!(Test-Path -LiteralPath $inputFile.Path -PathType Leaf)) {
        throw "Release $($inputFile.Name) file is missing."
    }
}
if (!(Test-Path -LiteralPath $SbomDirectoryPath -PathType Container)) { throw 'Release SBOM directory is missing.' }
foreach ($path in @($SignaturePath, $PublicKeyPath)) {
    if (Test-Path -LiteralPath $path) { throw "Refusing to overwrite release output: $([IO.Path]::GetFileName($path))" }
    if (!(Test-Path -LiteralPath ([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($path))) -PathType Container)) {
        throw 'Release output parent directory must already exist.'
    }
}

$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
try { $manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json }
catch { throw 'Release manifest is not valid JSON.' }
$head = (& git -C $repoRoot rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $head -cne [string]$manifest.gitops_commit) {
    throw 'Local Git HEAD does not match the candidate GitOps commit in the manifest.'
}
if ([string]$manifest.source_commit -notmatch '^[0-9a-f]{40}$') {
    throw 'Release manifest source commit is not a full Git commit.'
}
& git -C $repoRoot cat-file -e (([string]$manifest.source_commit) + '^{commit}') 2>$null
if ($LASTEXITCODE -ne 0) { throw 'Release source commit is not present in the local Git object database.' }
$gitStatus = & git -C $repoRoot status --porcelain --untracked-files=all
if ($LASTEXITCODE -ne 0) { throw 'Could not inspect Git working-tree status.' }
if (-not [string]::IsNullOrWhiteSpace(($gitStatus | Out-String))) {
    throw 'Release signing requires a clean working tree; commit or classify local changes first.'
}
$manifest = $null

$identityJson = & aws sts get-caller-identity --profile $Profile --region $Region --output json
if ($LASTEXITCODE -ne 0) { throw 'AWS credentials are unavailable; release was not signed.' }
if (($identityJson | ConvertFrom-Json).Account -cne $ExpectedProjectId) { throw 'AWS credentials resolved to a different project.' }

# Keep the 15-minute role credentials only in this process environment. Never print or persist the STS response.
$assumeJson = & aws sts assume-role --profile $Profile --region $Region --role-arn $SignerRoleArn `
    --role-session-name qshield-release-sign --duration-seconds 900 --output json
if ($LASTEXITCODE -ne 0) { throw 'Could not assume the restricted release-signer role.' }
$credentials = ($assumeJson | ConvertFrom-Json).Credentials
if (!$credentials.AccessKeyId -or !$credentials.SecretAccessKey -or !$credentials.SessionToken) {
    throw 'AWS STS did not return a complete short-lived role session.'
}

$oldAccessKey = $env:AWS_ACCESS_KEY_ID
$oldSecretKey = $env:AWS_SECRET_ACCESS_KEY
$oldSessionToken = $env:AWS_SESSION_TOKEN
$oldProfile = $env:AWS_PROFILE
$oldRegion = $env:AWS_REGION
$oldDefaultRegion = $env:AWS_DEFAULT_REGION
try {
    $env:AWS_ACCESS_KEY_ID = [string]$credentials.AccessKeyId
    $env:AWS_SECRET_ACCESS_KEY = [string]$credentials.SecretAccessKey
    $env:AWS_SESSION_TOKEN = [string]$credentials.SessionToken
    $env:AWS_PROFILE = ''
    $env:AWS_REGION = $Region
    $env:AWS_DEFAULT_REGION = $Region
    $credentials = $null
    $assumeJson = $null

    $arguments = @(
        'run', '--locked', '--project', (Join-Path $repoRoot 'src/ai-agent-orchestrator'),
        'python', '-m', 'qshield.release_attestation', 'sign',
        '--manifest', [IO.Path]::GetFullPath($ManifestPath),
        '--publisher-report', [IO.Path]::GetFullPath($PublisherReportPath),
        '--sbom-dir', [IO.Path]::GetFullPath($SbomDirectoryPath),
        '--pqc-probe', [IO.Path]::GetFullPath($PqcProbePath),
        '--key-arn', $SigningKeyArn,
        '--region', $Region,
        '--signature-output', [IO.Path]::GetFullPath($SignaturePath),
        '--public-key-output', [IO.Path]::GetFullPath($PublicKeyPath)
    )
    & uv @arguments
    if ($LASTEXITCODE -ne 0) { throw 'KMS ML-DSA signing failed; no release should be promoted.' }
} finally {
    $credentials = $null
    $assumeJson = $null
    if ($null -eq $oldAccessKey) { Remove-Item Env:AWS_ACCESS_KEY_ID -ErrorAction SilentlyContinue } else { $env:AWS_ACCESS_KEY_ID = $oldAccessKey }
    if ($null -eq $oldSecretKey) { Remove-Item Env:AWS_SECRET_ACCESS_KEY -ErrorAction SilentlyContinue } else { $env:AWS_SECRET_ACCESS_KEY = $oldSecretKey }
    if ($null -eq $oldSessionToken) { Remove-Item Env:AWS_SESSION_TOKEN -ErrorAction SilentlyContinue } else { $env:AWS_SESSION_TOKEN = $oldSessionToken }
    if ($null -eq $oldProfile) { Remove-Item Env:AWS_PROFILE -ErrorAction SilentlyContinue } else { $env:AWS_PROFILE = $oldProfile }
    if ($null -eq $oldRegion) { Remove-Item Env:AWS_REGION -ErrorAction SilentlyContinue } else { $env:AWS_REGION = $oldRegion }
    if ($null -eq $oldDefaultRegion) { Remove-Item Env:AWS_DEFAULT_REGION -ErrorAction SilentlyContinue } else { $env:AWS_DEFAULT_REGION = $oldDefaultRegion }
}
