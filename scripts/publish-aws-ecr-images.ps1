[CmdletBinding()]
param(
    [string]$Region,
    [string]$ExpectedAccountId,
    [switch]$Publish,
    [string]$ExistingTag,
    [string]$OutputPath,
    [switch]$GenerateSboms,
    [switch]$SelfTest
)

$ErrorActionPreference = 'Stop'

function Assert-QsCleanSourceWorkingTree([string]$RepositoryRoot) {
    $status = & git -C $RepositoryRoot status --porcelain=v1 --untracked-files=all
    if ($LASTEXITCODE -ne 0) { throw 'Could not inspect source Git working-tree status before publishing.' }
    if (-not [string]::IsNullOrWhiteSpace(($status | Out-String))) {
        throw 'AWS ECR publish requires a clean source working tree; no release images were built.'
    }
}

function Get-QsEcrScanGateResult([string]$Status, [object]$CompletedAt, [object]$SeverityCounts) {
    if ($Status -in @('FAILED', 'UNSUPPORTED_IMAGE', 'FINDINGS_UNAVAILABLE', 'LIMIT_EXCEEDED', 'SCAN_ELIGIBILITY_EXPIRED')) {
        throw "ECR scan did not complete successfully: $Status"
    }
    if ($Status -notin @('COMPLETE', 'ACTIVE') -or $null -eq $CompletedAt) { return $null }
    if ($null -eq $SeverityCounts) { throw 'ECR scan returned no severity summary.' }

    $critical = $SeverityCounts.PSObject.Properties['CRITICAL']
    $high = $SeverityCounts.PSObject.Properties['HIGH']
    $criticalCount = if ($critical) { [int]$critical.Value } else { 0 }
    $highCount = if ($high) { [int]$high.Value } else { 0 }
    if ($criticalCount -gt 0 -or $highCount -gt 0) {
        throw "ECR scan gate failed: CRITICAL=$criticalCount HIGH=$highCount."
    }
    return $SeverityCounts
}

function Invoke-QsTrivyConfigScan([string]$ManifestPath) {
    $resolvedManifest = [IO.Path]::GetFullPath($ManifestPath)
    $manifestDirectory = [IO.Path]::GetDirectoryName($resolvedManifest)
    $manifestName = [IO.Path]::GetFileName($resolvedManifest)
    $dockerArguments = @(
        'run', '--rm', '--mount', "type=bind,source=$manifestDirectory,target=/work,readonly",
        '--workdir', '/work', $script:trivyImage,
        'config', '--skip-check-update', '--severity', 'HIGH,CRITICAL', '--exit-code', '1', '--format', 'json', "/work/$manifestName"
    )
    $activeErrorPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $scanOutput = & docker @dockerArguments 2>&1
        $scanExitCode = $LASTEXITCODE
        return [pscustomobject]@{
            Output = $scanOutput
            ExitCode = $scanExitCode
        }
    } finally {
        $ErrorActionPreference = $activeErrorPreference
    }
}

function Get-QsJsonDocument([string]$Text, [string]$Source) {
    $jsonStart = [regex]::Match($Text, '(?m)^\s*\{')
    if (-not $jsonStart.Success) { throw "$Source output did not contain a JSON object." }
    $jsonEnd = -1
    $closers = [Collections.Generic.List[char]]::new()
    $insideString = $false
    $escaped = $false
    for ($index = $jsonStart.Index; $index -lt $Text.Length; $index++) {
        $character = $Text[$index]
        if ($insideString) {
            if ($escaped) { $escaped = $false }
            elseif ($character -eq '\') { $escaped = $true }
            elseif ($character -eq '"') { $insideString = $false }
            continue
        }
        if ($character -eq '"') { $insideString = $true }
        elseif ($character -eq '[') { $closers.Add([char]']') }
        elseif ($character -eq '{') { $closers.Add([char]'}') }
        elseif ($character -eq ']' -or $character -eq '}') {
            if ($closers.Count -eq 0 -or $closers[$closers.Count - 1] -ne $character) { break }
            $closers.RemoveAt($closers.Count - 1)
            if ($closers.Count -eq 0) { $jsonEnd = $index; break }
        }
    }
    if ($jsonEnd -lt $jsonStart.Index) { throw "$Source output contained an incomplete JSON object." }
    return $Text.Substring($jsonStart.Index, $jsonEnd - $jsonStart.Index + 1)
}

function Test-QsKyvernoTrivyConfigGate([string]$JsonOutput) {
    try {
        $report = ConvertFrom-Json -InputObject (Get-QsJsonDocument -Text $JsonOutput -Source 'Trivy')
    } catch {
        throw "Trivy returned invalid JSON for the Kyverno chart scan: $($_.Exception.Message)"
    }
    if ($null -eq $report.Results) { throw 'Trivy returned no results for the Kyverno chart scan.' }

    $findings = @($report.Results | ForEach-Object { $_.Misconfigurations } | Where-Object { $null -ne $_ })
    $blocking = @($findings | Where-Object {
        $isExactKyvernoWebhookFinding = $_.AVDID -eq 'AVD-KSV-0114' -and
            $_.Severity -eq 'CRITICAL' -and
            $_.Message -ceq 'ClusterRole ''kyverno:admission-controller:core'' should not have access to resources ["mutatingwebhookconfigurations", "validatingwebhookconfigurations"] for verbs ["create", "update", "patch", "delete", "deletecollection", "impersonate", "*"]'
        -not $isExactKyvernoWebhookFinding
    })
    $exceptionCount = @($findings | Where-Object {
        $_.AVDID -eq 'AVD-KSV-0114' -and $_.Severity -eq 'CRITICAL' -and
        $_.Message -ceq 'ClusterRole ''kyverno:admission-controller:core'' should not have access to resources ["mutatingwebhookconfigurations", "validatingwebhookconfigurations"] for verbs ["create", "update", "patch", "delete", "deletecollection", "impersonate", "*"]'
    }).Count
    if ($exceptionCount -gt 1) { throw 'Kyverno chart scan returned the scoped webhook RBAC finding more than once.' }
    if ($blocking.Count -gt 0) {
        throw "Kyverno chart Trivy gate failed with HIGH/CRITICAL findings: $((@($blocking | ForEach-Object { "$($_.AVDID) $($_.Message)" })) -join '; ')"
    }
    return [pscustomobject]@{ Findings = $findings; ScopedExceptionCount = $exceptionCount }
}

function Set-QsRegistryAuthConfig([string]$Path, [string]$Registry, [string]$Password) {
    $config = [ordered]@{}
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        $existingConfig = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
        foreach ($property in $existingConfig.PSObject.Properties) {
            if ($property.Name -notin @('auths', 'credsStore', 'credHelpers')) {
                $config[$property.Name] = $property.Value
            }
        }
    }

    $encodedAuth = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("AWS:$Password"))
    $config['auths'] = [ordered]@{
        $Registry = [ordered]@{ auth = $encodedAuth }
    }
    [IO.File]::WriteAllText($Path, ($config | ConvertTo-Json -Depth 100), [Text.UTF8Encoding]::new($false))
}

function Invoke-QsCosignVerify([string[]]$Arguments, [string]$DockerConfig) {
    $activeDockerConfig = $env:DOCKER_CONFIG
    $activeErrorPreference = $ErrorActionPreference
    try {
        if ($null -eq $DockerConfig) {
            Remove-Item Env:DOCKER_CONFIG -ErrorAction SilentlyContinue
        } else {
            $env:DOCKER_CONFIG = $DockerConfig
        }
        $ErrorActionPreference = 'Continue'
        $output = & cosign @Arguments 2>&1
        $exitCode = $LASTEXITCODE
        return [pscustomobject]@{ Output = @($output); ExitCode = $exitCode }
    } finally {
        $ErrorActionPreference = $activeErrorPreference
        if ($null -eq $activeDockerConfig) {
            Remove-Item Env:DOCKER_CONFIG -ErrorAction SilentlyContinue
        } else {
            $env:DOCKER_CONFIG = $activeDockerConfig
        }
    }
}

function Invoke-QsAwsCli([string[]]$Arguments) {
    $activeErrorPreference = $ErrorActionPreference
    $activeAwsCliOutputEncoding = $env:AWS_CLI_OUTPUT_ENCODING
    try {
        # ECR vulnerability descriptions can contain Unicode direction marks.
        # AWS CLI otherwise uses the Windows console code page and can fail
        # while serializing scan output before the JMESPath projection applies.
        $env:AWS_CLI_OUTPUT_ENCODING = 'UTF-8'
        $ErrorActionPreference = 'Continue'
        $output = & aws @Arguments 2>&1
        $exitCode = $LASTEXITCODE
        return [pscustomobject]@{ Output = @($output); ExitCode = $exitCode }
    } finally {
        $ErrorActionPreference = $activeErrorPreference
        if ($null -eq $activeAwsCliOutputEncoding) {
            Remove-Item Env:AWS_CLI_OUTPUT_ENCODING -ErrorAction SilentlyContinue
        } else {
            $env:AWS_CLI_OUTPUT_ENCODING = $activeAwsCliOutputEncoding
        }
    }
}

function Invoke-QsHelm([string[]]$Arguments) {
    $activeErrorPreference = $ErrorActionPreference
    try {
        # Helm writes normal pull/push status to stderr. Windows PowerShell 5.1
        # promotes native stderr to NativeCommandError under Stop, so capture it
        # and use Helm's exit code as the authoritative result.
        $ErrorActionPreference = 'Continue'
        $output = & helm @Arguments 2>&1
        $exitCode = $LASTEXITCODE
        return [pscustomobject]@{ Output = @($output); ExitCode = $exitCode }
    } finally {
        $ErrorActionPreference = $activeErrorPreference
    }
}

function Get-QsVerifiedEcrChart([string]$ChartPackage, [string]$Registry, [string]$ChartVersion, [string]$ExpectedSha256, [string]$Destination) {
    # ECR OCI chart layers are fetched through short-lived S3 URLs. Retry only
    # transport/pull failures; the pinned package hash remains a mandatory gate.
    for ($attempt = 1; $attempt -le 4; $attempt++) {
        Remove-Item -LiteralPath $ChartPackage -Force -ErrorAction SilentlyContinue
        $pull = Invoke-QsHelm -Arguments @(
            'pull', "oci://$Registry/quantumshield/kyverno", '--version', $ChartVersion,
            '--destination', $Destination
        )
        if ($pull.ExitCode -eq 0 -and (Test-Path -LiteralPath $ChartPackage -PathType Leaf)) {
            $actualSha256 = (Get-FileHash -LiteralPath $ChartPackage -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actualSha256 -eq $ExpectedSha256) { return }
        }
        Remove-Item -LiteralPath $ChartPackage -Force -ErrorAction SilentlyContinue
        if ($attempt -lt 4) { Start-Sleep -Seconds ([Math]::Min(2 * $attempt, 8)) }
    }
    throw 'Could not verify the pinned Kyverno chart from ECR after four pull attempts; the chart SHA-256 gate did not pass.'
}

function Invoke-QsDocker([string[]]$Arguments) {
    $activeErrorPreference = $ErrorActionPreference
    try {
        # Docker build progress is written to stderr even on success in
        # PowerShell 5.1. Trust Docker's exit code and preserve captured output.
        $ErrorActionPreference = 'Continue'
        $output = & docker @Arguments 2>&1
        $exitCode = $LASTEXITCODE
        return [pscustomobject]@{ Output = @($output); ExitCode = $exitCode }
    } finally {
        $ErrorActionPreference = $activeErrorPreference
    }
}

function ConvertFrom-QsCosignVerification([object[]]$Output, [string]$SourceImage) {
    $text = @($Output | ForEach-Object { [string]$_ }) -join [Environment]::NewLine
    $jsonStart = [regex]::Match($text, '(?m)^\s*\[\s*(?=\{)')
    if (-not $jsonStart.Success) {
        throw "Cosign output did not contain a JSON signature array for $SourceImage."
    }

    $jsonEnd = -1
    $closers = [Collections.Generic.List[char]]::new()
    $insideString = $false
    $escaped = $false
    for ($index = $jsonStart.Index; $index -lt $text.Length; $index++) {
        $character = $text[$index]
        if ($insideString) {
            if ($escaped) {
                $escaped = $false
            } elseif ($character -eq '\') {
                $escaped = $true
            } elseif ($character -eq '"') {
                $insideString = $false
            }
            continue
        }

        if ($character -eq '"') {
            $insideString = $true
        } elseif ($character -eq '[') {
            $closers.Add([char]']')
        } elseif ($character -eq '{') {
            $closers.Add([char]'}')
        } elseif ($character -eq ']' -or $character -eq '}') {
            if ($closers.Count -eq 0 -or $closers[$closers.Count - 1] -ne $character) { break }
            $closers.RemoveAt($closers.Count - 1)
            if ($closers.Count -eq 0) {
                $jsonEnd = $index
                break
            }
        }
    }
    if ($jsonEnd -lt $jsonStart.Index) {
        throw "Cosign output contained an incomplete JSON signature array for $SourceImage."
    }

    try {
        $jsonPayload = $text.Substring($jsonStart.Index, $jsonEnd - $jsonStart.Index + 1)
        $signatures = ConvertFrom-Json -InputObject $jsonPayload
    } catch {
        throw "Cosign returned invalid JSON signature data for ${SourceImage}: $($_.Exception.Message)"
    }
    if ($null -eq $signatures) { throw "Cosign returned an empty signature array for $SourceImage." }
    return ,@($signatures)
}

$monitoringSourceImages = [ordered]@{
    grafana = 'grafana/grafana:13.4.0@sha256:0dcf4655bb133fe9f477dadc16c89b28d3da234b4598221ea693c391ac0d68b2'
    prometheus = 'prom/prometheus:v3.17.0@sha256:a6f2ddb4d32d78318cb4b13444db5bc15121785be19b74599ae1067a9a20761c'
}
$tunnelSourceImages = [ordered]@{
    cloudflared = 'cloudflare/cloudflared:2026.12.2@sha256:1984c699f48667554b8249e4f4953bf3d217ec20a9f6974a3770fb79712087e4'
}
$kyvernoVersion = 'v1.20.0'
$kyvernoChartVersion = '3.10.0'
$kyvernoChartSha256 = '55961392dc0821eb367323f0e9585c061dd4407ef7ada921bd56ea1642c2a301'
$kyvernoChartUrl = 'https://github.com/kyverno/kyverno/releases/download/v1.20.0/kyverno-3.10.0.tgz'
$trivyVersion = '0.61.1'
$trivyImage = 'ghcr.io/aquasecurity/trivy:0.61.1@sha256:70d578bceabb5afe0412b794ab857c4c69f2d176a5d86b98828f5ac52a352e74'
$argocdVersion = 'v3.6.7'
$argocdExpectedSignedDigest = 'sha256:a7a33ec4006a976e962585ba7333777e5c065ba92e7860b4d5f8a91f6e826910'
$argocdSourceImage = "quay.io/argoproj/argocd:$argocdVersion"
$kyvernoSourceImages = [ordered]@{
    'kyverno/background-controller' = "reg.kyverno.io/kyverno/background-controller:$kyvernoVersion"
    'kyverno/cleanup-controller' = "reg.kyverno.io/kyverno/cleanup-controller:$kyvernoVersion"
    'kyverno/kyverno' = "reg.kyverno.io/kyverno/kyverno:$kyvernoVersion"
    'kyverno/kyverno-cli' = "reg.kyverno.io/kyverno/kyverno-cli:$kyvernoVersion"
    'kyverno/kyvernopre' = "reg.kyverno.io/kyverno/kyvernopre:$kyvernoVersion"
    'kyverno/readiness-checker' = "ghcr.io/kyverno/readiness-checker:$kyvernoVersion"
    'kyverno/reports-controller' = "reg.kyverno.io/kyverno/reports-controller:$kyvernoVersion"
}

if ($SelfTest) {
    $verificationFixture = @(
        'Verification for quay.io/example/image:v1 --',
        'The following checks were performed on each of these signatures:',
        ' - The cosign claims were validated',
        '[{"critical":{"image":{"docker-manifest-digest":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},"type":"https://sigstore.dev/cosign/sign/v1"}}]',
        'The code-signing certificate was verified using trusted certificate authority certificates.'
    )
    $parsedVerificationFixture = ConvertFrom-QsCosignVerification -Output $verificationFixture -SourceImage 'quay.io/example/image:v1'
    if ($parsedVerificationFixture.Count -ne 1 -or
        $parsedVerificationFixture[0].critical.image.'docker-manifest-digest' -notmatch '^sha256:[0-9a-f]{64}$') {
        throw 'Self-test failed: Cosign verification JSON after its text summary was not extracted.'
    }
    $malformedVerificationRejected = $false
    try {
        ConvertFrom-QsCosignVerification -Output @('Verification failed without a JSON payload.') -SourceImage 'quay.io/example/image:v1' | Out-Null
    } catch { $malformedVerificationRejected = $true }
    if (-not $malformedVerificationRejected) { throw 'Self-test failed: Cosign output without a signature array was accepted.' }

    $kyvernoWebhookFinding = [pscustomobject]@{
        AVDID = 'AVD-KSV-0114'
        Severity = 'CRITICAL'
        Message = 'ClusterRole ''kyverno:admission-controller:core'' should not have access to resources ["mutatingwebhookconfigurations", "validatingwebhookconfigurations"] for verbs ["create", "update", "patch", "delete", "deletecollection", "impersonate", "*"]'
    }
    $kyvernoReportFixture = @{ Results = @(@{ Misconfigurations = @($kyvernoWebhookFinding) }) } | ConvertTo-Json -Depth 8
    $kyvernoGate = Test-QsKyvernoTrivyConfigGate -JsonOutput ("INFO Trivy scan started`n$kyvernoReportFixture`nINFO scan complete")
    if ($kyvernoGate.ScopedExceptionCount -ne 1) { throw 'Self-test failed: the exact Kyverno webhook RBAC finding was not recognized.' }
    $unrelatedFinding = [pscustomobject]@{ AVDID = 'AVD-KSV-0999'; Severity = 'CRITICAL'; Message = 'unrelated critical finding' }
    $unrelatedFindingRejected = $false
    try {
        Test-QsKyvernoTrivyConfigGate -JsonOutput (@{ Results = @(@{ Misconfigurations = @($kyvernoWebhookFinding, $unrelatedFinding) }) } | ConvertTo-Json -Depth 8 -Compress) | Out-Null
    } catch { $unrelatedFindingRejected = $true }
    if (-not $unrelatedFindingRejected) { throw 'Self-test failed: an unrelated CRITICAL finding passed the Kyverno chart gate.' }

    $authSelfTestPath = Join-Path ([IO.Path]::GetTempPath()) ("qshield-registry-auth-selftest-$([guid]::NewGuid().ToString('N')).json")
    try {
        Set-QsRegistryAuthConfig -Path $authSelfTestPath -Registry 'registry.example.test' -Password 'test-password'
        $authSelfTestConfig = Get-Content -LiteralPath $authSelfTestPath -Raw | ConvertFrom-Json
        $authSelfTestValue = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($authSelfTestConfig.auths.'registry.example.test'.auth))
        if ($authSelfTestValue -ne 'AWS:test-password' -or
            $authSelfTestConfig.PSObject.Properties['credsStore'] -or
            $authSelfTestConfig.PSObject.Properties['credHelpers']) {
            throw 'Self-test failed: registry auth config must contain the exact auth and omit credential helpers.'
        }
    } finally {
        Remove-Item -LiteralPath $authSelfTestPath -Force -ErrorAction SilentlyContinue
    }
    if ($null -ne (Get-QsEcrScanGateResult 'PENDING' $null ([pscustomobject]@{}))) {
        throw 'Self-test failed: a pending ECR scan was accepted.'
    }
    if ($null -eq (Get-QsEcrScanGateResult 'COMPLETE' '2026-12-09T00:00:00Z' ([pscustomobject]@{ LOW = 1; MEDIUM = 2 }))) {
        throw 'Self-test failed: a completed scan without HIGH/CRITICAL findings was rejected.'
    }
    if ($null -eq (Get-QsEcrScanGateResult 'ACTIVE' '2026-12-09T00:00:00Z' ([pscustomobject]@{ LOW = 1 }))) {
        throw 'Self-test failed: an active scan with available clean findings was rejected.'
    }
    if ($null -ne (Get-QsEcrScanGateResult 'ACTIVE' $null ([pscustomobject]@{ LOW = 1 }))) {
        throw 'Self-test failed: an active scan without a completion timestamp was accepted.'
    }
    $rejected = $false
    try { Get-QsEcrScanGateResult 'ACTIVE' '2026-12-09T00:00:00Z' ([pscustomobject]@{ HIGH = 1 }) | Out-Null } catch { $rejected = $true }
    if (!$rejected) { throw 'Self-test failed: a HIGH finding was accepted.' }
    $rejected = $false
    try { Get-QsEcrScanGateResult 'COMPLETE' '2026-12-09T00:00:00Z' ([pscustomobject]@{ CRITICAL = 1 }) | Out-Null } catch { $rejected = $true }
    if (!$rejected) { throw 'Self-test failed: a CRITICAL finding was accepted.' }
    $rejected = $false
    try { Get-QsEcrScanGateResult 'COMPLETE' '2026-12-09T00:00:00Z' $null | Out-Null } catch { $rejected = $true }
    if (!$rejected) { throw 'Self-test failed: missing scan findings were accepted.' }
    if ('qs-20261209123456-0123456789ab-01234567' -notmatch '^qs-\d{14}-[0-9a-f]{7,12}-[0-9a-f]{8}$' -or
        'latest' -match '^qs-\d{14}-[0-9a-f]{7,12}-[0-9a-f]{8}$') {
        throw 'Self-test failed: ECR release tag validation is incorrect.'
    }
    if (@($monitoringSourceImages.Keys | Sort-Object) -join ',' -ne 'grafana,prometheus' -or
        $monitoringSourceImages.grafana -ne 'grafana/grafana:13.4.0@sha256:0dcf4655bb133fe9f477dadc16c89b28d3da234b4598221ea693c391ac0d68b2' -or
        $monitoringSourceImages.prometheus -ne 'prom/prometheus:v3.17.0@sha256:a6f2ddb4d32d78318cb4b13444db5bc15121785be19b74599ae1067a9a20761c') {
        throw 'Self-test failed: Grafana and Prometheus sources must be digest-pinned.'
    }
    if (@($tunnelSourceImages.Keys) -join ',' -ne 'cloudflared' -or
        $tunnelSourceImages.cloudflared -notmatch '^cloudflare/cloudflared:2026\.12\.2@sha256:1984c699f48667554b8249e4f4953bf3d217ec20a9f6974a3770fb79712087e4$') {
        throw 'Self-test failed: Cloudflare Tunnel source image must match its pinned multi-architecture digest.'
    }
    $expectedKyvernoImages = @(
        'kyverno/background-controller', 'kyverno/cleanup-controller', 'kyverno/kyverno',
        'kyverno/kyverno-cli', 'kyverno/kyvernopre', 'kyverno/readiness-checker', 'kyverno/reports-controller'
    )
    if (@($kyvernoSourceImages.Keys | Sort-Object) -join ',' -ne (@($expectedKyvernoImages | Sort-Object) -join ',') -or
        @($kyvernoSourceImages.Values | Where-Object { $_ -notmatch "^(reg\.kyverno\.io|ghcr\.io)/kyverno/[a-z-]+:$kyvernoVersion$" }).Count -ne 0) {
        throw 'Self-test failed: Kyverno 1.20.0 chart images must be an exact, version-pinned set.'
    }
    if ($kyvernoChartVersion -ne '3.10.0' -or $kyvernoChartSha256 -notmatch '^[0-9a-f]{64}$' -or
        $kyvernoChartUrl -ne 'https://github.com/kyverno/kyverno/releases/download/v1.20.0/kyverno-3.10.0.tgz') {
        throw 'Self-test failed: Kyverno chart source must remain pinned to its official release checksum.'
    }
    if ($trivyVersion -ne '0.61.1' -or
        $trivyImage -ne 'ghcr.io/aquasecurity/trivy:0.61.1@sha256:70d578bceabb5afe0412b794ab857c4c69f2d176a5d86b98828f5ac52a352e74') {
        throw 'Self-test failed: Trivy must use the pinned official linux/amd64 image digest.'
    }
    if ($argocdVersion -ne 'v3.6.7' -or $argocdSourceImage -ne 'quay.io/argoproj/argocd:v3.6.7' -or
        $argocdExpectedSignedDigest -ne 'sha256:a7a33ec4006a976e962585ba7333777e5c065ba92e7860b4d5f8a91f6e826910') {
        throw 'Self-test failed: Argo CD source image must remain pinned to the documented release.'
    }
    Write-Output 'AWS ECR scan gate self-tests passed.'
    return
}

if ([string]::IsNullOrWhiteSpace($Region)) {
    throw 'Region is required. Confirm the AWS Project assigned Region, then pass it with -Region.'
}
if ($ExpectedAccountId -notmatch '^\d{12}$') { throw 'ExpectedAccountId must be a 12-digit AWS account ID.' }
if (($Publish -and -not [string]::IsNullOrWhiteSpace($ExistingTag)) -or
    (-not $Publish -and [string]::IsNullOrWhiteSpace($ExistingTag))) {
    throw 'Choose exactly one mode: -Publish to build/push, or -ExistingTag to verify an already published release without pushing.'
}
if ($GenerateSboms -and [string]::IsNullOrWhiteSpace($OutputPath)) {
    throw '-GenerateSboms requires -OutputPath so the SBOM hashes can be recorded in the publisher report.'
}

$requiredCommands = @('terraform', 'aws', 'docker', 'cosign', 'helm')
if ($Publish) { $requiredCommands += @('skaffold', 'git') }
foreach ($command in $requiredCommands) {
    if (-not (Get-Command $command -ErrorAction SilentlyContinue)) {
        throw "Required command is unavailable: $command"
    }
}
$activeErrorPreference = $ErrorActionPreference
try {
    $ErrorActionPreference = 'Continue'
    $trivyVersionOutput = & docker run --rm $trivyImage --version 2>&1
    $trivyVersionExitCode = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $activeErrorPreference
}
if ($trivyVersionExitCode -ne 0 -or ($trivyVersionOutput -join [Environment]::NewLine) -notmatch "(?m)^Version:\s*$([regex]::Escape($trivyVersion))\s*$") {
    throw "Docker/Trivy preflight failed. Start Docker Desktop and verify the Linux engine with 'docker info'. Output: $($trivyVersionOutput | Out-String)"
}
$buildxVersion = (& docker buildx version 2>&1) -join ' '
if ($LASTEXITCODE -ne 0 -or $buildxVersion -notmatch 'github\.com/docker/buildx v[0-9]+\.[0-9]+\.[0-9]+') {
    throw 'A working Docker Buildx plugin is required for Argo CD manifest inspection and copying.'
}

$repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if ($Publish) { Assert-QsCleanSourceWorkingTree -RepositoryRoot $repoRoot }
$reportPath = $null
$sbomDirectoryPath = $null
if ($OutputPath) {
    $reportPath = [System.IO.Path]::GetFullPath($OutputPath)
    $repoPrefix = $repoRoot.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    if ([string]::Equals($reportPath, $repoRoot, [StringComparison]::OrdinalIgnoreCase) -or
        $reportPath.StartsWith($repoPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Publisher report path must be outside the repository.'
    }
    if ([IO.Path]::GetExtension($reportPath) -cne '.json') { throw 'Publisher report path must end in .json.' }
    if (Test-Path -LiteralPath $reportPath) { throw "Refusing to overwrite publisher report: $reportPath" }
    $reportParent = [IO.Path]::GetDirectoryName($reportPath)
    if (!(Test-Path -LiteralPath $reportParent -PathType Container)) { throw "Publisher report parent must already exist: $reportParent" }
    $ancestor = Get-Item -LiteralPath $reportParent -Force
    while ($ancestor) {
        if (($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Publisher report cannot be written through a junction or symbolic link: $($ancestor.FullName)"
        }
        $parentPath = [IO.Directory]::GetParent($ancestor.FullName)
        $ancestor = if ($parentPath) { Get-Item -LiteralPath $parentPath.FullName -Force } else { $null }
    }
    if ($GenerateSboms) {
        $sbomDirectoryPath = "$reportPath.sboms"
        if (Test-Path -LiteralPath $sbomDirectoryPath) { throw "Refusing to overwrite SBOM directory: $sbomDirectoryPath" }
        if ($sbomDirectoryPath.StartsWith($repoPrefix, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'SBOM output directory must be outside the repository.'
        }
    }
}
$terraformRoot = Join-Path $repoRoot 'terraform\aws\01-persistent'
$microservicesJson = & terraform "-chdir=$terraformRoot" output -json microservice_repository_urls
if ($LASTEXITCODE -ne 0) { throw 'Could not read microservice_repository_urls from the persistent Terraform state.' }
$repositories = $microservicesJson | ConvertFrom-Json
$monitoringJson = & terraform "-chdir=$terraformRoot" output -json monitoring_repository_urls
if ($LASTEXITCODE -ne 0) { throw 'Could not read monitoring_repository_urls from the persistent Terraform state.' }
$monitoringRepositories = $monitoringJson | ConvertFrom-Json
$tunnelJson = & terraform "-chdir=$terraformRoot" output -json tunnel_repository_urls
if ($LASTEXITCODE -ne 0) { throw 'Could not read tunnel_repository_urls from the persistent Terraform state.' }
$tunnelRepositories = $tunnelJson | ConvertFrom-Json
$pqcJson = & terraform "-chdir=$terraformRoot" output -json pqc_repository_urls
if ($LASTEXITCODE -ne 0) { throw 'Could not read pqc_repository_urls from the persistent Terraform state.' }
$pqcRepositories = $pqcJson | ConvertFrom-Json
$kyvernoJson = & terraform "-chdir=$terraformRoot" output -json kyverno_repository_urls
if ($LASTEXITCODE -ne 0) { throw 'Could not read kyverno_repository_urls from the persistent Terraform state.' }
$kyvernoRepositories = $kyvernoJson | ConvertFrom-Json
$kyvernoChartRepository = (& terraform "-chdir=$terraformRoot" output -raw kyverno_chart_repository_url).Trim()
if ($LASTEXITCODE -ne 0) { throw 'Could not read kyverno_chart_repository_url from the persistent Terraform state.' }
$argocdRepository = (& terraform "-chdir=$terraformRoot" output -raw argocd_repository_url).Trim()
if ($LASTEXITCODE -ne 0) { throw 'Could not read argocd_repository_url from the persistent Terraform state.' }
$orchestrator = (& terraform "-chdir=$terraformRoot" output -raw orchestrator_repository_url).Trim()
if ($LASTEXITCODE -ne 0) { throw 'Could not read orchestrator_repository_url from the persistent Terraform state.' }

$expectedRepositories = @(
    'cartservice', 'checkoutservice', 'currencyservice', 'emailservice', 'frontend',
    'paymentservice', 'productcatalogservice', 'recommendationservice', 'redis', 'shippingservice'
)
$expectedMonitoringRepositories = @('grafana', 'prometheus')
$expectedTunnelRepositories = @('cloudflared')
$expectedPqcRepositories = @('pqc-nginx')
$expectedKyvernoRepositories = @($kyvernoSourceImages.Keys)
$actualRepositoryNames = @($repositories.PSObject.Properties.Name | Sort-Object) -join ','
$requiredRepositoryNames = @($expectedRepositories | Sort-Object) -join ','
if ($actualRepositoryNames -ne $requiredRepositoryNames) {
    throw 'Terraform output does not contain the exact expected ten microservice ECR repositories.'
}
$actualMonitoringNames = @($monitoringRepositories.PSObject.Properties.Name | Sort-Object) -join ','
if ($actualMonitoringNames -ne (@($expectedMonitoringRepositories | Sort-Object) -join ',')) {
    throw 'Terraform output does not contain the exact Grafana and Prometheus ECR repositories.'
}
$actualTunnelNames = @($tunnelRepositories.PSObject.Properties.Name | Sort-Object) -join ','
if ($actualTunnelNames -ne (@($expectedTunnelRepositories | Sort-Object) -join ',')) {
    throw 'Terraform output does not contain the exact Cloudflare Tunnel ECR repository.'
}
$actualPqcNames = @($pqcRepositories.PSObject.Properties.Name | Sort-Object) -join ','
if ($actualPqcNames -ne (@($expectedPqcRepositories | Sort-Object) -join ',')) {
    throw 'Terraform output does not contain the exact PQC NGINX ECR repository.'
}
$actualKyvernoNames = @($kyvernoRepositories.PSObject.Properties.Name | Sort-Object) -join ','
if ($actualKyvernoNames -ne (@($expectedKyvernoRepositories | Sort-Object) -join ',')) {
    throw 'Terraform output does not contain the exact seven Kyverno ECR repositories.'
}

$allRepositories = @{}
foreach ($name in $expectedRepositories) { $allRepositories[$name] = [string]$repositories.PSObject.Properties[$name].Value }
foreach ($name in $expectedMonitoringRepositories) { $allRepositories[$name] = [string]$monitoringRepositories.PSObject.Properties[$name].Value }
foreach ($name in $expectedTunnelRepositories) { $allRepositories[$name] = [string]$tunnelRepositories.PSObject.Properties[$name].Value }
foreach ($name in $expectedPqcRepositories) { $allRepositories[$name] = [string]$pqcRepositories.PSObject.Properties[$name].Value }
foreach ($name in $expectedKyvernoRepositories) { $allRepositories[$name] = [string]$kyvernoRepositories.PSObject.Properties[$name].Value }
$allRepositories['ai-agent-orchestrator'] = $orchestrator
$allRepositories['argocd'] = $argocdRepository
$chartMatch = [regex]::Match($kyvernoChartRepository, '^([0-9]{12})\.dkr\.ecr\.([a-z0-9-]+)\.amazonaws\.com/quantumshield/kyverno$')
if (-not $chartMatch.Success -or $chartMatch.Groups[1].Value -ne $ExpectedAccountId -or $chartMatch.Groups[2].Value -ne $Region) {
    throw "Unexpected Kyverno chart ECR repository URL: $kyvernoChartRepository"
}
foreach ($entry in $allRepositories.GetEnumerator()) {
    $match = [regex]::Match($entry.Value, '^([0-9]{12})\.dkr\.ecr\.([a-z0-9-]+)\.amazonaws\.com/quantumshield/([a-z0-9/-]+)$')
    if (-not $match.Success -or $match.Groups[1].Value -ne $ExpectedAccountId -or
        $match.Groups[2].Value -ne $Region -or $match.Groups[3].Value -ne $entry.Key) {
        throw "Unexpected ECR repository URL for '$($entry.Key)': $($entry.Value)"
    }
}

$caller = (& aws sts get-caller-identity --region $Region --output json | ConvertFrom-Json)
if ($LASTEXITCODE -ne 0) { throw 'AWS caller identity check failed.' }
if ($caller.Account -ne $ExpectedAccountId) {
    throw "AWS caller account $($caller.Account) differs from expected account $ExpectedAccountId."
}

$registry = "$ExpectedAccountId.dkr.ecr.$Region.amazonaws.com"
$repositoryPrefix = "$registry/quantumshield"
if ($Publish) {
    $buildNonce = [guid]::NewGuid().ToString('N').Substring(0, 8)
    $sourceCommit = (& git -C $repoRoot rev-parse HEAD).Trim()
    if ($LASTEXITCODE -ne 0 -or $sourceCommit -notmatch '^[0-9a-f]{40}$') { throw 'Could not determine the full source Git commit.' }
    $revision = $sourceCommit.Substring(0, 12)
    $tag = 'qs-' + (Get-Date).ToUniversalTime().ToString('yyyyMMddHHmmss') + "-$revision-$buildNonce"
} else {
    if ($ExistingTag -notmatch '^qs-\d{14}-[0-9a-f]{7,12}-[0-9a-f]{8}$') { throw 'ExistingTag must be a release tag emitted by this publisher.' }
    $tag = $ExistingTag
    $tagRevision = [regex]::Match($tag, '^qs-\d{14}-([0-9a-f]{7,12})-[0-9a-f]{8}$').Groups[1].Value
    $resolvedCommit = & git -C $repoRoot rev-parse "$tagRevision^{commit}" 2>&1
    if ($LASTEXITCODE -ne 0 -or ([string]$resolvedCommit).Trim() -notmatch '^[0-9a-f]{40}$' -or
        -not ([string]$resolvedCommit).Trim().StartsWith($tagRevision)) {
        throw 'Could not resolve the publisher tag source commit locally; fetch the exact source commit before generating a signed release.'
    }
    $sourceCommit = ([string]$resolvedCommit).Trim()
}
Write-Host "ECR release tag: $tag"

$previousDockerConfig = $env:DOCKER_CONFIG
$previousHelmRegistryConfig = $env:HELM_REGISTRY_CONFIG
$temporaryDirectory = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar)
$authConfigRoot = Join-Path $temporaryDirectory "quantumshield-ecr-auth-$([guid]::NewGuid().ToString('N'))"
$dockerConfigDirectory = Join-Path $authConfigRoot 'docker'
$helmRegistryConfig = Join-Path $authConfigRoot 'helm-registry.json'
$sourceDockerConfig = if ([string]::IsNullOrWhiteSpace($previousDockerConfig)) {
    Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile)) '.docker'
} else {
    [IO.Path]::GetFullPath($previousDockerConfig)
}
try {
New-Item -ItemType Directory -Path $authConfigRoot | Out-Null
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    $ownerOnly = [IO.UnixFileMode]::UserRead -bor [IO.UnixFileMode]::UserWrite -bor [IO.UnixFileMode]::UserExecute
    [IO.File]::SetUnixFileMode($authConfigRoot, $ownerOnly)
} else {
    $authDirectoryAcl = Get-Acl -LiteralPath $authConfigRoot
    $authDirectoryAcl.SetAccessRuleProtection($true, $false)
    $currentUserRule = [Security.AccessControl.FileSystemAccessRule]::new(
        [Security.Principal.WindowsIdentity]::GetCurrent().User,
        [Security.AccessControl.FileSystemRights]::FullControl,
        [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit,
        [Security.AccessControl.PropagationFlags]::None,
        [Security.AccessControl.AccessControlType]::Allow
    )
    $authDirectoryAcl.SetAccessRule($currentUserRule)
    Set-Acl -LiteralPath $authConfigRoot -AclObject $authDirectoryAcl
}
New-Item -ItemType Directory -Path $dockerConfigDirectory | Out-Null
$sourceDockerSettingsPath = Join-Path $sourceDockerConfig 'config.json'
if (Test-Path -LiteralPath $sourceDockerSettingsPath -PathType Leaf) {
    $dockerSettings = Get-Content -LiteralPath $sourceDockerSettingsPath -Raw | ConvertFrom-Json
    foreach ($credentialField in @('auths', 'credsStore', 'credHelpers')) {
        $dockerSettings.PSObject.Properties.Remove($credentialField)
    }
    [IO.File]::WriteAllText(
        (Join-Path $dockerConfigDirectory 'config.json'),
        ($dockerSettings | ConvertTo-Json -Depth 100),
        [Text.UTF8Encoding]::new($false)
    )
}
foreach ($configDirectory in @('contexts', 'buildx')) {
    $sourcePath = Join-Path $sourceDockerConfig $configDirectory
    if (Test-Path -LiteralPath $sourcePath -PathType Container) {
        Copy-Item -LiteralPath $sourcePath -Destination (Join-Path $dockerConfigDirectory $configDirectory) -Recurse
    }
}
$env:DOCKER_CONFIG = $dockerConfigDirectory
$env:HELM_REGISTRY_CONFIG = $helmRegistryConfig
$kyvernoVerifiedSources = [ordered]@{}
$registryPassword = & aws ecr get-login-password --region $Region
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($registryPassword)) { throw 'Could not obtain an ECR login token.' }
Set-QsRegistryAuthConfig -Path (Join-Path $dockerConfigDirectory 'config.json') -Registry $registry -Password $registryPassword
Set-QsRegistryAuthConfig -Path $helmRegistryConfig -Registry $registry -Password $registryPassword
$registryPassword = $null

$chartDirectory = Join-Path $repoRoot '.artifacts'
New-Item -ItemType Directory -Force $chartDirectory | Out-Null
$chartPackage = Join-Path $chartDirectory "kyverno-$kyvernoChartVersion.tgz"
if (Test-Path -LiteralPath $chartPackage) { Remove-Item -LiteralPath $chartPackage }
$argocdVerificationResult = Invoke-QsCosignVerify -DockerConfig $previousDockerConfig -Arguments @(
    'verify', $argocdSourceImage,
    '--certificate-identity-regexp', '^https://github.com/argoproj/argo-cd/.github/workflows/image-reuse\.yaml@refs/tags/v3\.6\.7$',
    '--certificate-oidc-issuer', 'https://token.actions.githubusercontent.com',
    '--certificate-github-workflow-repository', 'argoproj/argo-cd'
)
$argocdVerification = $argocdVerificationResult.Output
if ($argocdVerificationResult.ExitCode -ne 0) { throw "Cosign verification failed for Argo CD source image ${argocdSourceImage}: $($argocdVerification | Out-String)" }
$argocdSignatures = ConvertFrom-QsCosignVerification -Output $argocdVerification -SourceImage $argocdSourceImage
$argocdSourceDigests = @($argocdSignatures | ForEach-Object { $_.critical.image.'docker-manifest-digest' } | Where-Object { $_ -match '^sha256:[0-9a-f]{64}$' } | Select-Object -Unique)
if ($argocdSourceDigests.Count -ne 1 -or $argocdSourceDigests[0] -ne $argocdExpectedSignedDigest) {
    throw 'Cosign did not verify the pinned Argo CD v3.6.7 source digest.'
}
$argocdSourceDigestImage = "quay.io/argoproj/argocd@$($argocdSourceDigests[0])"
$argocdManifestOutput = & docker buildx imagetools inspect --raw $argocdSourceDigestImage 2>&1
if ($LASTEXITCODE -ne 0) { throw "Could not inspect the Cosign-verified Argo CD manifest: $($argocdManifestOutput | Out-String)" }
try { $argocdManifest = ($argocdManifestOutput -join [Environment]::NewLine) | ConvertFrom-Json } catch { throw 'Docker Buildx returned invalid Argo CD manifest JSON.' }
$argocdPlatformDigests = @($argocdManifest.manifests | Where-Object { $_.platform.os -eq 'linux' -and $_.platform.architecture -eq 'amd64' } | ForEach-Object { $_.digest } | Where-Object { $_ -match '^sha256:[0-9a-f]{64}$' } | Select-Object -Unique)
if ($argocdManifest.manifests) {
    if ($argocdPlatformDigests.Count -ne 1) { throw 'The signed Argo CD image must contain exactly one linux/amd64 manifest.' }
    $argocdExpectedCopyDigest = $argocdPlatformDigests[0]
} else {
    $argocdExpectedCopyDigest = $argocdSourceDigests[0]
}
if ($Publish) {
    Invoke-WebRequest -Uri $kyvernoChartUrl -OutFile $chartPackage
    if ((Get-FileHash -LiteralPath $chartPackage -Algorithm SHA256).Hash.ToLowerInvariant() -ne $kyvernoChartSha256) {
        throw 'The Kyverno chart release package checksum did not match the pinned value.'
    }
    $chartMetadata = & helm show chart $chartPackage
    $chartMetadataText = $chartMetadata -join [Environment]::NewLine
    if ($LASTEXITCODE -ne 0 -or $chartMetadataText -notmatch '(?m)^name:\s*["'']?kyverno["'']?\s*$' -or
        $chartMetadataText -notmatch '(?m)^version:\s*["'']?3\.10\.0["'']?\s*$' -or $chartMetadataText -notmatch '(?m)^appVersion:\s*["'']?v1\.20\.0["'']?\s*$') {
        throw 'The pinned Kyverno chart metadata did not match the expected chart and application versions.'
    }
    $renderedChart = & helm template kyverno $chartPackage --namespace kyverno --include-crds `
        --set crds.migration.enabled=false `
        --set backgroundController.enabled=false `
        --set cleanupController.enabled=false 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Could not render the pinned Kyverno chart: $($renderedChart | Out-String)" }
    $chartRenderedManifest = Join-Path $chartDirectory "kyverno-$kyvernoChartVersion-rendered-$([guid]::NewGuid().ToString('N')).yaml"
    try {
        [IO.File]::WriteAllText($chartRenderedManifest, ($renderedChart -join [Environment]::NewLine), [Text.UTF8Encoding]::new($false))
        $chartScan = Invoke-QsTrivyConfigScan -ManifestPath $chartRenderedManifest
        if ($chartScan.ExitCode -notin @(0, 1)) { throw "Kyverno rendered chart Trivy scanner failed: $($chartScan.Output | Out-String)" }
        $chartGate = Test-QsKyvernoTrivyConfigGate -JsonOutput ($chartScan.Output -join [Environment]::NewLine)
    } finally {
        Remove-Item -LiteralPath $chartRenderedManifest -Force -ErrorAction SilentlyContinue
    }
    $existingChartResult = Invoke-QsAwsCli -Arguments @(
        'ecr', 'describe-images', '--region', $Region, '--repository-name', 'quantumshield/kyverno',
        '--image-ids', "imageTag=$kyvernoChartVersion", '--output', 'json'
    )
    if ($existingChartResult.ExitCode -eq 0) {
        $chartMetadataEcr = ($existingChartResult.Output -join [Environment]::NewLine) | ConvertFrom-Json
        if ($chartMetadataEcr.imageDetails.Count -ne 1 -or $chartMetadataEcr.imageDetails[0].artifactMediaType -ne 'application/vnd.cncf.helm.config.v1+json') {
            throw 'The existing immutable Kyverno chart tag is not a Helm OCI artifact.'
        }
    } elseif (($existingChartResult.Output | Out-String) -match 'ImageNotFoundException') {
        $chartPushResult = Invoke-QsHelm -Arguments @('push', $chartPackage, "oci://$registry/quantumshield")
        if ($chartPushResult.ExitCode -ne 0) { throw "Could not publish the pinned Kyverno chart to ECR: $($chartPushResult.Output | Out-String)" }
    } else {
        throw "Could not inspect the immutable Kyverno chart tag: $($existingChartResult.Output | Out-String)"
    }
    Get-QsVerifiedEcrChart -ChartPackage $chartPackage -Registry $registry -ChartVersion $kyvernoChartVersion `
        -ExpectedSha256 $kyvernoChartSha256 -Destination $chartDirectory
    $argocdReleaseImage = "$($allRepositories.argocd):$tag"
    $argocdDockerfile = Join-Path $repoRoot 'src/argocd/Dockerfile'
    $argocdBuild = Invoke-QsDocker -Arguments @(
        'build', '--pull', '--no-cache', '--platform', 'linux/amd64', '--tag', $argocdReleaseImage,
        '--file', $argocdDockerfile, (Join-Path $repoRoot 'src/argocd')
    )
    if ($argocdBuild.ExitCode -ne 0) { throw 'Could not build the Argo CD derivative from its Cosign-verified source and updated Ubuntu packages.' }
    $argocdPush = Invoke-QsDocker -Arguments @('push', $argocdReleaseImage)
    if ($argocdPush.ExitCode -ne 0) { throw 'Could not publish the derived Argo CD image to ECR.' }
    $argocdRepositoryDigest = & aws ecr describe-images --region $Region --repository-name 'quantumshield/argocd' --image-ids "imageTag=$tag" --query 'imageDetails[0].imageDigest' --output text
    if ($LASTEXITCODE -ne 0 -or $argocdRepositoryDigest -notmatch '^sha256:[0-9a-f]{64}$') { throw 'Could not resolve the derived Argo CD ECR manifest digest.' }
} else {
    Get-QsVerifiedEcrChart -ChartPackage $chartPackage -Registry $registry -ChartVersion $kyvernoChartVersion `
        -ExpectedSha256 $kyvernoChartSha256 -Destination $chartDirectory
    $renderedChart = & helm template kyverno $chartPackage --namespace kyverno --include-crds `
        --set crds.migration.enabled=false `
        --set backgroundController.enabled=false `
        --set cleanupController.enabled=false 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Could not render the pinned Kyverno chart: $($renderedChart | Out-String)" }
    $chartRenderedManifest = Join-Path $chartDirectory "kyverno-$kyvernoChartVersion-rendered-$([guid]::NewGuid().ToString('N')).yaml"
    try {
        [IO.File]::WriteAllText($chartRenderedManifest, ($renderedChart -join [Environment]::NewLine), [Text.UTF8Encoding]::new($false))
        $chartScan = Invoke-QsTrivyConfigScan -ManifestPath $chartRenderedManifest
        if ($chartScan.ExitCode -notin @(0, 1)) { throw "Kyverno rendered chart Trivy scanner failed: $($chartScan.Output | Out-String)" }
        $chartGate = Test-QsKyvernoTrivyConfigGate -JsonOutput ($chartScan.Output -join [Environment]::NewLine)
    } finally {
        Remove-Item -LiteralPath $chartRenderedManifest -Force -ErrorAction SilentlyContinue
    }
}
$chartMetadataEcr = & aws ecr describe-images --region $Region --repository-name 'quantumshield/kyverno' --image-ids "imageTag=$kyvernoChartVersion" --output json 2>&1
if ($LASTEXITCODE -ne 0) { throw "Could not inspect the Kyverno chart artifact in ECR: $($chartMetadataEcr | Out-String)" }
$chartMetadataEcr = ($chartMetadataEcr -join [Environment]::NewLine) | ConvertFrom-Json
if ($chartMetadataEcr.imageDetails.Count -ne 1 -or $chartMetadataEcr.imageDetails[0].artifactMediaType -ne 'application/vnd.cncf.helm.config.v1+json') {
    throw 'ECR does not report the pinned Kyverno artifact as a Helm OCI chart.'
}

if ($Publish) {

    $artifactPath = Join-Path (Split-Path $PSScriptRoot -Parent) ".artifacts/aws-images-$tag.json"
    New-Item -ItemType Directory -Force (Split-Path $artifactPath -Parent) | Out-Null
    $serviceImages = @(
        'redis', 'grafana', 'emailservice', 'productcatalogservice', 'recommendationservice', 'shippingservice',
        'checkoutservice', 'paymentservice', 'currencyservice', 'cartservice', 'frontend'
    )
    $skaffoldArgs = @('build', '--push', '--cache-artifacts=false', '--tag', $tag, '--default-repo', $repositoryPrefix, '--file-output', $artifactPath) +
        @($serviceImages | ForEach-Object { "--build-image=$($_)" })
    Push-Location $repoRoot
    try { & skaffold @skaffoldArgs } finally { Pop-Location }
    if ($LASTEXITCODE -ne 0) { throw 'Skaffold failed while building or pushing the Boutique images.' }

    $prometheusReleaseImage = "$($allRepositories['prometheus']):$tag"
    $prometheusBuild = Invoke-QsDocker -Arguments @(
        'buildx', 'build', '--platform', 'linux/amd64', '--provenance=false',
        '--file', (Join-Path $repoRoot 'src/prometheus/Dockerfile'),
        '--tag', $prometheusReleaseImage, '--push', (Join-Path $repoRoot 'src/prometheus')
    )
    if ($prometheusBuild.ExitCode -ne 0) { throw 'Prometheus distroless image build or push failed.' }

    # Skaffold already builds and pushes Grafana from src/grafana/Dockerfile
    # above, applying the pinned Alpine package updates. Do not push the
    # unmodified upstream image to the same immutable release tag a second time.

    foreach ($name in $expectedTunnelRepositories) {
        $sourceImage = $tunnelSourceImages[$name]
        & docker pull --platform linux/amd64 $sourceImage
        if ($LASTEXITCODE -ne 0) { throw 'Could not pull the pinned Cloudflare Tunnel source image for linux/amd64.' }
        & docker tag $sourceImage "$($allRepositories[$name]):$tag"
        if ($LASTEXITCODE -ne 0) { throw 'Could not tag the Cloudflare Tunnel source image for ECR.' }
        & docker push "$($allRepositories[$name]):$tag"
        if ($LASTEXITCODE -ne 0) { throw 'Could not push the Cloudflare Tunnel image to ECR.' }
    }

    $previousCosignRepository = $env:COSIGN_REPOSITORY
    $env:COSIGN_REPOSITORY = 'ghcr.io/kyverno/signatures'
    try {
        foreach ($name in $expectedKyvernoRepositories) {
            $sourceImage = $kyvernoSourceImages[$name]
            $verificationResult = Invoke-QsCosignVerify -DockerConfig $previousDockerConfig -Arguments @(
                'verify', $sourceImage,
                '--certificate-identity-regexp', "^https://github.com/kyverno/kyverno/.github/workflows/release-publish\.yaml@refs/tags/$kyvernoVersion$",
                '--certificate-oidc-issuer', 'https://token.actions.githubusercontent.com',
                '--certificate-github-workflow-repository', 'kyverno/kyverno'
            )
            $verificationOutput = $verificationResult.Output
            if ($verificationResult.ExitCode -ne 0) { throw "Cosign verification failed for Kyverno source image ${sourceImage}: $($verificationOutput | Out-String)" }
            $verifiedSignatures = ConvertFrom-QsCosignVerification -Output $verificationOutput -SourceImage $sourceImage
            $sourceDigests = @($verifiedSignatures | ForEach-Object { $_.critical.image.'docker-manifest-digest' } | Where-Object { $_ -match '^sha256:[0-9a-f]{64}$' } | Select-Object -Unique)
            if ($sourceDigests.Count -ne 1) { throw "Cosign did not verify exactly one manifest digest for $sourceImage." }
            $sourceRepository = $sourceImage -replace ':v1\.20\.0$', ''
            $sourceDigestImage = "$sourceRepository@$($sourceDigests[0])"
            $kyvernoVerifiedSources[$name] = $sourceDigestImage
            & docker pull --platform linux/amd64 $sourceDigestImage
            if ($LASTEXITCODE -ne 0) { throw "Could not pull verified Kyverno image $sourceDigestImage for linux/amd64." }

            $releaseImage = "$($allRepositories[$name]):$tag"
            & docker tag $sourceDigestImage $releaseImage
            if ($LASTEXITCODE -ne 0) { throw "Could not tag verified Kyverno image $name for ECR." }
            & docker push $releaseImage
            if ($LASTEXITCODE -ne 0) { throw "Could not push verified Kyverno image $name to ECR." }

            $releaseOutput = & aws ecr describe-images --region $Region --repository-name "quantumshield/$name" --image-ids "imageTag=$tag" --output json 2>&1
            $releaseExitCode = $LASTEXITCODE
            if ($releaseExitCode -ne 0) { throw "Could not resolve the published digest for verified Kyverno image ${name}: $($releaseOutput | Out-String)" }
            $releaseMetadata = ($releaseOutput -join [Environment]::NewLine) | ConvertFrom-Json
            if ($releaseMetadata.imageDetails.Count -ne 1 -or $releaseMetadata.imageDetails[0].imageDigest -notmatch '^sha256:[0-9a-f]{64}$') {
                throw "Could not resolve the published digest for verified Kyverno image $name."
            }

            $versionImage = "$($allRepositories[$name]):$kyvernoVersion"
            $existingVersionResult = Invoke-QsAwsCli -Arguments @(
                'ecr', 'describe-images', '--region', $Region,
                '--repository-name', "quantumshield/$name",
                '--image-ids', "imageTag=$kyvernoVersion", '--output', 'json'
            )
            $existingVersion = $existingVersionResult.Output
            if ($existingVersionResult.ExitCode -eq 0) {
                $existingMetadata = ($existingVersion -join [Environment]::NewLine) | ConvertFrom-Json
                if ($existingMetadata.imageDetails.Count -ne 1 -or $existingMetadata.imageDetails[0].imageDigest -ne $releaseMetadata.imageDetails[0].imageDigest) {
                    throw "The immutable Kyverno version tag $versionImage differs from the verified upstream image."
                }
            } elseif (($existingVersion | Out-String) -match 'ImageNotFoundException') {
                & docker tag $sourceDigestImage $versionImage
                if ($LASTEXITCODE -ne 0) { throw "Could not tag Kyverno image $name with its verified release version." }
                & docker push $versionImage
                if ($LASTEXITCODE -ne 0) { throw "Could not publish immutable Kyverno release tag $versionImage." }
                $versionOutput = & aws ecr describe-images --region $Region --repository-name "quantumshield/$name" --image-ids "imageTag=$kyvernoVersion" --output json 2>&1
                $versionExitCode = $LASTEXITCODE
                if ($versionExitCode -ne 0) { throw "Could not resolve immutable Kyverno version tag ${versionImage}: $($versionOutput | Out-String)" }
                $versionMetadata = ($versionOutput -join [Environment]::NewLine) | ConvertFrom-Json
                if ($versionMetadata.imageDetails.Count -ne 1 -or $versionMetadata.imageDetails[0].imageDigest -ne $releaseMetadata.imageDetails[0].imageDigest) {
                    throw "Published Kyverno version tag $versionImage does not resolve to the verified release digest."
                }
            } else {
                throw "Could not inspect existing Kyverno version tag ${versionImage}: $($existingVersion | Out-String)"
            }
        }
    } finally {
        $env:COSIGN_REPOSITORY = $previousCosignRepository
    }

    & docker buildx build --platform linux/amd64 --tag "$($allRepositories['ai-agent-orchestrator']):$tag" --push (Join-Path $repoRoot 'src\ai-agent-orchestrator')
    if ($LASTEXITCODE -ne 0) { throw 'Could not build or push the AI orchestrator image.' }

    # Build the qshield-pqc-nginx workload image from its pinned source component.
    $pqcContext = Join-Path $repoRoot 'kustomize\components\pqc-nginx'
    & docker buildx build --platform linux/amd64 --file (Join-Path $pqcContext 'Dockerfile') `
        --tag "$($allRepositories['pqc-nginx']):$tag" --push $pqcContext
    if ($LASTEXITCODE -ne 0) { throw 'Could not build or push the pinned PQC NGINX gateway image.' }
}

$scanTargets = @{}
$verifiedSources = [ordered]@{ argocd = $argocdSourceDigestImage }
foreach ($name in $kyvernoVerifiedSources.Keys) { $verifiedSources[$name] = $kyvernoVerifiedSources[$name] }
$result = [ordered]@{ account = $ExpectedAccountId; region = $Region; tag = $tag; sourceCommit = $sourceCommit; sourceTreeClean = [bool]$Publish; images = [ordered]@{}; scanDigests = [ordered]@{}; findings = [ordered]@{}; sboms = [ordered]@{}; sources = $verifiedSources }
foreach ($name in $allRepositories.Keys) {
    $repositoryName = "quantumshield/$name"
    $image = (& aws ecr describe-images --region $Region --repository-name $repositoryName --image-ids "imageTag=$tag" --output json | ConvertFrom-Json)
    if ($LASTEXITCODE -ne 0 -or $image.imageDetails.Count -ne 1 -or $image.imageDetails[0].imageDigest -notmatch '^sha256:[0-9a-f]{64}$') {
        throw "Could not resolve the pushed digest for $repositoryName`:$tag."
    }
    $digest = $image.imageDetails[0].imageDigest
    $result.images[$name] = "$($allRepositories[$name])@$digest"
    $manifestResult = Invoke-QsAwsCli -Arguments @(
        'ecr', 'batch-get-image', '--region', $Region, '--repository-name', $repositoryName,
        '--image-ids', "imageDigest=$digest", '--query', 'images[0].imageManifest', '--output', 'text'
    )
    if ($manifestResult.ExitCode -ne 0) { throw "Could not inspect ECR manifest for $repositoryName`:$tag." }
    try {
        $manifestText = $manifestResult.Output -join [Environment]::NewLine
        if ([string]::IsNullOrWhiteSpace($manifestText) -or $manifestText -eq 'None') { throw 'ECR returned an empty image manifest.' }
        $rootManifest = $manifestText | ConvertFrom-Json
    } catch { throw "Could not parse the ECR manifest for $repositoryName`:$tag`: $($_.Exception.Message)" }
    $scanDigest = $digest
    if ($rootManifest.manifests) {
        $platformDigests = @($rootManifest.manifests | Where-Object {
            $_.platform.os -eq 'linux' -and $_.platform.architecture -eq 'amd64'
        } | ForEach-Object { $_.digest } | Where-Object { $_ -match '^sha256:[0-9a-f]{64}$' } | Select-Object -Unique)
        if ($platformDigests.Count -ne 1) { throw "ECR image index for $repositoryName`:$tag must contain exactly one linux/amd64 image manifest." }
        $scanDigest = $platformDigests[0]
    }
    $result.scanDigests[$name] = "$($allRepositories[$name])@$scanDigest"
    $scanTargets[$name] = @{ repository = $repositoryName; digest = $scanDigest }
}

$scanDeadline = [DateTime]::UtcNow.AddMinutes(20)
$completedScans = @{}
while ($completedScans.Count -lt $scanTargets.Count) {
    foreach ($name in $scanTargets.Keys) {
        if ($completedScans.ContainsKey($name)) { continue }

        $target = $scanTargets[$name]
        $scanResult = Invoke-QsAwsCli -Arguments @(
            'ecr', 'describe-image-scan-findings', '--region', $Region,
            '--repository-name', $target.repository,
            '--image-id', "imageDigest=$($target.digest)", '--output', 'json',
            '--query', "{imageId:{imageDigest:imageId.imageDigest},imageScanStatus:imageScanStatus,imageScanFindings:{imageScanCompletedAt:imageScanFindings.imageScanCompletedAt,findingSeverityCounts:imageScanFindings.findingSeverityCounts,findings:imageScanFindings.findings[].{name:name,severity:severity}}}"
        )
        $scanOutput = $scanResult.Output
        $scanExitCode = $scanResult.ExitCode
        if ($scanExitCode -ne 0) {
            $scanError = $scanOutput | Out-String
            if ($scanError -match 'ScanNotFoundException') { continue }
            throw "Could not read ECR scan for $($target.repository)@$($target.digest): $scanError"
        }

        $scan = $scanOutput | ConvertFrom-Json
        if ($scan.imageId.imageDigest -ne $target.digest) {
            throw "ECR returned scan evidence for a different digest in $($target.repository)."
        }
        try {
            $counts = Get-QsEcrScanGateResult ([string]$scan.imageScanStatus.status) $scan.imageScanFindings.imageScanCompletedAt $scan.imageScanFindings.findingSeverityCounts
        } catch {
            $blockingFindings = @($scan.imageScanFindings.findings | Where-Object { $_.severity -in @('HIGH', 'CRITICAL') } | ForEach-Object { "$($_.name) $($_.severity)" } | Select-Object -Unique)
            $findingSummary = if ($blockingFindings.Count -gt 0) { $blockingFindings -join ', ' } else { 'CVE identifiers unavailable' }
            throw "ECR scan gate failed for $($target.repository)@$($target.digest): $_ Findings: $findingSummary."
        }
        if ($null -eq $counts) { continue }

        $completedScans[$name] = $true
        $result.findings[$name] = $counts
    }

    if ($completedScans.Count -lt $scanTargets.Count) {
        if ([DateTime]::UtcNow -ge $scanDeadline) {
            $pending = @($scanTargets.Keys | Where-Object { -not $completedScans.ContainsKey($_) }) -join ', '
            throw "Timed out waiting for ECR scans to complete: $pending. Resume without rebuilding using -ExistingTag $tag -ExpectedAccountId $ExpectedAccountId -Region $Region."
        }
        Start-Sleep -Seconds 15
    }
}

if ($GenerateSboms) {
    New-Item -ItemType Directory -Path $sbomDirectoryPath | Out-Null
    foreach ($name in $scanTargets.Keys) {
        $safeName = $name.Replace('/', '__')
        $fileName = "$safeName.cdx.json"
        $outputPathInContainer = "/reports/$fileName"
        $imageReference = [string]$result.images[$name]
        $dockerArguments = @(
            'run', '--rm',
            '--mount', "type=bind,source=$dockerConfigDirectory,target=/root/.docker,readonly",
            '--mount', "type=bind,source=$sbomDirectoryPath,target=/reports",
            $trivyImage, 'image', '--format', 'cyclonedx', '--output', $outputPathInContainer, $imageReference
        )
        $activeErrorPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            $trivyOutput = & docker @dockerArguments 2>&1
            $trivyExitCode = $LASTEXITCODE
        } finally { $ErrorActionPreference = $activeErrorPreference }
        if ($trivyExitCode -ne 0) {
            throw "Trivy could not generate a CycloneDX SBOM for $name (exit $trivyExitCode)."
        }
        $sbomPath = Join-Path $sbomDirectoryPath $fileName
        if (!(Test-Path -LiteralPath $sbomPath -PathType Leaf)) { throw "Trivy did not write the SBOM for $name." }
        $sbomBytes = [IO.File]::ReadAllBytes($sbomPath)
        if ($sbomBytes.Length -lt 2 -or $sbomBytes.Length -gt 5MB) { throw "Trivy SBOM size is invalid for $name." }
        try { $sbomDocument = [Text.Encoding]::UTF8.GetString($sbomBytes) | ConvertFrom-Json }
        catch { throw "Trivy returned invalid CycloneDX JSON for $name." }
        if ($sbomDocument.bomFormat -cne 'CycloneDX' -or $sbomDocument.components -isnot [array]) {
            throw "Trivy output is not a CycloneDX SBOM for $name."
        }
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $sbomHash = [BitConverter]::ToString($sha.ComputeHash($sbomBytes)).Replace('-', '').ToLowerInvariant() }
        finally { $sha.Dispose() }
        $result.sboms[$name] = [ordered]@{ file = $fileName; sha256 = $sbomHash }
    }
}

$resultJson = $result | ConvertTo-Json -Depth 5
if ($reportPath) {
    $temporaryReport = "$reportPath.tmp-$([guid]::NewGuid().ToString('N'))"
    try {
        $reportStream = [IO.File]::Open($temporaryReport, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try {
            $reportBytes = [Text.UTF8Encoding]::new($false).GetBytes($resultJson + [Environment]::NewLine)
            $reportStream.Write($reportBytes, 0, $reportBytes.Length)
            $reportStream.Flush($true)
        } finally { $reportStream.Dispose() }
        [IO.File]::Move($temporaryReport, $reportPath)
    } finally {
        if (Test-Path -LiteralPath $temporaryReport) { Remove-Item -LiteralPath $temporaryReport -Force }
    }
}
Write-Output $resultJson
if ($Publish) { Write-Host "Skaffold build details: $artifactPath" }
Write-Host "ECR scan gate passed: all 23 exact digests for tag $tag completed without HIGH or CRITICAL findings."
} finally {
    if ($null -eq $previousDockerConfig) { Remove-Item Env:DOCKER_CONFIG -ErrorAction SilentlyContinue }
    else { $env:DOCKER_CONFIG = $previousDockerConfig }
    if ($null -eq $previousHelmRegistryConfig) { Remove-Item Env:HELM_REGISTRY_CONFIG -ErrorAction SilentlyContinue }
    else { $env:HELM_REGISTRY_CONFIG = $previousHelmRegistryConfig }
    $resolvedAuthConfigRoot = [IO.Path]::GetFullPath($authConfigRoot)
    $authRootInfo = Get-Item -LiteralPath $resolvedAuthConfigRoot -Force -ErrorAction SilentlyContinue
    if ([string]::Equals([IO.Path]::GetDirectoryName($resolvedAuthConfigRoot), $temporaryDirectory, [StringComparison]::OrdinalIgnoreCase) -and
        $authRootInfo -and $authRootInfo.PSIsContainer -and
        ($authRootInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
        # shortcut: abrupt process termination can leave this owner-only temp config; use a disposable publisher host for stronger cleanup guarantees.
        Remove-Item -LiteralPath $resolvedAuthConfigRoot -Recurse -Force -ErrorAction SilentlyContinue
    } else {
        Write-Warning 'Skipped cleanup because the temporary ECR auth directory was missing or changed.'
    }
}
