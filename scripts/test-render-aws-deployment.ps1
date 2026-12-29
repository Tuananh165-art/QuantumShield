$ErrorActionPreference = 'Stop'
$sourceRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$temporaryRoot = Join-Path ([IO.Path]::GetTempPath()) "qsa-$([guid]::NewGuid().ToString('N').Substring(0, 12))"
$projectRoot = Join-Path $temporaryRoot 'source'
$outputParent = Join-Path $temporaryRoot 'output'
$reportPath = Join-Path $temporaryRoot 'publisher-report.json'
$account = '123456789012'
$region = 'ap-southeast-2'
$tag = 'qs-20261212203233-1234567-12345678'
$names = @(
    'ai-agent-orchestrator', 'argocd', 'cartservice', 'checkoutservice', 'cloudflared', 'currencyservice', 'pqc-nginx',
    'emailservice', 'frontend', 'grafana', 'paymentservice', 'productcatalogservice', 'prometheus',
    'recommendationservice', 'redis', 'shippingservice', 'kyverno/background-controller',
    'kyverno/cleanup-controller', 'kyverno/kyverno', 'kyverno/kyverno-cli', 'kyverno/kyvernopre',
    'kyverno/readiness-checker', 'kyverno/reports-controller'
)
$oldAws = Get-Item Function:\global:aws -ErrorAction SilentlyContinue
$oldTerraform = Get-Item Function:\global:terraform -ErrorAction SilentlyContinue
$oldReportEnv = $env:QS_AWS_RENDER_TEST_REPORT

function global:aws {
    $arguments = @($args)
    $report = Get-Content -LiteralPath $env:QS_AWS_RENDER_TEST_REPORT -Raw | ConvertFrom-Json
    if ($arguments[0] -ceq 'sts' -and $arguments[1] -ceq 'get-caller-identity') {
        $result = @{ Account = $account }
    } elseif ($arguments[0] -ceq 'ecr' -and $arguments[1] -ceq 'describe-images') {
        $repoIndex = [Array]::IndexOf($arguments, '--repository-name') + 1
        $name = $arguments[$repoIndex].Substring('quantumshield/'.Length)
        $result = @{ imageDetails = @(@{ imageDigest = [string]$report.images.PSObject.Properties[$name].Value.Split('@')[-1] }) }
    } elseif ($arguments[0] -ceq 'ecr' -and $arguments[1] -ceq 'describe-image-scan-findings') {
        $repoIndex = [Array]::IndexOf($arguments, '--repository-name') + 1
        $name = $arguments[$repoIndex].Substring('quantumshield/'.Length)
        $digest = [string]$report.scanDigests.PSObject.Properties[$name].Value.Split('@')[-1]
        $imageIdIndex = [Array]::IndexOf($arguments, '--image-id') + 1
        if ($arguments[$imageIdIndex] -cne "imageDigest=$digest") {
            throw "Renderer did not query the exact ECR-scanned digest for '$name'."
        }
        $result = @{
            imageId = @{ imageDigest = $digest }
            imageScanStatus = @{ status = 'COMPLETE' }
            imageScanFindings = @{
                imageScanCompletedAt = '2026-12-12T20:00:00Z'
                findingSeverityCounts = @{ CRITICAL = 0; HIGH = 0; MEDIUM = 0; LOW = 0 }
            }
        }
    } else { throw "Unexpected AWS command in renderer fixture: $($arguments -join ' ')" }
    $global:LASTEXITCODE = 0
    $result | ConvertTo-Json -Depth 12 -Compress
}

function global:terraform {
    $rootArgument = [string]$args[0]
    if ($rootArgument -match '01-persistent') {
        $result = @{
            foundation = @{ value = @{ region = $region; name = 'qshield-test'; retention_days = 30; evidence_kms_key = "arn:aws:kms:${region}:${account}:key/00000000-0000-0000-0000-000000000000" } }
            evidence_bucket_name = @{ value = 'qshield-evidence-bucket' }
            kyverno_chart_repository_url = @{ value = "$account.dkr.ecr.$region.amazonaws.com/quantumshield/kyverno" }
        }
    } else {
        $result = @{
            cluster_name = @{ value = 'qshield-test' }
            forensics_role_arn = @{ value = "arn:aws:iam::${account}:role/qshield-forensics" }
            argocd_ecr_role_arn = @{ value = "arn:aws:iam::${account}:role/qshield-argocd-ecr" }
            github_egress_proxy_private_ip = @{ value = '10.42.0.25' }
        }
    }
    $global:LASTEXITCODE = 0
    $result | ConvertTo-Json -Depth 12 -Compress
}

try {
    New-Item -ItemType Directory -Path $projectRoot, $outputParent | Out-Null
    foreach ($relative in @(
        'argocd', 'kustomize/base', 'kustomize/components', 'kustomize/overlays/aws',
        'kustomize/overlays/aws-cloudflare', 'kustomize/overlays/onprem',
        'kustomize/overlays/onprem-cloudflare', 'kustomize/overlays/security-ops',
        'kustomize/security/kyverno', 'kustomize/security/monitoring'
    )) {
        $source = Join-Path $sourceRoot $relative
        $destination = Join-Path $projectRoot $relative
        $destinationParent = Split-Path -Parent $destination
        if (!(Test-Path -LiteralPath $destinationParent)) { New-Item -ItemType Directory -Path $destinationParent -Force | Out-Null }
        Copy-Item -LiteralPath $source -Destination $destination -Recurse
    }
    foreach ($relative in @('terraform/aws/01-persistent', 'terraform/aws/02-ephemeral-eks', 'scripts')) {
        $destination = Join-Path $projectRoot $relative
        New-Item -ItemType Directory -Path $destination -Force | Out-Null
        if ($relative -ceq 'scripts') {
            Copy-Item -LiteralPath (Join-Path $sourceRoot 'scripts/render-aws-deployment.ps1') -Destination $destination
            $templateDirectory = Join-Path $destination 'templates'
            New-Item -ItemType Directory -Path $templateDirectory -Force | Out-Null
            Copy-Item -LiteralPath (Join-Path $sourceRoot 'scripts/templates/github-mcp-egress-proxy.yaml') `
                -Destination $templateDirectory
        }
    }

    $cacheFixtureDirectory = Join-Path $projectRoot 'kustomize/components/__pycache__'
    New-Item -ItemType Directory -Path $cacheFixtureDirectory -Force | Out-Null
    [IO.File]::WriteAllBytes((Join-Path $cacheFixtureDirectory 'renderer-fixture.pyc'), [byte[]]@(0, 1, 2, 3))
    $pytestCacheFixtureDirectory = Join-Path $projectRoot 'kustomize/security/monitoring/.pytest_cache/v/cache'
    New-Item -ItemType Directory -Path $pytestCacheFixtureDirectory -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $pytestCacheFixtureDirectory 'nodeids'), 'renderer-fixture')

    $fixtureAwsKustomization = Join-Path $projectRoot 'kustomize/overlays/aws/kustomization.yaml'
    $fixtureCloudflareKustomization = Join-Path $projectRoot 'kustomize/overlays/aws-cloudflare/kustomization.yaml'
    foreach ($entry in @(
        @{ Path = $fixtureAwsKustomization; Names = @(
            'cartservice', 'checkoutservice', 'currencyservice', 'emailservice', 'frontend', 'paymentservice',
            'productcatalogservice', 'recommendationservice', 'redis', 'shippingservice',
            'ai-agent-orchestrator', 'pqc-nginx', 'grafana', 'prometheus'
        ) },
        @{ Path = $fixtureCloudflareKustomization; Names = @('cloudflared') }
    )) {
        $sourceText = [IO.File]::ReadAllText($entry.Path)
        $newline = if ($sourceText.Contains("`r`n")) { "`r`n" } else { "`n" }
        foreach ($imageName in $entry.Names) {
            $escapedName = [regex]::Escape($imageName)
            $pattern = "(?m)^    newName: [^`r`n]+/quantumshield/$escapedName\r?\n    digest: sha256:[0-9a-f]{64}$"
            $mapping = [regex]::Matches($sourceText, $pattern)
            if ($mapping.Count -ne 1) { throw "Could not prepare the renderer fixture image '$imageName'." }
            $replacement = "    newName: replace-with-ecr-registry.invalid/quantumshield/$imageName$newline    digest: sha256:$('0' * 64)"
            $sourceText = $sourceText.Replace($mapping[0].Value, $replacement)
        }
        [IO.File]::WriteAllText($entry.Path, $sourceText, [Text.UTF8Encoding]::new($false))
    }

    $images = [ordered]@{}
    $scanDigests = [ordered]@{}
    $findings = [ordered]@{}
    $sha256 = [Security.Cryptography.SHA256]::Create()
    foreach ($name in $names) {
        $hash = $sha256.ComputeHash([Text.Encoding]::UTF8.GetBytes($name))
        $digest = 'sha256:' + ([BitConverter]::ToString($hash).Replace('-', '').ToLowerInvariant())
        $scanHash = $sha256.ComputeHash([Text.Encoding]::UTF8.GetBytes("$name-platform"))
        $scanDigest = 'sha256:' + ([BitConverter]::ToString($scanHash).Replace('-', '').ToLowerInvariant())
        $repository = $name
        $images[$name] = "$account.dkr.ecr.$region.amazonaws.com/quantumshield/$repository@$digest"
        $scanDigests[$name] = "$account.dkr.ecr.$region.amazonaws.com/quantumshield/$repository@$scanDigest"
        $findings[$name] = @{ CRITICAL = 0; HIGH = 0; MEDIUM = 0; LOW = 0 }
    }
    $sha256.Dispose()
    $report = @{ account = $account; region = $region; tag = $tag; images = $images; scanDigests = $scanDigests; findings = $findings }
    [IO.File]::WriteAllText($reportPath, ($report | ConvertTo-Json -Depth 16), [Text.UTF8Encoding]::new($false))
    $env:QS_AWS_RENDER_TEST_REPORT = $reportPath
    $renderer = Join-Path $projectRoot 'scripts/render-aws-deployment.ps1'
    $successOutput = Join-Path $outputParent 'successful-render'
    & $renderer -PublishReportPath $reportPath -ExpectedAccountId $account -GitRepository 'quantumshield/demo' `
        -TargetRevision 'main' -OutputPath $successOutput
    if (!(Test-Path -LiteralPath (Join-Path $successOutput 'kustomize/overlays/aws/kustomization.yaml'))) {
        throw 'Renderer fixture did not produce the AWS workload overlay.'
    }
    $generatedPythonArtifacts = @(
        Get-ChildItem -LiteralPath $successOutput -Recurse -Force |
            Where-Object {
                $_.Name -in @('__pycache__', '.pytest_cache', '.mypy_cache', '.ruff_cache') -or
                (!$_.PSIsContainer -and $_.Extension -in @('.pyc', '.pyo'))
            }
    )
    if ($generatedPythonArtifacts.Count) {
        throw 'Renderer output contains Python bytecode or test cache artifacts.'
    }
    $generated = Get-ChildItem -LiteralPath $successOutput -Recurse -File |
        Where-Object { $_.Extension -in @('.yaml', '.yml') } |
        ForEach-Object { [IO.File]::ReadAllText($_.FullName) }
    if (($generated -join "`n") -match 'REPLACE_WITH_|replace-with-ecr-registry[.]invalid|sha256:0{64}') {
        throw 'Renderer fixture output contains an unresolved deployment placeholder.'
    }
    if (($generated -join "`n") -notmatch 'http://10[.]42[.]0[.]25:3128' -or
        ($generated -join "`n") -notmatch '10[.]42[.]0[.]25/32') {
        throw 'Renderer fixture did not bind Argo CD and GitHub MCP proxy configuration to the Terraform proxy IP.'
    }
    $kubectl = Get-Command kubectl -ErrorAction Stop
    $renderedManifest = @(& $kubectl.Source kustomize (Join-Path $successOutput 'kustomize/overlays/aws') 2>&1)
    if (($renderedManifest -join "`n") -notmatch 'quantumshield/pqc-nginx@sha256:[a-f0-9]{64}') {
        throw 'Renderer fixture did not bind the PQC gateway to its verified ECR digest.'
    }
    if ($LASTEXITCODE -ne 0 -or !$renderedManifest.Count) { throw 'Generated AWS overlay did not render with kubectl kustomize.' }
    $renderedText = $renderedManifest -join "`n"
    if ($renderedText -notmatch 'name: github-mcp-egress-proxy' -or
        $renderedText -notmatch 'app: github-mcp' -or
        $renderedText -notmatch 'cidr: 10[.]42[.]0[.]25/32' -or
        $renderedText -notmatch 'port: 3128') {
        throw 'Renderer fixture did not render the GitHub MCP proxy-only egress policy.'
    }
    if ($renderedText -match 'github-mcp-egress-proxy[\s\S]{0,1400}0[.]0[.]0[.]0/0') {
        throw 'GitHub MCP proxy policy unexpectedly permits world egress.'
    }

    $awsKustomization = Join-Path $projectRoot 'kustomize/overlays/aws/kustomization.yaml'
    $sourceText = [IO.File]::ReadAllText($awsKustomization)
    $placeholder = 'newName: replace-with-ecr-registry.invalid/quantumshield/cartservice'
    if (!$sourceText.Contains($placeholder)) { throw 'Renderer failure fixture cannot locate the cartservice placeholder.' }
    [IO.File]::WriteAllText($awsKustomization, $sourceText.Replace($placeholder, 'newName: deliberately-broken.invalid/cartservice'), [Text.UTF8Encoding]::new($false))
    $failedOutput = Join-Path $outputParent 'failed-render'
    $failure = $null
    try {
        & $renderer -PublishReportPath $reportPath -ExpectedAccountId $account -GitRepository 'quantumshield/demo' `
            -TargetRevision 'main' -OutputPath $failedOutput
    } catch { $failure = $_.Exception.Message }
    if (!$failure -or (Test-Path -LiteralPath $failedOutput)) { throw 'Expected the broken placeholder fixture to fail before publishing output.' }
    $leftoverStages = @(Get-ChildItem -LiteralPath $outputParent -Directory -Filter 'failed-render.stage-*' -ErrorAction SilentlyContinue)
    if ($leftoverStages.Count) { throw 'Renderer left a partial stage directory after a forced placeholder failure.' }

    # Model a previously rendered GitOps tree as the next render's source. The proxy
    # IP and generated NetworkPolicy are concrete values at this point, not markers.
    Copy-Item -LiteralPath (Join-Path $successOutput 'kustomize/overlays/aws/kustomization.yaml') `
        -Destination $fixtureAwsKustomization -Force
    Copy-Item -LiteralPath (Join-Path $successOutput 'kustomize/overlays/aws/github-mcp-egress-proxy.yaml') `
        -Destination (Join-Path $projectRoot 'kustomize/overlays/aws') -Force
    $rerenderOutput = Join-Path $outputParent 'rerendered-output'
    & $renderer -PublishReportPath $reportPath -ExpectedAccountId $account -GitRepository 'quantumshield/demo' `
        -TargetRevision 'main' -OutputPath $rerenderOutput
    if (-not $?) { throw 'Renderer could not accept its previously rendered proxy configuration as input.' }
    $rerenderedAws = Join-Path $rerenderOutput 'kustomize/overlays/aws/kustomization.yaml'
    $rerenderedPolicy = Join-Path $rerenderOutput 'kustomize/overlays/aws/github-mcp-egress-proxy.yaml'
    if (!(Test-Path -LiteralPath $rerenderedAws) -or !(Test-Path -LiteralPath $rerenderedPolicy)) {
        throw 'Idempotent render did not preserve both the AWS overlay and GitHub MCP proxy policy.'
    }
    $rerenderedAwsText = [IO.File]::ReadAllText($rerenderedAws)
    $rerenderedPolicyText = [IO.File]::ReadAllText($rerenderedPolicy)
    if (($rerenderedAwsText + $rerenderedPolicyText) -match 'REPLACE_WITH_GITHUB_EGRESS_PROXY_PRIVATE_IP' -or
        ([regex]::Matches($rerenderedAwsText, [regex]::Escape('  - github-mcp-egress-proxy.yaml')).Count -ne 1) -or
        $rerenderedAwsText -notmatch 'digest: sha256:[a-f0-9]{64}' -or
        $rerenderedPolicyText -notmatch 'cidr: 10[.]42[.]0[.]25/32') {
        throw 'Idempotent render retained a placeholder, duplicated the policy resource, or lost the generated proxy/image values.'
    }
    Write-Output 'AWS deployment renderer success, Kustomize render and failure-cleanup fixtures passed.'
    Write-Output 'AWS deployment renderer idempotent proxy re-render fixture passed.'
} finally {
    if ($oldAws) { Set-Item Function:\global:aws $oldAws.ScriptBlock } else { Remove-Item Function:\global:aws -ErrorAction SilentlyContinue }
    if ($oldTerraform) { Set-Item Function:\global:terraform $oldTerraform.ScriptBlock } else { Remove-Item Function:\global:terraform -ErrorAction SilentlyContinue }
    if ($null -eq $oldReportEnv) { Remove-Item Env:\QS_AWS_RENDER_TEST_REPORT -ErrorAction SilentlyContinue } else { $env:QS_AWS_RENDER_TEST_REPORT = $oldReportEnv }
    if (Test-Path -LiteralPath $temporaryRoot) { Remove-Item -LiteralPath $temporaryRoot -Recurse -Force -ErrorAction Stop }
}
