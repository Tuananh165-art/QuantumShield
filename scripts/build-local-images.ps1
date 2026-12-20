[CmdletBinding(PositionalBinding = $false)]
param(
    [string] $Context,
    [switch] $SelfTest
)

$ErrorActionPreference = 'Stop'

function Get-QsLocalImagePlan {
    return @(
        @{ Name = 'cartservice'; Dockerfile = 'src/cartservice/src/Dockerfile'; Context = 'src/cartservice/src' },
        @{ Name = 'checkoutservice'; Dockerfile = 'src/checkoutservice/Dockerfile'; Context = 'src/checkoutservice' },
        @{ Name = 'currencyservice'; Dockerfile = 'src/currencyservice/Dockerfile'; Context = 'src/currencyservice' },
        @{ Name = 'emailservice'; Dockerfile = 'src/emailservice/Dockerfile'; Context = 'src/emailservice' },
        @{ Name = 'frontend'; Dockerfile = 'src/frontend/Dockerfile'; Context = 'src/frontend' },
        @{ Name = 'paymentservice'; Dockerfile = 'src/paymentservice/Dockerfile'; Context = 'src/paymentservice' },
        @{ Name = 'productcatalogservice'; Dockerfile = 'src/productcatalogservice/Dockerfile'; Context = 'src/productcatalogservice' },
        @{ Name = 'recommendationservice'; Dockerfile = 'src/recommendationservice/Dockerfile'; Context = 'src/recommendationservice' },
        @{ Name = 'shippingservice'; Dockerfile = 'src/shippingservice/Dockerfile'; Context = 'src/shippingservice' },
        @{ Name = 'ai-agent-orchestrator'; Dockerfile = 'src/ai-agent-orchestrator/Dockerfile'; Context = 'src/ai-agent-orchestrator' }
    )
}

function Get-QsMissingLocalImageInputs([string] $Root, [object[]] $Services) {
    $missing = [System.Collections.Generic.List[string]]::new()
    foreach ($service in $Services) {
        $dockerfile = Join-Path $Root $service.Dockerfile
        $buildContext = Join-Path $Root $service.Context
        if (!(Test-Path -LiteralPath $dockerfile -PathType Leaf)) { $missing.Add($service.Dockerfile) }
        if (!(Test-Path -LiteralPath $buildContext -PathType Container)) { $missing.Add($service.Context) }
    }
    return $missing.ToArray()
}

function Assert-QsLocalImageInputs([string] $Root, [object[]] $Services) {
    $missing = @(Get-QsMissingLocalImageInputs $Root $Services)
    if ($missing.Count -gt 0) {
        throw "Build inputs are missing ($($missing -join ', ')); no images were built or loaded."
    }
}

function Get-QsExternalBaseImages([string] $Root, [object[]] $Services) {
    $references = [System.Collections.Generic.List[string]]::new()
    foreach ($service in $Services) {
        $aliases = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $dockerfile = Join-Path $Root $service.Dockerfile
        foreach ($line in Get-Content -LiteralPath $dockerfile) {
            if ($line -notmatch '^\s*FROM\s+(?:--platform=\S+\s+)?(?<image>\S+)(?:\s+AS\s+(?<alias>\S+))?\s*$') { continue }
            $image = $Matches.image
            if ($image -ne 'scratch' -and !$aliases.Contains($image)) { $references.Add($image) }
            if ($Matches.alias) { [void]$aliases.Add($Matches.alias) }
        }
    }
    return @($references | Select-Object -Unique)
}

function Assert-QsLocalBaseImagesCached([string] $Root, [object[]] $Services, [object] $DockerCommand) {
    $missing = [System.Collections.Generic.List[string]]::new()
    foreach ($image in Get-QsExternalBaseImages $Root $Services) {
        $previousErrorPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            & $DockerCommand.Source image inspect $image 2>&1 | Out-Null
            $inspectExitCode = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $previousErrorPreference
        }
        if ($inspectExitCode -ne 0) { $missing.Add($image) }
    }
    if ($missing.Count -gt 0) {
        throw "Pinned base images are not cached ($($missing -join ', ')); no image was built or loaded. Pulling is disabled."
    }
}

function Invoke-QsBuildAndLoadLocalImages([string] $Root, [object[]] $Services, [object] $DockerCommand, [object] $KindCommand) {
    $images = [System.Collections.Generic.List[string]]::new()
    foreach ($service in $Services) {
        $dockerfile = Join-Path $Root $service.Dockerfile
        $buildContext = Join-Path $Root $service.Context
        $tag = "quantumshield/$($service.Name):local-v1"
        & $DockerCommand.Source build --pull=false --platform linux/amd64 --tag $tag --file $dockerfile $buildContext
        if ($LASTEXITCODE -ne 0) { throw "Local image build failed for $($service.Name); no images were loaded into kind." }
        $images.Add($tag)
    }

    $imageArguments = $images.ToArray()
    & $KindCommand.Source load docker-image @imageArguments --name quantumshield
    if ($LASTEXITCODE -ne 0) { throw 'kind could not load the local application images.' }
}

if ($SelfTest) {
    $plan = @(Get-QsLocalImagePlan)
    $expectedNames = @('cartservice','checkoutservice','currencyservice','emailservice','frontend',
        'paymentservice','productcatalogservice','recommendationservice','shippingservice','ai-agent-orchestrator')
    if ($plan.Count -ne $expectedNames.Count -or
        (($plan | ForEach-Object { $_.Name }) -join ',' ) -cne ($expectedNames -join ',')) {
        throw 'Local image plan must contain the nine Boutique services and separate orchestrator image in the expected order.'
    }
    $missing = @(Get-QsMissingLocalImageInputs (Split-Path -Parent $PSScriptRoot) $plan)
    if ($missing.Count -gt 0) { throw "Current local image inputs are incomplete: $($missing -join ', ')." }
    $bases = @(Get-QsExternalBaseImages (Split-Path -Parent $PSScriptRoot) $plan)
    if ($bases.Count -lt 5 -or $bases -contains 'base' -or $bases -contains 'scratch') {
        throw 'External base-image discovery did not resolve the image stages correctly.'
    }

    function dockerinspect {
        param([Parameter(ValueFromRemainingArguments = $true)][object[]] $Arguments)
        $global:QsLocalMissingBaseCalls++
        Write-Error 'Error response from daemon: No such image.'
        $global:LASTEXITCODE = 1
    }
    $global:QsLocalMissingBaseCalls = 0
    try {
        try {
            Assert-QsLocalBaseImagesCached (Split-Path -Parent $PSScriptRoot) $plan @{ Source = 'dockerinspect' }
            throw 'Missing pinned base images were accepted.'
        } catch {
            if ($_.Exception.Message -eq 'Missing pinned base images were accepted.') { throw }
            if ($_.Exception.Message -notmatch 'Pinned base images are not cached') { throw }
        }
        if ($global:QsLocalMissingBaseCalls -ne $bases.Count) {
            throw 'The base-image preflight did not inspect each unique external base exactly once.'
        }
    } finally {
        Remove-Item Function:\dockerinspect -ErrorAction SilentlyContinue
        Remove-Variable QsLocalMissingBaseCalls -Scope Global -ErrorAction SilentlyContinue
    }

    $brokenPlan = @($plan)
    $brokenPlan[0] = @{ Name = $plan[0].Name; Dockerfile = 'missing/Dockerfile'; Context = $plan[0].Context }
    $missing = @(Get-QsMissingLocalImageInputs (Split-Path -Parent $PSScriptRoot) $brokenPlan)
    if ($missing.Count -ne 1 -or $missing[0] -cne 'missing/Dockerfile') {
        throw 'Local image input preflight did not identify an absent Dockerfile.'
    }

    function docker {
        param([Parameter(ValueFromRemainingArguments = $true)][object[]] $Arguments)
        $global:QsLocalDockerBuildCalls++
        if ($global:QsLocalDockerBuildCalls -eq $global:QsLocalDockerFailAt) { $global:LASTEXITCODE = 23 }
        else { $global:LASTEXITCODE = 0 }
    }
    function kind {
        param([Parameter(ValueFromRemainingArguments = $true)][object[]] $Arguments)
        $global:QsLocalKindLoadCalls++
        $global:QsLocalKindLoadArguments = @($Arguments)
        $global:LASTEXITCODE = 0
    }
    $mockDocker = @{ Source = 'docker' }
    $mockKind = @{ Source = 'kind' }
    try {
        $global:QsLocalDockerBuildCalls = 0
        $global:QsLocalDockerFailAt = 0
        $global:QsLocalKindLoadCalls = 0
        $global:QsLocalKindLoadArguments = @()
        Invoke-QsBuildAndLoadLocalImages (Split-Path -Parent $PSScriptRoot) $plan $mockDocker $mockKind
        $expectedImages = @($plan | ForEach-Object { "quantumshield/$($_.Name):local-v1" })
        if ($global:QsLocalDockerBuildCalls -ne 10 -or $global:QsLocalKindLoadCalls -ne 1 -or
            (($global:QsLocalKindLoadArguments | Where-Object { $_ -like 'quantumshield/*:local-v1' }) -join ',') -cne ($expectedImages -join ',')) {
            throw 'Mock image commands did not build all ten images before one exact kind load.'
        }

        $global:QsLocalDockerBuildCalls = 0
        $global:QsLocalDockerFailAt = 3
        $global:QsLocalKindLoadCalls = 0
        try {
            Invoke-QsBuildAndLoadLocalImages (Split-Path -Parent $PSScriptRoot) $plan $mockDocker $mockKind
            throw 'A failing local image build was accepted.'
        } catch {
            if ($_.Exception.Message -eq 'A failing local image build was accepted.') { throw }
        }
        if ($global:QsLocalDockerBuildCalls -ne 3 -or $global:QsLocalKindLoadCalls -ne 0) {
            throw 'A failed mocked image build did not stop before kind load.'
        }
    } finally {
        Remove-Item Function:\docker, Function:\kind -ErrorAction SilentlyContinue
        Remove-Variable QsLocalDockerBuildCalls, QsLocalDockerFailAt, QsLocalKindLoadCalls, QsLocalKindLoadArguments -Scope Global -ErrorAction SilentlyContinue
    }
    Write-Output 'Local image builder self-test passed with mocked Docker/kind; no external process was invoked.'
    exit 0
}

if (!$PSBoundParameters.ContainsKey('Context') -or $Context -cne 'kind-quantumshield') {
    throw 'Specify -Context kind-quantumshield; this image loader is restricted to the dedicated local kind cluster.'
}
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$docker = Get-Command docker -ErrorAction SilentlyContinue
$kind = Get-Command kind -ErrorAction SilentlyContinue
if (!$docker -or !$kind) { throw 'Docker and kind are required; no image was built or loaded.' }

& (Join-Path $PSScriptRoot 'check-local-context.ps1') -Context $Context | Out-Null
$clusters = @(& $kind.Source get clusters 2>&1)
if ($LASTEXITCODE -ne 0 -or 'quantumshield' -notin $clusters) {
    throw 'The dedicated quantumshield kind cluster is unavailable; no image was built.'
}
& $docker.Source info *> $null
if ($LASTEXITCODE -ne 0) { throw 'Docker Engine is unavailable; no image was built.' }

$services = @(Get-QsLocalImagePlan)
Assert-QsLocalImageInputs $root $services
Assert-QsLocalBaseImagesCached $root $services $docker

Invoke-QsBuildAndLoadLocalImages $root $services $docker $kind
Write-Output 'Loaded nine Boutique service images and the orchestrator from local source; no GCP image registry is used.'
