$ErrorActionPreference = 'Stop'
$builder = Join-Path $PSScriptRoot 'build-local-images.ps1'
if (!(Test-Path -LiteralPath $builder -PathType Leaf)) { throw 'Local image builder is missing.' }

& $builder -SelfTest
if ($LASTEXITCODE -ne 0) { throw 'Local image builder self-test failed.' }

$source = Get-Content -LiteralPath $builder -Raw
if ($source -notmatch 'Invoke-QsBuildAndLoadLocalImages') {
    throw 'Image build and kind load must share an executable helper that can be exercised with mock commands.'
}
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($builder, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -gt 0) { throw 'Local image builder contains PowerShell parse errors.' }
$contextGuard = $source.IndexOf("`$Context -cne 'kind-quantumshield'", [StringComparison]::Ordinal)
$dockerPreflight = $source.IndexOf("& `$docker.Source info", [StringComparison]::Ordinal)
$clusterPreflight = $source.IndexOf("& `$kind.Source get clusters", [StringComparison]::Ordinal)
$inputPreflight = $source.IndexOf('Assert-QsLocalImageInputs $root $services', [StringComparison]::Ordinal)
$buildInvocation = $source.IndexOf('Invoke-QsBuildAndLoadLocalImages $root $services $docker $kind', [StringComparison]::Ordinal)
$basePreflight = $source.IndexOf('Assert-QsLocalBaseImagesCached $root $services', [StringComparison]::Ordinal)
$firstBuild = $source.IndexOf('& $DockerCommand.Source build', [StringComparison]::Ordinal)
$loadImages = $source.IndexOf('& $KindCommand.Source load docker-image', [StringComparison]::Ordinal)
if ($contextGuard -lt 0 -or $dockerPreflight -lt 0 -or $clusterPreflight -lt 0 -or
    $inputPreflight -lt 0 -or $basePreflight -lt 0 -or $buildInvocation -lt 0 -or $firstBuild -lt 0 -or $loadImages -lt 0 -or
    !($contextGuard -lt $dockerPreflight -and $dockerPreflight -lt $buildInvocation -and
        $clusterPreflight -lt $buildInvocation -and $inputPreflight -lt $basePreflight -and
        $basePreflight -lt $buildInvocation -and
        $firstBuild -lt $loadImages)) {
    throw 'Context, Docker, kind-cluster, complete-input, and cached-base preflights must precede builds, and kind load must follow them.'
}

$buildFailure = $source.IndexOf("if (`$LASTEXITCODE -ne 0) { throw `"Local image build failed", [StringComparison]::Ordinal)
$offlineBuild = $source -match '(?s)build\s+--pull=false\s+--platform'
$noPushOrRemotePull = $source -notmatch '(?im)docker\s+push|docker\.pkg\.dev|gcr\.io|artifactregistry\.googleapis\.com'
$buildLoop = @($ast.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.ForEachStatementAst] -and
        $node.Extent.Text.Contains('& $DockerCommand.Source build')
}, $true))
if ($buildFailure -lt $firstBuild -or $buildFailure -gt $loadImages -or
    $buildLoop.Count -ne 1 -or $loadImages -lt $buildLoop[0].Extent.EndOffset -or !$noPushOrRemotePull -or !$offlineBuild) {
    throw 'A failed local build must stop before kind load; the builder must not force a base-image refresh or push first-party GCP images.'
}

Write-Output 'Local image builder contract tests passed.'
