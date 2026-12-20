[CmdletBinding()]
param(
    [string] $Image = 'quantumshield/ai-agent-orchestrator:local-v1'
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$orchestrator = Join-Path $root 'src/ai-agent-orchestrator'
$python = Get-Command python -ErrorAction SilentlyContinue
$docker = Get-Command docker -ErrorAction SilentlyContinue
if (!$python) { throw 'Supplemental harness requires local Python with pytest cached; no download is attempted.' }
if (!$docker) { throw 'Supplemental harness requires Docker CLI; no image pull/build is attempted.' }

$versions = @(& $python.Source -c 'import site, pytest, pytest_asyncio; print(site.getusersitepackages()); print(pytest.__version__); print(pytest_asyncio.__version__)' 2>&1)
if ($LASTEXITCODE -ne 0 -or $versions.Count -lt 3) {
    throw 'Local Python must already provide pytest and pytest-asyncio; no dependency installation is attempted.'
}
$sitePackages = [string]$versions[0]
$pytestVersion = [string]$versions[1]
$asyncioVersion = [string]$versions[2]
if ($pytestVersion -ne '9.0.2' -or $asyncioVersion -ne '1.4.0') {
    throw "This supplemental harness was recorded with pytest 9.0.2 and pytest-asyncio 1.4.0; found $pytestVersion / $asyncioVersion."
}

$lockText = Get-Content -LiteralPath (Join-Path $orchestrator 'uv.lock') -Raw
if ($lockText -notmatch '(?m)^name = "pytest-asyncio"\r?\nversion = "1\.3\.0"' -or
    $lockText -notmatch '(?m)^name = "botocore"\r?\nversion = "1\.44\.20"') {
    throw 'Project lock pins changed; review this supplemental harness and its evidence boundary.'
}

$imageResult = @(& $docker.Source image inspect $Image --format '{{.Id}}' 2>&1)
if ($LASTEXITCODE -ne 0) {
    throw "Cached image is unavailable: $Image. No pull or build was attempted. $($imageResult -join ' ')"
}
$imageId = ([string]$imageResult[-1]).Trim()
if ($imageId -notmatch '^sha256:[0-9a-f]{64}$') { throw 'Docker did not return an immutable image ID.' }

$testDeps = Join-Path ([IO.Path]::GetTempPath()) ("qshield-pytest-tools-{0}" -f [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $testDeps | Out-Null
try {
    $siteRoot = (Resolve-Path -LiteralPath $sitePackages).Path
    $artifacts = @(
        'pytest', '_pytest', 'pytest_asyncio', 'iniconfig', 'packaging', 'pluggy', 'pygments', 'py.py',
        'pytest-*.dist-info', 'pytest_asyncio-*.dist-info', 'iniconfig-*.dist-info',
        'packaging-*.dist-info', 'pluggy-*.dist-info', 'pygments-*.dist-info'
    )
    foreach ($pattern in $artifacts) {
        foreach ($item in Get-ChildItem -LiteralPath $siteRoot -Filter $pattern -ErrorAction SilentlyContinue) {
            Copy-Item -LiteralPath $item.FullName -Destination $testDeps -Recurse -Force
        }
    }
    foreach ($required in @('pytest', '_pytest', 'pytest_asyncio', 'iniconfig', 'packaging', 'pluggy')) {
        if (!(Test-Path -LiteralPath (Join-Path $testDeps $required))) {
            throw "Cached local pytest dependency is missing: $required. No installation or network access was attempted."
        }
    }

    $mountRoot = "type=bind,source=$root,target=/workspace,readonly"
    $mountDeps = "type=bind,source=$testDeps,target=/test-deps,readonly"
    # docker run --network none --read-only --pids-limit 128 --cpus 2 --memory 3g --user 10001:10001
    $common = @(
        'run', '--rm', '--network', 'none', '--read-only', '--pids-limit', '128',
        '--cpus', '2', '--memory', '3g', '--tmpfs', '/tmp:rw,nosuid,nodev,uid=10001,gid=10001,mode=0700,size=512m',
        '--mount', $mountRoot, '--mount', $mountDeps,
        '--workdir', '/workspace/src/ai-agent-orchestrator',
        '--env', 'PYTHONPATH=/workspace/src/ai-agent-orchestrator:/workspace:/test-deps',
        '--env', 'PYTHONDONTWRITEBYTECODE=1', '--user', '10001:10001', $imageId
    )

    $collectArgs = $common + @('python', '-m', 'pytest', '--collect-only', '-q', '-p', 'no:cacheprovider')
    $collectOutput = @(& $docker.Source @collectArgs 2>&1)
    if ($LASTEXITCODE -ne 0) { throw "Cached-image collection failed: $($collectOutput -join [Environment]::NewLine)" }
    $collectionText = $collectOutput -join [Environment]::NewLine
    $countLines = [regex]::Matches($collectionText, '(?m)^tests/.+?: (?<count>\d+)\s*$')
    if ($countLines.Count -eq 0) { throw "Could not determine collected pytest count: $collectionText" }
    $collectedCount = 0
    foreach ($countLine in $countLines) { $collectedCount += [int]$countLine.Groups['count'].Value }

    $testArgs = $common + @('python', '-m', 'pytest', '-q', '-p', 'no:cacheprovider', '--basetemp=/tmp/pytest-tmp')
    $testOutput = @(& $docker.Source @testArgs 2>&1)
    $testExit = $LASTEXITCODE
    $testText = $testOutput -join [Environment]::NewLine
    if ($testExit -ne 0) { throw "Cached-image tests failed (exit $testExit): $testText" }
    $markerLines = [regex]::Matches($testText, '(?m)^\s*(?<markers>[.sFxX]+)(?:\s|$)')
    $resultMarkers = ($markerLines | ForEach-Object { $_.Groups['markers'].Value }) -join ''
    $passedCount = ([regex]::Matches($resultMarkers, '\.')).Count
    if ($resultMarkers.Length -ne $collectedCount -or $passedCount -ne $collectedCount) {
        throw "Expected $collectedCount passing tests and no skips/failures in the immutable image; markers=$($resultMarkers.Length), passed=$passedCount. Result: $testText"
    }

    Write-Output "Cached image: $imageId"
    Write-Output "Collected: $collectedCount; passed: $collectedCount"
    Write-Output "Supplemental only: pytest-asyncio $asyncioVersion differs from locked 1.3.0; exact uv --locked --offline remains blocked by missing botocore 1.44.20."
    Write-Output $testText
} finally {
    if (Test-Path -LiteralPath $testDeps) { Remove-Item -LiteralPath $testDeps -Recurse -Force }
}
