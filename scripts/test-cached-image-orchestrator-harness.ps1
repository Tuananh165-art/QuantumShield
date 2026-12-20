$ErrorActionPreference = 'Stop'
$harness = Join-Path $PSScriptRoot 'test-orchestrator-cached-image.ps1'
if (!(Test-Path -LiteralPath $harness -PathType Leaf)) {
    throw 'Supplemental cached-image orchestrator harness is missing.'
}

$source = Get-Content -LiteralPath $harness -Raw
$implementation = Join-Path $PSScriptRoot 'test-orchestrator-cached-image.ps1'
$validator = Join-Path $PSScriptRoot 'validate-all-local.ps1'
foreach ($path in @($harness, $implementation, $validator)) {
    $tokens = $null
    $parseErrors = $null
    [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$parseErrors) | Out-Null
    if ($parseErrors.Count -gt 0) { throw "PowerShell parse errors in $path" }
}

$required = @(
    "quantumshield/ai-agent-orchestrator:local-v1",
    'image inspect',
    'image ID',
    '--network none',
    '--read-only',
    '--pids-limit 128',
    '--cpus 2',
    '--memory 3g',
    '--tmpfs',
    'target=/workspace,readonly',
    'target=/test-deps,readonly',
    '--user 10001:10001',
    'pytest-asyncio',
    'supplemental',
    'botocore',
    'finally'
)
foreach ($text in $required) {
    if (!$source.Contains($text)) { throw "Cached-image harness omitted required boundary: $text" }
}
if ($source -match '(?im)docker\s+(pull|build)\b' -or
    $source -match 'typing_extensions\.py|typing_extensions-[^\s'']+\.dist-info') {
    throw 'Cached-image harness must not pull/build or shadow application runtime packages from the host.'
}

Write-Output 'Cached-image orchestrator harness contract tests passed.'
