[CmdletBinding()]
param(
    [switch]$UseDeepSeek,
    [ValidateSet('Approve', 'Reject')]
    [string]$Decision
)

$ErrorActionPreference = 'Stop'
$repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$projectDir = Join-Path $repoRoot 'src/ai-agent-orchestrator'
$envFile = Join-Path $repoRoot '.env'
$envNames = @(
    'DEEPSEEK_API_KEY',
    'QS_LLM_MODE',
    'QS_LLM_ALLOW_SYNTHETIC_INCIDENTS',
    'QS_LLM_MODEL',
    'QS_AGENT_DEMO_USE_DEEPSEEK',
    'QS_AGENT_DEMO_DECISION'
)
$oldValues = @{}
foreach ($name in $envNames) {
    $oldValues[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
}
$key = $null
$exitCode = 1

try {
    if ($UseDeepSeek) {
        $key = [Environment]::GetEnvironmentVariable('DEEPSEEK_API_KEY', 'Process')
        if ([string]::IsNullOrWhiteSpace($key)) {
            if (-not (Test-Path -LiteralPath $envFile -PathType Leaf)) {
                throw 'Không tìm thấy .env local có DEEPSEEK_API_KEY.'
            }
            foreach ($line in [IO.File]::ReadAllLines($envFile)) {
                $match = [regex]::Match($line, '^\s*(?:export\s+)?DEEPSEEK_API_KEY\s*=\s*(.*?)\s*$')
                if (-not $match.Success) { continue }
                $key = $match.Groups[1].Value.Trim()
                if ($key.Length -ge 2 -and (($key[0] -eq '"' -and $key[$key.Length - 1] -eq '"') -or
                        ($key[0] -eq "'" -and $key[$key.Length - 1] -eq "'"))) {
                    $key = $key.Substring(1, $key.Length - 2)
                }
                break
            }
        }
        if ([string]::IsNullOrWhiteSpace($key) -or $key -match '\s') {
            throw 'DEEPSEEK_API_KEY đang thiếu hoặc sai định dạng; key không được hiển thị.'
        }
        $env:DEEPSEEK_API_KEY = $key
        $env:QS_LLM_MODE = 'deepseek'
        $env:QS_LLM_ALLOW_SYNTHETIC_INCIDENTS = 'true'
        $env:QS_LLM_MODEL = 'deepseek-flash'
        $env:QS_AGENT_DEMO_USE_DEEPSEEK = 'true'
        Write-Output 'Đang chạy demo local với một request DeepSeek synthetic-safe; nhà cung cấp có thể tính phí.'
    }
    else {
        Remove-Item Env:DEEPSEEK_API_KEY -ErrorAction SilentlyContinue
        $env:QS_LLM_MODE = 'local'
        $env:QS_LLM_ALLOW_SYNTHETIC_INCIDENTS = 'false'
        $env:QS_LLM_MODEL = 'deepseek-flash'
        $env:QS_AGENT_DEMO_USE_DEEPSEEK = 'false'
        Write-Output 'Đang chạy demo local deterministic; không đọc .env và không gọi LLM provider.'
    }
    if ($Decision) { $env:QS_AGENT_DEMO_DECISION = $Decision.ToLowerInvariant() }
    else { Remove-Item Env:QS_AGENT_DEMO_DECISION -ErrorAction SilentlyContinue }

    $localPython = Join-Path $projectDir '.venv/Scripts/python.exe'
    if (Test-Path -LiteralPath $localPython -PathType Leaf) {
        Push-Location $projectDir
        try {
            $ErrorActionPreference = 'Continue'
            & $localPython -m demo.agent_walkthrough
            $exitCode = $LASTEXITCODE
        }
        finally { Pop-Location }
    }
    else {
        if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
            throw 'Không tìm thấy Python .venv hoặc uv. Hãy cài dependency theo hướng dẫn package.'
        }
        Push-Location $projectDir
        try {
            $ErrorActionPreference = 'Continue'
            & uv run --locked --project $projectDir python -m demo.agent_walkthrough
            $exitCode = $LASTEXITCODE
        }
        finally { Pop-Location }
    }
    if ($exitCode -ne 0) { throw 'Demo local thất bại; output không chứa key provider.' }
}
finally {
    $key = $null
    foreach ($name in $envNames) {
        if ($null -eq $oldValues[$name]) {
            Remove-Item "Env:$name" -ErrorAction SilentlyContinue
        }
        else {
            [Environment]::SetEnvironmentVariable($name, $oldValues[$name], 'Process')
        }
    }
}
