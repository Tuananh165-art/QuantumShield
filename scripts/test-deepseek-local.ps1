[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$projectDir = Join-Path $repoRoot 'src/ai-agent-orchestrator'
$envFile = Join-Path $repoRoot '.env'
$oldKey = [Environment]::GetEnvironmentVariable('DEEPSEEK_API_KEY', 'Process')
$oldMode = [Environment]::GetEnvironmentVariable('QS_LLM_MODE', 'Process')
$oldModel = [Environment]::GetEnvironmentVariable('QS_LLM_MODEL', 'Process')
$key = $oldKey

try {
    if ([string]::IsNullOrWhiteSpace($key)) {
        if (-not (Test-Path -LiteralPath $envFile -PathType Leaf)) {
            throw 'No DEEPSEEK_API_KEY was found in the process environment or local .env file.'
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
        throw 'DEEPSEEK_API_KEY is missing or has invalid whitespace.'
    }

    $env:DEEPSEEK_API_KEY = $key
    $env:QS_LLM_MODE = 'deepseek'
    $env:QS_LLM_MODEL = 'deepseek-flash'

    $localPython = Join-Path $projectDir '.venv/Scripts/python.exe'
    if (Test-Path -LiteralPath $localPython -PathType Leaf) {
        $workDir = $projectDir
        $executable = $localPython
        $arguments = @('-m', 'qshield.deepseek_smoke')
    }
    else {
        $workDir = $repoRoot
        $executable = 'uv'
        $arguments = @('run', '--locked', '--project', $projectDir, '--', 'python', '-m', 'qshield.deepseek_smoke')
        if (-not (Get-Command $executable -ErrorAction SilentlyContinue)) {
            throw 'No local project Python or uv executable is available for the DeepSeek smoke.'
        }
    }
    Push-Location $workDir
    try {
        $smokeOutput = & $executable @arguments 2>&1
        $exitCode = $LASTEXITCODE
        foreach ($line in $smokeOutput) {
            $safeLine = [string]$line
            if ($safeLine -match '^DeepSeek API smoke: (PASS|FAIL);') {
                Write-Output $safeLine
            }
        }
    }
    finally {
        Pop-Location
    }
    if ($exitCode -ne 0) {
        throw 'DeepSeek API smoke failed; credential and provider response were suppressed.'
    }
    Write-Output 'DeepSeek API smoke passed. One small request was sent; review current provider billing before repeated runs.'
}
finally {
    $key = $null
    if ($null -eq $oldKey) { Remove-Item Env:DEEPSEEK_API_KEY -ErrorAction SilentlyContinue } else { $env:DEEPSEEK_API_KEY = $oldKey }
    if ($null -eq $oldMode) { Remove-Item Env:QS_LLM_MODE -ErrorAction SilentlyContinue } else { $env:QS_LLM_MODE = $oldMode }
    if ($null -eq $oldModel) { Remove-Item Env:QS_LLM_MODEL -ErrorAction SilentlyContinue } else { $env:QS_LLM_MODEL = $oldModel }
}
