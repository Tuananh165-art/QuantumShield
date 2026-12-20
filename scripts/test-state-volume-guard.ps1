$ErrorActionPreference = 'Stop'
$scriptPath = Join-Path $PSScriptRoot 'test-local-state-volume.ps1'
$output = @(& powershell.exe -NoProfile -File $scriptPath -SelfTest 2>&1)
$exitCode = $LASTEXITCODE
if ($exitCode -ne 0 -or ($output | Out-String) -notmatch 'State-volume quarantine guard self-tests passed\.') {
    throw "State-volume quarantine guard self-test failed: $(($output | Out-String).Trim())"
}
Write-Output 'State-volume quarantine guard fixture passed.'
