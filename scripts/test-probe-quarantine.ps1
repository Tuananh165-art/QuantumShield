$ErrorActionPreference = 'Stop'
$output = & (Join-Path $PSScriptRoot 'probe-quarantine.ps1') -SelfTest
if (($output | Out-String) -notmatch 'Quarantine probe synthetic self-tests passed\.') {
    throw 'Quarantine probe self-tests failed.'
}
Write-Output 'Quarantine probe fixture tests passed.'
