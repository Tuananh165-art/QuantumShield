$ErrorActionPreference = 'Stop'
$output = & (Join-Path $PSScriptRoot 'demo-attack.ps1') -SelfTest
if (($output | Out-String) -notmatch 'Safe demo fixture tests passed\.') {
    throw 'Safe demo self-tests failed.'
}
$demo = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'demo-attack.ps1') -Raw
if (!$demo.Contains("`$ReadHoneySecret -and `$Context -cne 'kind-quantumshield'") -or
    !$demo.Contains("cat /usr/src/app/.env.backup >/dev/null") -or
    !$demo.Contains("'-c', 'server'") -or
    !$demo.Contains('Get-HoneyOccurrenceCount') -or
    !$demo.Contains("event.provenance -ceq 'falco'") -or
    !$demo.Contains('MaximumRedirection 0')) {
    throw 'Live honey-secret demonstration must be local-only, discard marker contents, and confirm a new Falco incident.'
}
$output = & (Join-Path $PSScriptRoot 'reset-demo.ps1') -SelfTest
if (($output | Out-String) -notmatch 'Demo reset fixture tests passed\.') {
    throw 'Demo reset self-tests failed.'
}
Write-Output 'Demo replay and reset fixture tests passed.'
