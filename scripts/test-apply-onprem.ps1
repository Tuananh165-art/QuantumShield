$ErrorActionPreference = 'Stop'
$applyScript = Join-Path $PSScriptRoot 'apply-onprem.ps1'
if (!(Test-Path -LiteralPath $applyScript)) { throw 'Guarded on-prem apply script is missing.' }

& $applyScript -SelfTest
if ($LASTEXITCODE -ne 0) { throw 'Guarded on-prem apply self-test failed.' }

$source = Get-Content -LiteralPath $applyScript -Raw
$contextCheck = $source.IndexOf("check-local-context.ps1", [StringComparison]::Ordinal)
$podRead = $source.IndexOf("get pods", [StringComparison]::Ordinal)
$quarantineGuard = $source.IndexOf("quarantined paymentservice Pod", [StringComparison]::Ordinal)
$apply = $source.IndexOf("apply -k kustomize", [StringComparison]::Ordinal)
if ($contextCheck -lt 0 -or $podRead -le $contextCheck -or $quarantineGuard -le $podRead -or $apply -le $quarantineGuard) {
    throw 'The local context and quarantine checks must run before the aggregate apply.'
}
Write-Output 'Guarded on-prem apply fixture tests passed.'
