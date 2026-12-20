$ErrorActionPreference = 'Stop'
$installer = Join-Path $PSScriptRoot 'install-ambient-pqc.ps1'
if (!(Test-Path -LiteralPath $installer)) { throw 'Guarded Ambient installer is missing.' }

& $installer -SelfTest
if ($LASTEXITCODE -ne 0) { throw 'Guarded Ambient installer self-test failed.' }

$source = Get-Content -LiteralPath $installer -Raw
if ($source -notmatch "\$Context -cne 'kind-quantumshield'") {
    throw 'Ambient installer must require the dedicated local context.'
}
if ($source -notmatch "helm version --short" -or $source -notmatch "v4\.3\.3") {
    throw 'Ambient installer must require the pinned Helm 4.3.3 client.'
}
if ($source -notmatch "Invoke-QsHelmUpgrade 'qshield-selftest' 'istio/base'" -or
    $source -notmatch "Invoke-QsAmbientApply 'qshield-selftest-overlay'") {
    throw 'Ambient self-test must execute both guarded mutation helpers with mock commands.'
}
$helmHelper = [regex]::Match($source, '(?s)function Invoke-QsHelmUpgrade.*?\n}')
$applyHelper = [regex]::Match($source, '(?s)function Invoke-QsAmbientApply.*?\n}')
if (!$helmHelper.Success -or !$applyHelper.Success -or
    $helmHelper.Value.IndexOf('Assert-QsNoPaymentQuarantine', [StringComparison]::Ordinal) -lt 0 -or
    $helmHelper.Value.IndexOf('& $helm', [StringComparison]::Ordinal) -lt 0 -or
    $helmHelper.Value.IndexOf('Assert-QsNoPaymentQuarantine', [StringComparison]::Ordinal) -gt
        $helmHelper.Value.IndexOf('& $helm', [StringComparison]::Ordinal) -or
    $applyHelper.Value.IndexOf('Assert-QsNoPaymentQuarantine', [StringComparison]::Ordinal) -lt 0 -or
    $applyHelper.Value.IndexOf('& $kubectl', [StringComparison]::Ordinal) -lt 0 -or
    $applyHelper.Value.IndexOf('Assert-QsNoPaymentQuarantine', [StringComparison]::Ordinal) -gt
        $applyHelper.Value.IndexOf('& $kubectl', [StringComparison]::Ordinal)) {
    throw 'Quarantine guards must run inside every Ambient Helm upgrade and overlay apply helper.'
}

$guide = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\kustomize\components\istio-ambient-pqc\README.md') -Raw
if ($guide -notmatch 'install-ambient-pqc\.ps1' -or $guide -match '(?m)^helm upgrade --install') {
    throw 'Ambient guide must use the guarded installer instead of raw Helm mutations.'
}
Write-Output 'Guarded Ambient installer fixture tests passed.'
