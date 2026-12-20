[CmdletBinding(PositionalBinding = $false)]
param(
    [string] $Context,
    [switch] $SelfTest
)

$ErrorActionPreference = 'Stop'

function Get-QsQuarantinedPaymentPods([object] $PodList) {
    if ($null -eq $PodList -or $null -eq $PodList.items -or $PodList.items -isnot [System.Collections.IEnumerable]) {
        throw 'Kubernetes returned an invalid paymentservice Pod list; refusing to apply.'
    }

    $quarantined = @()
    foreach ($pod in $PodList.items) {
        if ($null -eq $pod.metadata -or $null -eq $pod.metadata.labels -or
            $pod.metadata.labels.app -cne 'paymentservice') {
            throw 'Kubernetes returned an unexpected Pod for the paymentservice selector; refusing to apply.'
        }
        if ($pod.metadata.labels.'quantumshield.io/network-state' -ceq 'quarantined') {
            $quarantined += [string]$pod.metadata.name
        }
    }
    return $quarantined
}

if ($SelfTest) {
    $activeOnly = @{ items = @(@{ metadata = @{ name = 'payment-active'; labels = @{
        app = 'paymentservice'; 'quantumshield.io/network-state' = 'active'
    } } }) }
    $quarantined = @{ items = @(@{ metadata = @{ name = 'payment-quarantined'; labels = @{
        app = 'paymentservice'; 'quantumshield.io/network-state' = 'quarantined'
    } } }) }
    $empty = @{ items = @() }
    if (@(Get-QsQuarantinedPaymentPods $activeOnly).Count -ne 0 -or
        @(Get-QsQuarantinedPaymentPods $empty).Count -ne 0 -or
        (Get-QsQuarantinedPaymentPods $quarantined) -cnotcontains 'payment-quarantined') {
        throw 'Paymentservice quarantine detection self-test failed.'
    }
    try {
        Get-QsQuarantinedPaymentPods @{ unexpected = @() } | Out-Null
        throw 'Malformed Pod lists must be rejected.'
    } catch {
        if ($_.Exception.Message -eq 'Malformed Pod lists must be rejected.') { throw }
    }
    try {
        Get-QsQuarantinedPaymentPods @{ items = @(@{ metadata = @{ labels = @{ app = 'frontend' } } }) } | Out-Null
        throw 'Unexpected selector results must be rejected.'
    } catch {
        if ($_.Exception.Message -eq 'Unexpected selector results must be rejected.') { throw }
    }
    Write-Output 'Guarded on-prem apply self-test passed.'
    exit 0
}

if (!$PSBoundParameters.ContainsKey('Context') -or $Context -cne 'kind-quantumshield') {
    throw 'Specify the dedicated local context explicitly: -Context kind-quantumshield.'
}

& (Join-Path $PSScriptRoot 'check-local-context.ps1') -Context $Context | Out-Null
$podJson = & kubectl "--context=$Context" -n boutique get pods -l app=paymentservice -o json
if ($LASTEXITCODE -ne 0 -or !$podJson) {
    throw 'Could not inspect paymentservice Pods; refusing to apply.'
}
try { $podList = ($podJson -join [Environment]::NewLine) | ConvertFrom-Json }
catch { throw 'Could not parse the paymentservice Pod list; refusing to apply.' }
$quarantinedNames = @(Get-QsQuarantinedPaymentPods $podList)
if ($quarantinedNames.Count -gt 0) {
    throw "Found quarantined paymentservice Pod(s): $($quarantinedNames -join ', '). Preserve forensic evidence and close the incident before applying the aggregate overlay."
}

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    & kubectl "--context=$Context" apply -k kustomize
    if ($LASTEXITCODE -ne 0) { throw 'Could not apply the aggregate on-prem overlay.' }
} finally {
    Pop-Location
}
