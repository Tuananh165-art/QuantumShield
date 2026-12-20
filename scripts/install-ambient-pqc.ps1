[CmdletBinding(PositionalBinding = $false)]
param(
    [string] $Context,
    [switch] $SelfTest
)

$ErrorActionPreference = 'Stop'

function Assert-QsNoPaymentQuarantine([object] $PodList = $null) {
    if ($null -eq $PodList -and $null -ne $script:KubectlCommand) {
        $podJson = & $script:KubectlCommand.Source "--context=$script:Context" '-n' 'boutique' 'get' 'pods' '-l' 'app=paymentservice' '-o' 'json'
        if ($LASTEXITCODE -ne 0 -or !$podJson) {
            throw 'Could not refresh paymentservice Pod state; refusing Ambient changes.'
        }
        try { $PodList = ($podJson -join [Environment]::NewLine) | ConvertFrom-Json }
        catch { throw 'Could not parse refreshed paymentservice Pod state; refusing Ambient changes.' }
        $script:PaymentPodList = $PodList
    }
    if ($null -eq $PodList -or $null -eq $PodList.items -or
        $PodList.items -isnot [System.Collections.IEnumerable]) {
        throw 'Kubernetes returned an invalid paymentservice Pod list; refusing Ambient changes.'
    }

    $readyActiveCount = 0
    foreach ($pod in $PodList.items) {
        if ($null -eq $pod.metadata -or $null -eq $pod.metadata.labels -or
            $pod.metadata.labels.app -cne 'paymentservice' -or
            [string]::IsNullOrWhiteSpace([string]$pod.metadata.name)) {
            throw 'Kubernetes returned an unexpected paymentservice Pod; refusing Ambient changes.'
        }

        $networkState = [string]$pod.metadata.labels.'quantumshield.io/network-state'
        if ($networkState -ceq 'quarantined') {
            throw "Paymentservice Pod '$($pod.metadata.name)' is quarantined; preserve forensic evidence before changing Ambient resources."
        }
        if ($networkState -cne 'active') {
            throw "Paymentservice Pod '$($pod.metadata.name)' has an unknown network state; refusing Ambient changes."
        }

        $isRunning = $pod.status.phase -ceq 'Running'
        $isReady = $false
        if ($null -ne $pod.status.containerStatuses -and
            $pod.status.containerStatuses -is [System.Collections.IEnumerable]) {
            $containers = @($pod.status.containerStatuses)
            $isReady = $containers.Count -gt 0
            foreach ($container in $containers) {
                if ($null -eq $container -or $container.ready -ne $true) { $isReady = $false }
            }
        }
        if ($isRunning -and $isReady) { $readyActiveCount++ }
    }

    if ($readyActiveCount -eq 0) {
        throw 'No active Running/Ready paymentservice Pod exists; refusing Ambient changes.'
    }
}

function Invoke-QsHelmUpgrade([string] $Release, [string] $Chart, [string[]] $ChartArguments) {
    Assert-QsNoPaymentQuarantine
    $helm = $script:HelmCommand.Source
    $arguments = @('upgrade', '--install', $Release, $Chart, '--version', '1.32.1',
        '-n', 'istio-system', '--kube-context', $script:Context, '--wait', '--timeout', '10m') + $ChartArguments
    & $helm @arguments
    if ($LASTEXITCODE -ne 0) { throw "Helm failed while installing '$Release'." }
}

function Invoke-QsAmbientApply([string] $OverlayPath) {
    Assert-QsNoPaymentQuarantine
    $kubectl = $script:KubectlCommand.Source
    & $kubectl "--context=$script:Context" 'apply' '-k' $OverlayPath
    if ($LASTEXITCODE -ne 0) { throw 'Could not apply the Ambient PQC overlay.' }
}

if ($SelfTest) {
    $active = @{ items = @(@{ metadata = @{ name = 'payment-active'; labels = @{
        app = 'paymentservice'; 'quantumshield.io/network-state' = 'active'
    } }; status = @{ phase = 'Running'; containerStatuses = @(@{ ready = $true }) } }) }
    Assert-QsNoPaymentQuarantine $active

    $fixtures = @(
        @{ name = 'quarantined'; list = @{ items = @(@{ metadata = @{ name = 'payment-quarantined'; labels = @{
            app = 'paymentservice'; 'quantumshield.io/network-state' = 'quarantined'
        } }; status = @{ phase = 'Running'; containerStatuses = @(@{ ready = $true }) } }) } },
        @{ name = 'unknown-state'; list = @{ items = @(@{ metadata = @{ name = 'payment-unknown'; labels = @{
            app = 'paymentservice'; 'quantumshield.io/network-state' = 'pending'
        } }; status = @{ phase = 'Running'; containerStatuses = @(@{ ready = $true }) } }) } },
        @{ name = 'empty'; list = @{ items = @() } },
        @{ name = 'not-ready'; list = @{ items = @(@{ metadata = @{ name = 'payment-not-ready'; labels = @{
            app = 'paymentservice'; 'quantumshield.io/network-state' = 'active'
        } }; status = @{ phase = 'Running'; containerStatuses = @(@{ ready = $false }) } }) } },
        @{ name = 'malformed'; list = @{ unexpected = @() } },
        @{ name = 'wrong-selector'; list = @{ items = @(@{ metadata = @{ name = 'frontend'; labels = @{
            app = 'frontend'; 'quantumshield.io/network-state' = 'active'
        } }; status = @{ phase = 'Running'; containerStatuses = @(@{ ready = $true }) } }) } }
    )
    foreach ($fixture in $fixtures) {
        try {
            Assert-QsNoPaymentQuarantine $fixture.list
            throw "Ambient guard accepted the $($fixture.name) fixture."
        } catch {
            if ($_.Exception.Message -eq "Ambient guard accepted the $($fixture.name) fixture.") { throw }
        }
    }

    function helm {
        $global:QsAmbientHelmCalls++
        $global:LASTEXITCODE = 0
    }
    function kubectl {
        param([Parameter(ValueFromRemainingArguments = $true)][object[]] $Arguments)
        $global:LASTEXITCODE = 0
        if ($Arguments -contains 'apply') {
            $global:QsAmbientApplyCalls++
            return
        }
        $global:QsAmbientReadCalls++
        if ($global:QsAmbientPodFixture -is [string]) {
            Write-Output $global:QsAmbientPodFixture
        } else {
            ConvertTo-Json -InputObject $global:QsAmbientPodFixture -Depth 20 -Compress
        }
    }

    $script:Context = 'qshield-selftest'
    $script:HelmCommand = @{ Source = 'helm' }
    $script:KubectlCommand = @{ Source = 'kubectl' }
    $global:QsAmbientHelmCalls = 0
    $global:QsAmbientApplyCalls = 0
    $global:QsAmbientReadCalls = 0
    $global:QsAmbientPodFixture = $active
    Invoke-QsHelmUpgrade 'qshield-selftest' 'istio/base' @()
    Invoke-QsAmbientApply 'qshield-selftest-overlay'
    if ($global:QsAmbientHelmCalls -ne 1 -or $global:QsAmbientApplyCalls -ne 1 -or
        $global:QsAmbientReadCalls -ne 2) {
        throw 'Active mocked paymentservice state did not authorize exactly one guarded Helm and overlay command.'
    }

    $blockingFixtures = @(
        @{ name = 'quarantined'; value = $fixtures[0].list },
        @{ name = 'unknown-state'; value = $fixtures[1].list },
        @{ name = 'empty'; value = $fixtures[2].list },
        @{ name = 'not-ready'; value = $fixtures[3].list },
        @{ name = 'malformed'; value = '{"unexpected":[]}' }
    )
    foreach ($blockedFixture in $blockingFixtures) {
        $global:QsAmbientPodFixture = $blockedFixture.value
        $beforeHelm = $global:QsAmbientHelmCalls
        $beforeApply = $global:QsAmbientApplyCalls
        $beforeReads = $global:QsAmbientReadCalls
        foreach ($operation in @('helm','apply')) {
            try {
                if ($operation -ceq 'helm') {
                    Invoke-QsHelmUpgrade 'qshield-selftest' 'istio/base' @()
                } else {
                    Invoke-QsAmbientApply 'qshield-selftest-overlay'
                }
                throw "Ambient $operation helper accepted the $($blockedFixture.name) mocked state."
            } catch {
                if ($_.Exception.Message -eq "Ambient $operation helper accepted the $($blockedFixture.name) mocked state.") { throw }
            }
        }
        if ($global:QsAmbientHelmCalls -ne $beforeHelm -or
            $global:QsAmbientApplyCalls -ne $beforeApply -or
            $global:QsAmbientReadCalls -ne ($beforeReads + 2)) {
            throw "Ambient mutation helper did not refresh and fail closed for the $($blockedFixture.name) state."
        }
    }

    Remove-Item Function:\helm, Function:\kubectl -ErrorAction SilentlyContinue
    Remove-Variable QsAmbientHelmCalls, QsAmbientApplyCalls, QsAmbientReadCalls, QsAmbientPodFixture -Scope Global -ErrorAction SilentlyContinue
    Write-Output 'Guarded Ambient installer self-test passed.'
    exit 0
}

if (!$PSBoundParameters.ContainsKey('Context') -or $Context -cne 'kind-quantumshield') {
    throw 'Specify the dedicated local context explicitly: -Context kind-quantumshield.'
}

$script:Context = $Context
$script:HelmCommand = Get-Command helm -ErrorAction SilentlyContinue
$script:KubectlCommand = Get-Command kubectl -ErrorAction SilentlyContinue
if ($null -eq $script:HelmCommand -or $null -eq $script:KubectlCommand) {
    throw 'Both Helm and kubectl must be installed before Ambient setup.'
}

& (Join-Path $PSScriptRoot 'check-local-context.ps1') -Context $Context | Out-Null
$podJson = & $script:KubectlCommand.Source "--context=$Context" '-n' 'boutique' 'get' 'pods' '-l' 'app=paymentservice' '-o' 'json'
if ($LASTEXITCODE -ne 0 -or !$podJson) {
    throw 'Could not inspect paymentservice Pods; refusing Ambient changes.'
}
try { $script:PaymentPodList = ($podJson -join [Environment]::NewLine) | ConvertFrom-Json }
catch { throw 'Could not parse the paymentservice Pod list; refusing Ambient changes.' }
Assert-QsNoPaymentQuarantine $script:PaymentPodList

$helmVersion = & helm version --short
if ($LASTEXITCODE -ne 0 -or [string]$helmVersion -notmatch '^v4\.3\.3(?:\+.*)?$') {
    throw "Ambient setup requires Helm v4.3.3; found '$helmVersion'."
}

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    Assert-QsNoPaymentQuarantine
    & $script:HelmCommand.Source 'repo' 'add' 'istio' 'https://blob.istio.io/istio-release/charts' '--force-update'
    if ($LASTEXITCODE -ne 0) { throw 'Could not configure the pinned Istio chart repository.' }

    Invoke-QsHelmUpgrade 'istio-base' 'istio/base' @('--create-namespace')
    Invoke-QsHelmUpgrade 'istiod' 'istio/istiod' @('--set', 'profile=ambient', '--values', 'kustomize/components/istio-ambient-pqc/istiod-values.yaml')
    Invoke-QsHelmUpgrade 'istio-cni' 'istio/cni' @('--values', 'kustomize/components/istio-ambient-pqc/cni-values.yaml')
    Invoke-QsHelmUpgrade 'ztunnel' 'istio/ztunnel' @('--values', 'kustomize/components/istio-ambient-pqc/ztunnel-values.yaml')
    Invoke-QsAmbientApply 'kustomize/overlays/ambient-pqc-nginx'
} finally {
    Pop-Location
}
