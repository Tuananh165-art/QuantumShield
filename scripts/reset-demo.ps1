[CmdletBinding(PositionalBinding = $false)]
param([string] $Context, [switch] $SelfTest)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'local-kube-delete.ps1')

function Assert-DemoCanary([object] $Resource, [string] $Kind) {
    $expectedName = if ($Kind -eq 'Pod') { 'quantumshield-canary' } else { 'quantumshield-canary-marker' }
    if ($Resource.kind -ne $Kind -or $Resource.metadata.namespace -ne 'boutique' -or
        $Resource.metadata.name -ne $expectedName -or
        $Resource.metadata.annotations.'quantumshield.io/demo' -ne 'true' -or
        $Resource.metadata.labels.app -ne 'quantumshield-canary' -or
        !$Resource.metadata.uid -or !$Resource.metadata.resourceVersion) {
        throw "Refusing to remove an unowned $Kind; expected the labeled QuantumShield canary in boutique."
    }
    if ($Kind -eq 'Pod' -and $Resource.metadata.labels.'quantumshield.io/network-state' -ne 'active') {
        throw 'Refusing to remove a canary Pod whose network state changed.'
    }
    if ($Kind -eq 'ConfigMap' -and ($Resource.immutable -ne $true -or
        $Resource.data.marker -ne 'public QuantumShield test marker')) {
        throw 'Refusing to remove a ConfigMap that is not the immutable public demo marker.'
    }
}

if ($SelfTest) {
    $pod = [pscustomobject]@{ kind = 'Pod'; metadata = [pscustomobject]@{
        namespace = 'boutique'; name = 'quantumshield-canary';
        uid = '01234567-89ab-cdef-0123-456789abcdef'; resourceVersion = '17'
        labels = [pscustomobject]@{ app = 'quantumshield-canary'; 'quantumshield.io/network-state' = 'active' };
        annotations = [pscustomobject]@{ 'quantumshield.io/demo' = 'true' }
    } }
    Assert-DemoCanary $pod 'Pod'
    $deleteOptions = New-QsLocalDeleteOptions $pod.metadata.uid $pod.metadata.resourceVersion
    if ($deleteOptions.preconditions.uid -ne $pod.metadata.uid -or
        $deleteOptions.preconditions.resourceVersion -ne $pod.metadata.resourceVersion) {
        throw 'Reset fixture omitted the canary UID or resourceVersion delete precondition.'
    }
    $pod.metadata.name = 'paymentservice-0'
    $rejected = $false
    try { Assert-DemoCanary $pod 'Pod' } catch { $rejected = $true }
    if (!$rejected) { throw 'Reset fixture accepted a non-demo Pod.' }
    Write-Output 'Demo reset fixture tests passed.'
    return
}

if (!$Context) { throw 'Specify -Context explicitly.' }
. (Join-Path $PSScriptRoot 'check-local-context.ps1') -Context $Context | Out-Null

$resources = @(
    @{ Kind = 'Pod'; Name = 'quantumshield-canary' },
    @{ Kind = 'ConfigMap'; Name = 'quantumshield-canary-marker' }
)
$found = @()
foreach ($item in $resources) {
    $raw = & kubectl "--context=$Context" get $item.Kind -n boutique $item.Name -o json --ignore-not-found
    if ($LASTEXITCODE -ne 0) { throw "Could not inspect exact demo $($item.Kind)." }
    if ($raw) {
        $resource = ($raw -join "`n") | ConvertFrom-Json
        Assert-DemoCanary $resource $item.Kind
        $found += @{
            Kind = $item.Kind; Name = $item.Name
            Uid = [string]$resource.metadata.uid; ResourceVersion = [string]$resource.metadata.resourceVersion
        }
    }
}
foreach ($item in $found) {
    Invoke-QsLocalUidDelete -Context $Context -Namespace 'boutique' -Kind $item.Kind `
        -Name $item.Name -Uid $item.Uid -ResourceVersion $item.ResourceVersion
}
Write-Output "Removed $($found.Count) owned canary resource(s); incidents, evidence and application resources were left untouched."
