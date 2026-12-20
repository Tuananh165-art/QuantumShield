[CmdletBinding(PositionalBinding = $false)]
param([string] $Context, [switch] $SelfTest)

$ErrorActionPreference = 'Stop'

function Assert-QsPaymentPodsSafeForRestart([object] $Pods) {
    if ($null -eq $Pods -or $null -eq $Pods.PSObject.Properties['items']) {
        throw 'Refusing orchestrator restart because payment Pod data is malformed.'
    }
    $items = @($Pods.items)
    if ($items.Count -eq 0) {
        throw 'Refusing orchestrator restart because no payment Pod is Ready to serve traffic.'
    }
    foreach ($pod in $items) {
        if ($null -eq $pod -or $null -eq $pod.metadata -or $null -eq $pod.metadata.labels) {
            throw 'Refusing orchestrator restart because a payment Pod is malformed.'
        }
        $state = $pod.metadata.labels.'quantumshield.io/network-state'
        if ($state -ceq 'quarantined') {
            throw 'Refusing orchestrator restart while a payment Pod is quarantined.'
        }
        if ($state -cne 'active') {
            throw 'Refusing orchestrator restart because a payment Pod has an unexpected network state.'
        }
    }
    $readyActive = @($items | Where-Object {
        $_.metadata.labels.'quantumshield.io/network-state' -ceq 'active' -and
        $_.status.phase -ceq 'Running' -and
        @($_.status.containerStatuses | Where-Object { $_.ready -eq $true }).Count -gt 0
    })
    if ($readyActive.Count -eq 0) {
        throw 'Refusing orchestrator restart because no active payment Pod is Ready to serve traffic.'
    }
}

if ($SelfTest) {
    $activePods = '{"items":[{"metadata":{"labels":{"quantumshield.io/network-state":"active"}},"status":{"phase":"Running","containerStatuses":[{"ready":true}]}}]}' | ConvertFrom-Json
    Assert-QsPaymentPodsSafeForRestart $activePods
    foreach ($fixture in @(
        @{ Name = 'empty'; Json = '{"items":[]}' },
        @{ Name = 'quarantined'; Json = '{"items":[{"metadata":{"labels":{"quantumshield.io/network-state":"quarantined"}}}]}' },
        @{ Name = 'unknown-state'; Json = '{"items":[{"metadata":{"labels":{"quantumshield.io/network-state":"unknown"}}}]}' },
        @{ Name = 'not-ready'; Json = '{"items":[{"metadata":{"labels":{"quantumshield.io/network-state":"active"}},"status":{"phase":"Running","containerStatuses":[{"ready":false}]}}]}' },
        @{ Name = 'malformed'; Json = '{"items":[{"metadata":{"labels":{}}}]}' }
    )) {
        $rejected = $false
        try { Assert-QsPaymentPodsSafeForRestart ($fixture.Json | ConvertFrom-Json) } catch { $rejected = $true }
        if (!$rejected) { throw "State-volume restart guard accepted the $($fixture.Name) payment fixture." }
    }
    Write-Output 'State-volume quarantine guard self-tests passed.'
    return
}

if ([string]::IsNullOrWhiteSpace($Context)) { throw 'Context is required.' }
if ($Context -cne 'kind-quantumshield') {
    throw 'State-volume restart acceptance requires the dedicated kind-quantumshield context.'
}
. (Join-Path $PSScriptRoot 'check-local-context.ps1') -Context $Context | Out-Null
$kubectl = (Get-Command kubectl -ErrorAction Stop).Source

function Invoke-QsKubectl([string[]] $Arguments) {
    $output = @(& $kubectl "--context=$Context" @Arguments 2>&1)
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0) {
        throw "kubectl failed ($($Arguments -join ' ')): $(($output -join ' ').Trim())"
    }
    return ($output -join [Environment]::NewLine)
}

function Get-QsOrchestratorPod {
    $list = Invoke-QsKubectl @('get', 'pods', '-n', 'security-ops', '-l', 'app=ai-agent-orchestrator', '-o', 'json') | ConvertFrom-Json
    if ($list.items.Count -ne 1) { throw 'Expected exactly one orchestrator Pod for the single-replica local deployment.' }
    $pod = $list.items[0]
    if ($pod.spec.nodeName -cne 'quantumshield-worker' -or $pod.status.phase -cne 'Running' -or
        @($pod.status.containerStatuses | Where-Object { $_.name -eq 'server' -and $_.ready -eq $true }).Count -ne 1) {
        throw 'The orchestrator Pod is not Ready on quantumshield-worker.'
    }
    return $pod
}

function Assert-QsNoPaymentQuarantine {
    $pods = Invoke-QsKubectl @('get', 'pods', '-n', 'boutique', '-l', 'app=paymentservice', '-o', 'json') | ConvertFrom-Json
    Assert-QsPaymentPodsSafeForRestart $pods
}

$claim = (Invoke-QsKubectl @('get', 'pvc', 'orchestrator-data', '-n', 'security-ops', '-o', 'json') | ConvertFrom-Json)
$volume = (Invoke-QsKubectl @('get', 'pv', 'qshield-kind', '-o', 'json') | ConvertFrom-Json)
$deployment = (Invoke-QsKubectl @('get', 'deployment', 'ai-agent-orchestrator', '-n', 'security-ops', '-o', 'json') | ConvertFrom-Json)
if ($claim.status.phase -cne 'Bound' -or $claim.spec.volumeName -cne 'qshield-kind' -or
    $claim.spec.storageClassName -cne 'qshield-kind' -or $volume.status.phase -cne 'Bound' -or
    $volume.spec.claimRef.namespace -cne 'security-ops' -or $volume.spec.claimRef.name -cne 'orchestrator-data' -or
    $volume.spec.local.path -cne '/var/local-path-provisioner/qshield' -or
    $volume.spec.nodeAffinity.required.nodeSelectorTerms[0].matchExpressions[0].values -notcontains 'quantumshield-worker' -or
    $deployment.spec.replicas -ne 1 -or $deployment.spec.strategy.type -cne 'Recreate' -or
    @($deployment.spec.template.spec.volumes | Where-Object {
        $_.name -eq 'orchestrator-data' -and $_.persistentVolumeClaim.claimName -eq 'orchestrator-data'
    }).Count -ne 1 -or
    @($deployment.spec.template.spec.containers[0].volumeMounts | Where-Object {
        $_.name -eq 'orchestrator-data' -and $_.mountPath -eq '/var/lib/qshield' -and !$_.readOnly
    }).Count -ne 1 -or $deployment.spec.template.spec.securityContext.runAsUser -ne 10001 -or
    $deployment.spec.template.spec.securityContext.fsGroup -ne $null) {
    throw 'The local orchestrator PV/PVC/deployment binding does not match the expected safe contract.'
}

$pod = Get-QsOrchestratorPod
Assert-QsNoPaymentQuarantine
$uidBefore = $pod.metadata.uid
$markerName = '.qshield-pvc-acceptance-' + [guid]::NewGuid().ToString('N')
$markerPath = "/var/lib/qshield/$markerName"
$markerValue = [guid]::NewGuid().ToString('N')
$pythonWrite = @"
import os,stat
p='$markerPath'
fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
with os.fdopen(fd,'wb') as f:
    f.write(b'$markerValue')
    f.flush()
    os.fsync(f.fileno())
s=os.stat(p)
d=os.stat(os.path.dirname(p))
assert os.getuid()==10001 and d.st_uid==10001 and stat.S_IMODE(d.st_mode)==0o700 and s.st_uid==10001 and stat.S_IMODE(s.st_mode)==0o600
print('marker-created')
"@
$pythonVerify = "import os,stat; from pathlib import Path; p=Path('$markerPath'); s=p.stat(); d=p.parent.stat(); assert os.getuid()==10001 and d.st_uid==10001 and stat.S_IMODE(d.st_mode)==0o700 and s.st_uid==10001 and stat.S_IMODE(s.st_mode)==0o600 and p.read_text()=='$markerValue'; print('marker-persisted')"
$pythonDelete = "import os; from pathlib import Path; p=Path('$markerPath'); p.unlink() if p.exists() and p.read_text()=='$markerValue' and p.stat().st_uid==10001 else None"
$attempted = $false
try {
    $attempted = $true
    $result = Invoke-QsKubectl @('exec', '-n', 'security-ops', $pod.metadata.name, '-c', 'server', '--', 'python', '-c', $pythonWrite)
    if ($result -notmatch '(?m)^marker-created\s*$') { throw 'The volume marker was not created with private ownership and mode.' }
    Assert-QsNoPaymentQuarantine
    Invoke-QsKubectl @('rollout', 'restart', 'deployment/ai-agent-orchestrator', '-n', 'security-ops') | Out-Null
    Invoke-QsKubectl @('rollout', 'status', 'deployment/ai-agent-orchestrator', '-n', 'security-ops', '--timeout=180s') | Out-Null
    $replacement = Get-QsOrchestratorPod
    if ($replacement.metadata.uid -ceq $uidBefore) { throw 'The orchestrator Pod did not restart.' }
    $verified = Invoke-QsKubectl @('exec', '-n', 'security-ops', $replacement.metadata.name, '-c', 'server', '--', 'python', '-c', $pythonVerify)
    if ($verified -notmatch '(?m)^marker-persisted\s*$') { throw 'The PVC marker did not survive the orchestrator restart.' }
    Write-Output 'PASS: orchestrator state volume stayed bound and preserved a private marker across Pod restart.'
} finally {
    if ($attempted) {
        try {
            $current = Get-QsOrchestratorPod
            Invoke-QsKubectl @('exec', '-n', 'security-ops', $current.metadata.name, '-c', 'server', '--', 'python', '-c', $pythonDelete) | Out-Null
        } catch {
            Write-Warning "Could not remove temporary marker $markerName; inspect the orchestrator PVC before retrying."
        }
    }
}
