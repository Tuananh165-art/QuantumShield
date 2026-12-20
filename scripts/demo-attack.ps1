[CmdletBinding(PositionalBinding = $false)]
param([string] $Context, [string] $PaymentPod, [string] $Rule = 'QuantumShield synthetic marker opened',
    [switch] $ReadHoneySecret, [switch] $SelfTest)

$ErrorActionPreference = 'Stop'

function Assert-SafeTarget([object] $Pod) {
    if ($Pod.metadata.namespace -ne 'boutique' -or $Pod.metadata.labels.app -ne 'paymentservice' -or
        $Pod.metadata.labels.'quantumshield.io/network-state' -ne 'active' -or $Pod.status.phase -ne 'Running' -or
        !$Pod.metadata.uid) {
        throw 'Target must be a running, active paymentservice Pod in boutique.'
    }
}

function New-SyntheticAlert([object] $Pod) {
    Assert-SafeTarget $Pod
    return @{
        uuid = [guid]::NewGuid().ToString()
        source = 'synthetic_replay'
        rule = $Rule
        priority = 'Warning'
        output = 'Synthetic canary replay; no host action was executed.'
        output_fields = @{
            'k8s.ns.name' = 'boutique'
            'k8s.pod.name' = [string]$Pod.metadata.name
            'k8s.pod.uid' = [string]$Pod.metadata.uid
        }
    }
}

function Get-HoneySecretReadCommand() {
    return 'cat /usr/src/app/.env.backup >/dev/null'
}

function Get-HoneyIncidentMatches([object[]] $Incidents, [string] $PodUid) {
    return @($Incidents | Where-Object {
        $_.target.uid -ceq $PodUid -and
        $_.event.provenance -ceq 'falco' -and
        $_.event.rule -ceq 'QuantumShield payment honey-secret opened'
    })
}

function Get-HoneyOccurrenceCount([object[]] $Incidents, [string] $PodUid) {
    $matches = @(Get-HoneyIncidentMatches $Incidents $PodUid)
    if (!$matches.Count) { return 0 }
    return [int](($matches | Measure-Object -Property occurrence_count -Maximum).Maximum)
}

function Find-NewHoneyIncident([object[]] $Incidents, [string] $PodUid, [int] $BaselineCount) {
    $match = @(Get-HoneyIncidentMatches $Incidents $PodUid |
        Where-Object { [int]$_.occurrence_count -gt $BaselineCount } |
        Sort-Object { [int]$_.occurrence_count } -Descending |
        Select-Object -First 1)
    if ($match.Count) { return $match[0] }
    return $null
}

function Get-OperatorToken() {
    $secureToken = if ($env:QS_OPERATOR_TOKEN) {
        ConvertTo-SecureString $env:QS_OPERATOR_TOKEN -AsPlainText -Force
    } else { Read-Host 'QuantumShield local operator token' -AsSecureString }
    try { return [System.Net.NetworkCredential]::new('', $secureToken).Password }
    finally { $secureToken.Dispose() }
}

function Get-LocalIncidents([string] $Token) {
    return @(Invoke-RestMethod -Method Get -Uri 'http://127.0.0.1:8080/api/incidents?limit=100' `
        -Headers @{ Authorization = "Bearer $Token" } -TimeoutSec 10 -MaximumRedirection 0)
}

if ($SelfTest) {
    $pod = [pscustomobject]@{ metadata = [pscustomobject]@{
        namespace = 'boutique'; name = 'paymentservice-test'; uid = 'test-uid'
        labels = [pscustomobject]@{ app = 'paymentservice'; 'quantumshield.io/network-state' = 'active' }
    }; status = [pscustomobject]@{ phase = 'Running' } }
    $event = New-SyntheticAlert $pod
    if ($event.priority -ne 'Warning' -or $event.output -notmatch '^Synthetic canary replay' -or
        $event.output_fields.'k8s.pod.uid' -ne 'test-uid' -or
        (Get-HoneySecretReadCommand) -cne 'cat /usr/src/app/.env.backup >/dev/null' -or
        (Get-HoneyOccurrenceCount @() 'test-uid') -ne 0 -or
        (Find-NewHoneyIncident @() 'test-uid' 0) -ne $null) {
        throw 'Synthetic replay or honey-secret read fixture was not safely bound.'
    }
    $oldIncident = [pscustomobject]@{
        target = [pscustomobject]@{ uid = 'test-uid' }
        event = [pscustomobject]@{ provenance = 'falco'; rule = 'QuantumShield payment honey-secret opened' }
        occurrence_count = 1
    }
    $newIncident = [pscustomobject]@{
        target = [pscustomobject]@{ uid = 'test-uid' }
        event = [pscustomobject]@{ provenance = 'falco'; rule = 'QuantumShield payment honey-secret opened' }
        occurrence_count = 2
    }
    $replayIncident = [pscustomobject]@{
        target = [pscustomobject]@{ uid = 'test-uid' }
        event = [pscustomobject]@{ provenance = 'synthetic_replay'; rule = 'QuantumShield payment honey-secret opened' }
        occurrence_count = 3
    }
    if ((Get-HoneyOccurrenceCount @($oldIncident) 'test-uid') -ne 1 -or
        (Find-NewHoneyIncident @($oldIncident) 'test-uid' 1) -ne $null -or
        (Find-NewHoneyIncident @($oldIncident, $newIncident, $replayIncident) 'test-uid' 1).occurrence_count -ne 2 -or
        (Find-NewHoneyIncident @($newIncident) 'stale-uid' 0) -ne $null) {
        throw 'Falco incident verification fixture accepted stale, replayed or unrelated evidence.'
    }
    $rejected = $false
    $pod.metadata.labels.'quantumshield.io/network-state' = 'quarantined'
    try { New-SyntheticAlert $pod | Out-Null } catch { $rejected = $true }
    if (!$rejected) { throw 'Quarantined Pod replay target was not rejected.' }
    Write-Output 'Safe demo fixture tests passed.'
    return
}

if (!$Context -or !$PaymentPod -or !$Rule -or $Rule.Length -gt 128 -or $PaymentPod.Length -gt 253 -or
    $PaymentPod -notmatch '\A[a-z0-9]([-a-z0-9.]*[a-z0-9])?\z') {
    throw 'Specify -Context and an exact -PaymentPod name.'
}
if ($ReadHoneySecret -and $Context -cne 'kind-quantumshield') {
    throw 'A live honey-secret read is restricted to the dedicated kind-quantumshield context.'
}
. (Join-Path $PSScriptRoot 'check-local-context.ps1') -Context $Context | Out-Null
$rawPod = & kubectl "--context=$Context" get pod -n boutique $PaymentPod -o json
if ($LASTEXITCODE -ne 0 -or !$rawPod) { throw 'Could not read the selected Pod from the guarded local cluster.' }
$pod = ($rawPod -join "`n") | ConvertFrom-Json
Assert-SafeTarget $pod

if ($ReadHoneySecret) {
    $container = @($pod.spec.containers | Where-Object { $_.name -ceq 'server' })
    if ($container.Count -ne 1) { throw 'The selected paymentservice Pod does not have exactly one server container.' }
    $token = Get-OperatorToken
    $before = @(Get-LocalIncidents $token)
    $baseline = Get-HoneyOccurrenceCount $before ([string]$pod.metadata.uid)
    $arguments = @(
        "--context=$Context", 'exec', '-n', 'boutique', $PaymentPod, '-c', 'server', '--',
        '/bin/sh', '-ec', (Get-HoneySecretReadCommand)
    )
    $output = @(& kubectl @arguments 2>&1)
    if ($LASTEXITCODE -ne 0) { throw "Could not read the simulated honey-secret marker: $($output -join ' ')" }
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    do {
        $incidents = @(Get-LocalIncidents $token)
        $incident = Find-NewHoneyIncident $incidents ([string]$pod.metadata.uid) $baseline
        if ($incident) {
            Write-Output "PASS: Falco recorded a live honey-secret event for Pod UID $($pod.metadata.uid), incident $($incident.id), status $($incident.status). Review the dashboard before approving isolation."
            return
        }
        Start-Sleep -Seconds 1
    } while ([DateTime]::UtcNow -lt $deadline)
    throw 'The marker read succeeded, but no new Falco honey-secret incident for the exact Pod UID appeared within 30 seconds.'
}

$token = Get-OperatorToken
$payload = New-SyntheticAlert $pod | ConvertTo-Json -Depth 6 -Compress
$response = Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:8080/webhook/replay' `
    -Headers @{ Authorization = "Bearer $token" } -ContentType 'application/json' -Body $payload -TimeoutSec 10 `
    -MaximumRedirection 0
Write-Output ($response | ConvertTo-Json -Depth 5 -Compress)
Write-Output 'Synthetic replay only; review the incident and evidence in the operator dashboard before any decision.'
