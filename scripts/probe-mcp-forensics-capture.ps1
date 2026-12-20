[CmdletBinding(PositionalBinding = $false)]
param(
    [string] $Context,
    [string] $ReceiptOutput,
    [switch] $SelfTest
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'local-kube-delete.ps1')

function Test-QsForensicsProbeUuid([string] $Value) {
    return $Value -match '\A[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\z'
}

function New-QsForensicsSmokeManifest([string] $RunId) {
    if ($RunId -notmatch '\A[a-f0-9]{32}\z') { throw 'Forensics smoke run id must be a lowercase UUID without separators.' }
    return @{
        apiVersion = 'v1'
        kind = 'Pod'
        metadata = @{
            name = 'quantumshield-canary'
            namespace = 'boutique'
            labels = @{
                app = 'quantumshield-canary'
                'quantumshield.io/network-state' = 'active'
            }
            annotations = @{
                'quantumshield.io/demo' = 'true'
                'quantumshield.io/forensics-probe-run' = $RunId
            }
        }
        spec = @{
            automountServiceAccountToken = $false
            restartPolicy = 'Never'
            securityContext = @{
                runAsNonRoot = $true
                runAsUser = 65532
                seccompProfile = @{ type = 'RuntimeDefault' }
            }
            containers = @(@{
                name = 'pause'
                image = 'registry.k8s.io/pause:3.10'
                imagePullPolicy = 'Never'
                resources = @{
                    requests = @{ cpu = '1m'; memory = '2Mi' }
                    limits = @{ cpu = '10m'; memory = '8Mi' }
                }
                securityContext = @{
                    allowPrivilegeEscalation = $false
                    readOnlyRootFilesystem = $true
                    capabilities = @{ drop = @('ALL') }
                }
            })
        }
    }
}

if ($SelfTest) {
    $runId = '0123456789abcdef0123456789abcdef'
    $manifest = New-QsForensicsSmokeManifest $runId
    $container = $manifest.spec.containers[0]
    if ($manifest.metadata.name -cne 'quantumshield-canary' -or
        $manifest.metadata.labels.app -cne 'quantumshield-canary' -or
        $manifest.metadata.annotations.'quantumshield.io/demo' -cne 'true' -or
        $manifest.metadata.annotations.'quantumshield.io/forensics-probe-run' -cne $runId -or
        $manifest.spec.automountServiceAccountToken -ne $false -or
        $manifest.spec.securityContext.runAsNonRoot -ne $true -or
        $container.image -cne 'registry.k8s.io/pause:3.10' -or
        $container.imagePullPolicy -cne 'Never' -or
        $container.securityContext.readOnlyRootFilesystem -ne $true -or
        $container.securityContext.allowPrivilegeEscalation -ne $false) {
        throw 'Forensics smoke Pod is not the bounded non-credential pause canary.'
    }
    $deleteOptions = New-QsLocalDeleteOptions '01234567-89ab-cdef-0123-456789abcdef' '17'
    if ($deleteOptions.preconditions.uid -ne '01234567-89ab-cdef-0123-456789abcdef' -or
        $deleteOptions.preconditions.resourceVersion -ne '17') {
        throw 'Forensics smoke cleanup must bind the exact Pod UID and resourceVersion.'
    }
    $rejected = $false
    try { New-QsForensicsSmokeManifest 'invalid' | Out-Null } catch { $rejected = $true }
    if (!$rejected) { throw 'Forensics smoke accepted an unbounded run id.' }
    Write-Output 'Forensics MCP capture probe fixture tests passed.'
    return
}

if ($Context -cne 'kind-quantumshield') { throw 'Specify the dedicated kind-quantumshield context.' }
. (Join-Path $PSScriptRoot 'check-local-context.ps1') -Context $Context | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'The local context guard rejected the selected cluster.' }
if ($ReceiptOutput) {
    $receiptPath = [IO.Path]::GetFullPath($ReceiptOutput)
    if ([IO.File]::Exists($receiptPath) -or [IO.Directory]::Exists($receiptPath)) {
        throw 'Refusing to overwrite the requested forensic receipt output.'
    }
}

$runId = [guid]::NewGuid().ToString('N')
$manifest = New-QsForensicsSmokeManifest $runId
$manifestPath = [IO.Path]::GetTempFileName()
$podName = [string]$manifest.metadata.name
$podUid = $null
$probeOutput = @()
try {
    [IO.File]::WriteAllText($manifestPath, ($manifest | ConvertTo-Json -Depth 12 -Compress), [Text.UTF8Encoding]::new($false))
    $existing = @(& kubectl "--context=$Context" get pod -n boutique $podName -o json --ignore-not-found 2>&1)
    if ($LASTEXITCODE -ne 0) { throw 'Could not verify the exact canary name is available.' }
    if ($existing.Count -gt 0 -and ($existing -join '').Trim()) {
        throw 'The exact QuantumShield canary already exists; no resource was changed.'
    }

    $createdOutput = @(& kubectl "--context=$Context" create -f $manifestPath -o json 2>&1)
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the disposable forensic pause canary.' }
    $created = ($createdOutput -join "`n") | ConvertFrom-Json
    if ($created.metadata.name -cne $podName -or
        $created.metadata.annotations.'quantumshield.io/forensics-probe-run' -cne $runId -or
        !(Test-QsForensicsProbeUuid ([string]$created.metadata.uid))) {
        throw 'Kubernetes returned an unexpected forensic canary identity.'
    }
    $podUid = [string]$created.metadata.uid

    $null = & kubectl "--context=$Context" wait -n boutique "pod/$podName" --for=condition=Ready --timeout=60s 2>&1
    if ($LASTEXITCODE -ne 0) { throw 'Disposable forensic pause canary did not become Ready.' }
    $podOutput = @(& kubectl "--context=$Context" get pod -n boutique $podName -o json 2>&1)
    if ($LASTEXITCODE -ne 0) { throw 'Could not read back the exact forensic pause canary.' }
    $pod = ($podOutput -join "`n") | ConvertFrom-Json
    if ($pod.metadata.uid -cne $podUid -or
        $pod.metadata.annotations.'quantumshield.io/forensics-probe-run' -cne $runId -or
        $pod.status.phase -cne 'Running' -or
        @($pod.status.containerStatuses).Count -ne 1 -or
        $pod.status.containerStatuses[0].ready -ne $true -or
        $pod.status.containerStatuses[0].restartCount -ne 0) {
        throw 'Disposable forensic canary identity or readiness changed.'
    }

    $python = @'
import asyncio, os, sys
import base64, json
from qshield.contracts import PodTarget
from qshield.runtime import IncidentWorkflow, load_mcp_tokens

pod_name, pod_uid = sys.argv[1:]

async def main():
    target = PodTarget(
        cluster=os.getenv('QS_CLUSTER_ID', 'local'),
        namespace='boutique', name=pod_name, uid=pod_uid,
    )
    workflow = IncidentWorkflow.__new__(IncidentWorkflow)
    workflow._mcp_tokens = load_mcp_tokens()
    evidence = await workflow.collect_evidence(target.model_dump(mode='json'))
    if (evidence.get('status') != 'EVIDENCE_VERIFIED'
            or evidence.get('provenance') != 'local_mock'
            or evidence.get('manifest', {}).get('target', {}).get('uid') != pod_uid
            or not isinstance(evidence.get('archive_sha256'), str)
            or len(evidence['archive_sha256']) != 64
            or not evidence.get('version_id')):
        raise RuntimeError('forensic_capture_verification_binding_failed')
    print('receipt_b64=' + base64.b64encode(json.dumps(evidence, sort_keys=True, separators=(',', ':')).encode()).decode())

try:
    asyncio.run(main())
except Exception as exc:
    print('FORENSIC_CAPTURE_PROBE_FAILED type=' + type(exc).__name__, file=sys.stderr)
    raise SystemExit(1)
'@
    $arguments = @('exec', '-n', 'security-ops', 'deployment/ai-agent-orchestrator', '-c', 'server', '--',
        'python', '-c', $python, $podName, $podUid)
    $probeOutput = @(& kubectl "--context=$Context" @arguments 2>&1)
    if ($LASTEXITCODE -ne 0) { throw "Authenticated disposable forensics MCP capture failed: $($probeOutput -join ' ')" }
} finally {
    try {
        $currentOutput = @(& kubectl "--context=$Context" get pod -n boutique $podName -o json --ignore-not-found 2>&1)
        if ($LASTEXITCODE -ne 0) { throw 'Could not inspect the forensic canary for UID-scoped cleanup.' }
        if ($currentOutput.Count -gt 0 -and ($currentOutput -join '').Trim()) {
            $current = ($currentOutput -join "`n") | ConvertFrom-Json
            if ($current.metadata.uid -cne $podUid -or
                $current.metadata.annotations.'quantumshield.io/forensics-probe-run' -cne $runId -or
                $current.metadata.labels.app -cne 'quantumshield-canary' -or
                !(Test-QsForensicsProbeUuid ([string]$current.metadata.uid)) -or
                !$current.metadata.resourceVersion) {
                throw 'Forensic canary ownership changed; the Pod was preserved.'
            }
            Invoke-QsLocalUidDelete -Context $Context -Namespace 'boutique' -Kind Pod `
                -Name $podName -Uid ([string]$current.metadata.uid) `
                -ResourceVersion ([string]$current.metadata.resourceVersion)
        }
    } finally {
        Remove-Item -LiteralPath $manifestPath -Force -ErrorAction SilentlyContinue
    }
}

if ($ReceiptOutput) {
    $receiptLine = @($probeOutput | Where-Object { $_ -match '^receipt_b64=' })
    if ($receiptLine.Count -ne 1) { throw 'Authenticated capture did not return exactly one receipt export.' }
    $receiptBytes = [Convert]::FromBase64String(([string]$receiptLine[0]).Substring('receipt_b64='.Length))
    $receiptJson = [Text.Encoding]::UTF8.GetString($receiptBytes)
    $receipt = $receiptJson | ConvertFrom-Json
    if ($receipt.status -cne 'EVIDENCE_VERIFIED' -or $receipt.provenance -cne 'local_mock') {
        throw 'Forensic receipt export has unexpected status or provenance.'
    }
    $stream = [IO.File]::Open($receiptPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        try { $stream.Write($receiptBytes, 0, $receiptBytes.Length) } finally { $stream.Dispose() }
    } catch {
        Remove-Item -LiteralPath $receiptPath -Force -ErrorAction SilentlyContinue
        throw
    }
    Write-Output "Forensic signer receipt exported to $receiptPath with provenance=local_mock (no WORM claim)."
} else {
    Write-Output ($probeOutput -join [Environment]::NewLine)
    Write-Output 'authenticated_forensics_mcp=PASS capture_and_verify=true exact_uid=true provenance=local_mock'
}
Write-Output 'Forensics smoke Pod cleanup PASS; no incident record or payment Pod was changed.'
