[CmdletBinding(PositionalBinding = $false)]
param(
    [string] $Context,
    [switch] $SelfTest
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'local-kube-delete.ps1')

function Test-QsContainmentProbeUuid([string] $Value) {
    return $Value -match '\A[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\z'
}

function New-QsContainmentProbeManifest([string] $RunId) {
    if ($RunId -notmatch '\A[a-f0-9]{32}\z') { throw 'Containment probe run id must be a lowercase UUID without separators.' }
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
                'quantumshield.io/containment-probe-run' = $RunId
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
    $manifest = New-QsContainmentProbeManifest $runId
    $container = $manifest.spec.containers[0]
    if ($manifest.metadata.name -cne 'quantumshield-canary' -or
        $manifest.metadata.labels.app -cne 'quantumshield-canary' -or
        $manifest.metadata.labels.'quantumshield.io/network-state' -cne 'active' -or
        $manifest.metadata.annotations.'quantumshield.io/containment-probe-run' -cne $runId -or
        $manifest.spec.automountServiceAccountToken -ne $false -or
        $manifest.spec.securityContext.runAsNonRoot -ne $true -or
        $container.image -cne 'registry.k8s.io/pause:3.10' -or
        $container.imagePullPolicy -cne 'Never' -or
        $container.securityContext.readOnlyRootFilesystem -ne $true -or
        $container.securityContext.allowPrivilegeEscalation -ne $false) {
        throw 'Containment probe Pod must be an active, non-credential pause canary.'
    }
    $deleteOptions = New-QsLocalDeleteOptions '01234567-89ab-cdef-0123-456789abcdef' '17'
    if ($deleteOptions.preconditions.uid -ne '01234567-89ab-cdef-0123-456789abcdef' -or
        $deleteOptions.preconditions.resourceVersion -ne '17') {
        throw 'Containment probe cleanup must bind the exact Pod UID and resourceVersion.'
    }
    $rejected = $false
    try { New-QsContainmentProbeManifest 'invalid' | Out-Null } catch { $rejected = $true }
    if (!$rejected) { throw 'Containment probe accepted an unbounded run id.' }
    Write-Output 'Containment guard probe fixture tests passed.'
    return
}

if ($Context -cne 'kind-quantumshield') { throw 'Specify the dedicated kind-quantumshield context.' }
. (Join-Path $PSScriptRoot 'check-local-context.ps1') -Context $Context | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'The local context guard rejected the selected cluster.' }

$runId = [guid]::NewGuid().ToString('N')
$manifest = New-QsContainmentProbeManifest $runId
$manifestPath = [IO.Path]::GetTempFileName()
$podName = [string]$manifest.metadata.name
$probeOutput = @()
try {
    [IO.File]::WriteAllText($manifestPath, ($manifest | ConvertTo-Json -Depth 12 -Compress), [Text.UTF8Encoding]::new($false))
    $existing = @(& kubectl "--context=$Context" get pod -n boutique $podName -o json --ignore-not-found 2>&1)
    if ($LASTEXITCODE -ne 0) { throw 'Could not verify the exact containment canary name is available.' }
    if ($existing.Count -gt 0 -and ($existing -join '').Trim()) {
        throw 'The exact QuantumShield canary already exists; no resource was changed.'
    }

    $createdOutput = @(& kubectl "--context=$Context" create -f $manifestPath -o json 2>&1)
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the disposable containment pause canary.' }
    $created = ($createdOutput -join "`n") | ConvertFrom-Json
    if ($created.metadata.name -cne $podName -or
        $created.metadata.annotations.'quantumshield.io/containment-probe-run' -cne $runId -or
        !(Test-QsContainmentProbeUuid ([string]$created.metadata.uid))) {
        throw 'Kubernetes returned an unexpected containment canary identity.'
    }
    $podUid = [string]$created.metadata.uid

    $null = & kubectl "--context=$Context" wait -n boutique "pod/$podName" --for=condition=Ready --timeout=60s 2>&1
    if ($LASTEXITCODE -ne 0) { throw 'Disposable containment pause canary did not become Ready.' }
    $podOutput = @(& kubectl "--context=$Context" get pod -n boutique $podName -o json 2>&1)
    if ($LASTEXITCODE -ne 0) { throw 'Could not read back the exact containment pause canary.' }
    $pod = ($podOutput -join "`n") | ConvertFrom-Json
    if ($pod.metadata.uid -cne $podUid -or
        $pod.metadata.annotations.'quantumshield.io/containment-probe-run' -cne $runId -or
        $pod.metadata.labels.app -cne 'quantumshield-canary' -or
        $pod.metadata.labels.'quantumshield.io/network-state' -cne 'active' -or
        $pod.status.phase -cne 'Running' -or
        @($pod.status.containerStatuses).Count -ne 1 -or
        $pod.status.containerStatuses[0].ready -ne $true -or
        $pod.status.containerStatuses[0].restartCount -ne 0) {
        throw 'Disposable containment canary identity or readiness changed.'
    }
    $expectedResourceVersion = [string]$pod.metadata.resourceVersion

    $python = @'
import asyncio, os, sys, uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
import httpx2
from qshield.contracts import ApprovalDecision, PodTarget
from qshield.mcp.approval import load_approval_key, sign_approval
from qshield.runtime import load_mcp_tokens

pod_name, pod_uid, resource_version = sys.argv[1:]
digest = '0' * 64
class ProbeCheckError(RuntimeError):
    pass

async def main():
    target = PodTarget(
        cluster=os.getenv('QS_CLUSTER_ID', 'local'), namespace='boutique',
        name=pod_name, uid=pod_uid, resource_version=resource_version,
    )
    approval = ApprovalDecision(
        decision='approve', actor='quantumshield-runtime-probe',
        incident_id=str(uuid.uuid4()), pod_uid=pod_uid,
        resource_version=resource_version, evidence_sha256=digest,
        action='isolate_pod_network',
        expires_at=(datetime.now(timezone.utc) + timedelta(minutes=2)).isoformat(),
    )
    key = load_approval_key(Path(os.getenv('QS_APPROVAL_HMAC_FILE', '/var/run/qshield/approval-hmac')))
    tokens = load_mcp_tokens(approval_key=key)
    signature = sign_approval(key, target, approval, digest)
    async with httpx2.AsyncClient(headers={'Authorization': 'Bearer ' + tokens['containment-mcp']}) as client:
        async with streamable_http_client(
            'http://containment-mcp.security-ops.svc:8003/mcp', http_client=client,
        ) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                result = await session.call_tool('isolate_pod_network', {
                    'target': target.model_dump(mode='json'),
                    'approval': approval.model_dump(mode='json'),
                    'evidence_sha256': digest,
                    'approval_hmac': signature,
                })
    if not result.is_error:
        raise ProbeCheckError('nonpayment_target_was_not_rejected')
    print('authenticated_containment_mcp=PASS signed_uid_rv_bound_request=true tool_error=true target_unchanged=true')

def exception_type_names(exc):
    names = [type(exc).__name__]
    for nested in getattr(exc, 'exceptions', ()):
        names.extend(exception_type_names(nested))
    return ','.join(names)

try:
    asyncio.run(main())
except Exception as exc:
    safe_code = ''
    if isinstance(exc, ProbeCheckError) and len(exc.args) == 1 and exc.args[0] in {
        'nonpayment_target_was_not_rejected',
    }:
        safe_code = ' code=' + exc.args[0]
    print('CONTAINMENT_GUARD_PROBE_FAILED types=' + exception_type_names(exc) + safe_code, file=sys.stderr)
    raise SystemExit(1)
'@
    $arguments = @('exec', '-n', 'security-ops', 'deployment/ai-agent-orchestrator', '-c', 'server', '--',
        'python', '-c', $python, $podName, $podUid, $expectedResourceVersion)
    $probeOutput = @(& kubectl "--context=$Context" @arguments 2>&1)
    if ($LASTEXITCODE -ne 0) { throw "Authenticated containment MCP guard probe failed: $($probeOutput -join ' ')" }

    $afterOutput = @(& kubectl "--context=$Context" get pod -n boutique $podName -o json 2>&1)
    if ($LASTEXITCODE -ne 0) { throw 'Could not verify the canary after containment rejection.' }
    $after = ($afterOutput -join "`n") | ConvertFrom-Json
    if ($after.metadata.uid -cne $podUid -or
        $after.metadata.resourceVersion -cne $expectedResourceVersion -or
        $after.metadata.annotations.'quantumshield.io/containment-probe-run' -cne $runId -or
        $after.metadata.labels.app -cne 'quantumshield-canary' -or
        $after.metadata.labels.'quantumshield.io/network-state' -cne 'active') {
        throw 'Containment rejection changed the canary identity or active state.'
    }
} finally {
    try {
        $currentOutput = @(& kubectl "--context=$Context" get pod -n boutique $podName -o json --ignore-not-found 2>&1)
        if ($LASTEXITCODE -ne 0) { throw 'Could not inspect the containment canary for UID-scoped cleanup.' }
        if ($currentOutput.Count -gt 0 -and ($currentOutput -join '').Trim()) {
            $current = ($currentOutput -join "`n") | ConvertFrom-Json
            if ($current.metadata.uid -cne $podUid -or
                $current.metadata.annotations.'quantumshield.io/containment-probe-run' -cne $runId -or
                $current.metadata.labels.app -cne 'quantumshield-canary' -or
                !(Test-QsContainmentProbeUuid ([string]$current.metadata.uid)) -or
                !$current.metadata.resourceVersion) {
                throw 'Containment canary ownership changed; the Pod was preserved.'
            }
            Invoke-QsLocalUidDelete -Context $Context -Namespace 'boutique' -Kind Pod `
                -Name $podName -Uid ([string]$current.metadata.uid) `
                -ResourceVersion ([string]$current.metadata.resourceVersion)
        }
    } finally {
        Remove-Item -LiteralPath $manifestPath -Force -ErrorAction SilentlyContinue
    }
}

Write-Output ($probeOutput -join [Environment]::NewLine)
Write-Output 'Containment guard smoke Pod cleanup PASS; no payment Pod or incident record was changed.'
