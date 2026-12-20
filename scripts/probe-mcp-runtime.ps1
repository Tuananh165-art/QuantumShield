[CmdletBinding(PositionalBinding = $false)]
param(
    [string] $Context,
    [string] $TargetPod,
    [string] $TargetUid,
    [string] $SiblingUid,
    [string] $TrivyDigest,
    [switch] $SelfTest
)

$ErrorActionPreference = 'Stop'

function Test-QsUuid([string] $Value) {
    return $Value -match '\A[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\z'
}

function Test-QsSha256([string] $Value) {
    return $Value -match '\Asha256:[0-9a-f]{64}\z'
}

function Assert-QsMcpProbeInputs {
    if ($Context -cne 'kind-quantumshield' -or
        !$TargetPod -or $TargetPod.Length -gt 253 -or
        $TargetPod -notmatch '\Apaymentservice-[a-z0-9]+-[a-z0-9]+\z' -or
        !(Test-QsUuid $TargetUid) -or !(Test-QsUuid $SiblingUid) -or
        $TargetUid -ceq $SiblingUid -or
        ($TrivyDigest -and !(Test-QsSha256 $TrivyDigest))) {
        throw 'Specify the dedicated kind context, exact payment Pod/UID, distinct sibling UID, and optional lowercase image digest.'
    }
}

if ($SelfTest) {
    $valid = @{
        Context = 'kind-quantumshield'; TargetPod = 'paymentservice-abc123-def45'
        TargetUid = 'a420550c-2c21-45e2-a811-8275b858fb23'
        SiblingUid = '157c0da8-113c-4a48-99eb-22472e17f50e'
        TrivyDigest = ('sha256:' + ('a' * 64))
    }
    $Context, $TargetPod, $TargetUid, $SiblingUid, $TrivyDigest =
        $valid.Context, $valid.TargetPod, $valid.TargetUid, $valid.SiblingUid, $valid.TrivyDigest
    Assert-QsMcpProbeInputs
    foreach ($mutation in @(
        @{Context='kind-cloud'; TargetPod=$valid.TargetPod; TargetUid=$valid.TargetUid; SiblingUid=$valid.SiblingUid; TrivyDigest=$valid.TrivyDigest},
        @{Context=$valid.Context; TargetPod=$valid.TargetPod; TargetUid=$valid.TargetUid; SiblingUid=$valid.TargetUid; TrivyDigest=$valid.TrivyDigest},
        @{Context=$valid.Context; TargetPod=$valid.TargetPod; TargetUid=$valid.TargetUid; SiblingUid=$valid.SiblingUid; TrivyDigest='sha256:BAD'}
    )) {
        $Context, $TargetPod, $TargetUid, $SiblingUid, $TrivyDigest =
            $mutation.Context, $mutation.TargetPod, $mutation.TargetUid, $mutation.SiblingUid, $mutation.TrivyDigest
        $rejected = $false
        try { Assert-QsMcpProbeInputs } catch { $rejected = $true }
        if (!$rejected) { throw 'An invalid MCP probe target or digest was accepted.' }
    }
    Write-Output 'MCP runtime probe fixture tests passed.'
    return
}

Assert-QsMcpProbeInputs
& (Join-Path $PSScriptRoot 'check-local-context.ps1') -Context $Context | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'The local context guard rejected the selected cluster.' }

function Get-QsJson([string[]] $Arguments) {
    $output = @(& kubectl "--context=$Context" @Arguments 2>&1)
    if ($LASTEXITCODE -ne 0) { throw "Read-only kubectl query failed: $($Arguments -join ' ')" }
    return ($output -join "`n") | ConvertFrom-Json
}

$target = Get-QsJson @('get', 'pod', '-n', 'boutique', $TargetPod, '-o', 'json')
if ($target.metadata.uid -cne $TargetUid -or
    $target.metadata.labels.app -cne 'paymentservice' -or
    $target.metadata.labels.'quantumshield.io/network-state' -cne 'quarantined' -or
    $target.status.phase -cne 'Running' -or
    @($target.status.containerStatuses).Count -lt 1 -or
    @($target.status.containerStatuses | Where-Object { $_.ready -ne $true }).Count -ne 0) {
    throw 'The exact target Pod is not Running, Ready, and quarantined.'
}

$active = Get-QsJson @('get', 'pods', '-n', 'boutique', '-l', 'app=paymentservice,quantumshield.io/network-state=active', '-o', 'json')
$siblings = @($active.items | Where-Object { $_.metadata.uid -ceq $SiblingUid })
if ($siblings.Count -ne 1 -or $siblings[0].status.phase -cne 'Running' -or
    @($siblings[0].status.containerStatuses).Count -lt 1 -or
    @($siblings[0].status.containerStatuses | Where-Object { $_.ready -ne $true }).Count -ne 0) {
    throw 'The exact sibling Pod is not uniquely Running and Ready.'
}

$slices = Get-QsJson @('get', 'endpointslices', '-n', 'boutique', '-l', 'kubernetes.io/service-name=paymentservice', '-o', 'json')
$endpoints = @($slices.items | ForEach-Object { $_.endpoints } | ForEach-Object { $_ })
if ($endpoints.Count -ne 1 -or $endpoints[0].targetRef.uid -cne $SiblingUid -or
    $endpoints[0].conditions.ready -ne $true -or
    @($endpoints | Where-Object { $_.targetRef.uid -ceq $TargetUid }).Count) {
    throw 'paymentservice EndpointSlices do not contain exactly the Ready sibling and exclude the target.'
}

$deployment = Get-QsJson @('get', 'deployment', 'ai-agent-orchestrator', '-n', 'security-ops', '-o', 'json')
if ($deployment.status.readyReplicas -ne 1 -or $deployment.status.availableReplicas -ne 1) {
    throw 'The single-replica orchestrator Deployment is not Ready.'
}

$python = @'
import asyncio, os, sys, uuid
from qshield.contracts import PodTarget
from qshield.runtime import IncidentWorkflow, load_mcp_tokens

CURRENT_STAGE = 'startup'

async def main():
    global CURRENT_STAGE
    CURRENT_STAGE = 'bind_arguments'
    if len(sys.argv) not in {4, 5}:
        raise ValueError('invalid MCP probe argument count')
    pod_name, pod_uid, sibling_uid = sys.argv[1:4]
    trivy_digest = sys.argv[4] if len(sys.argv) > 4 else ''
    CURRENT_STAGE = 'load_mcp_tokens'
    workflow = IncidentWorkflow.__new__(IncidentWorkflow)
    workflow._mcp_tokens = load_mcp_tokens()
    CURRENT_STAGE = 'build_target'
    target = PodTarget(cluster=os.getenv('QS_CLUSTER_ID', 'local'), namespace='boutique', name=pod_name, uid=pod_uid)
    args = {'target': target.model_dump(mode='json')}
    CURRENT_STAGE = 'k8s_inspect'
    inspected = await workflow._tool('k8s-mcp', 8000, 'inspect_pod', args)
    CURRENT_STAGE = 'k8s_verify_isolation'
    verified = await workflow._tool('k8s-mcp', 8000, 'verify_isolation_target', {**args, 'sibling_pod_uid': sibling_uid})
    assert inspected.get('provenance') == 'kubernetes_api'
    assert inspected.get('target', {}).get('uid') == str(target.uid)
    assert inspected.get('network_state') == 'quarantined'
    assert verified.get('provenance') == 'kubernetes_api'
    assert verified.get('target_uid') == str(target.uid)
    assert verified.get('target_network_state') == 'quarantined'
    assert verified.get('service_excludes_target') is True
    assert verified.get('sibling_uid') == sibling_uid and verified.get('sibling_active') is True
    print('authenticated_k8s_mcp=PASS exact_uid=true endpoint_excludes_target=true')

    incident_id = uuid.uuid4()
    CURRENT_STAGE = 'github_preview'
    preview = await workflow.preview_remediation(str(incident_id))
    assert preview.get('status') == 'PREVIEW' and preview.get('provenance') == 'local_mock'
    print('authenticated_github_mcp=PASS provenance=local_mock status=PREVIEW')

    if trivy_digest:
        CURRENT_STAGE = 'trivy_scan'
        report = await workflow._tool('trivy-mcp', 8004, 'read_image_scan', {'image_digest': trivy_digest})
        assert report.get('provenance') == 'local_report' and report.get('image_digest') == trivy_digest
        assert isinstance(report.get('source_report_sha256'), str) and len(report['source_report_sha256']) == 64
        assert isinstance(report.get('vulnerabilities_by_severity'), dict)
        print('authenticated_trivy_mcp=PASS provenance=local_report exact_digest=true')

try:
    asyncio.run(main())
except Exception as exc:
    print('MCP_RUNTIME_PROBE_FAILED stage=' + CURRENT_STAGE + ' type=' + type(exc).__name__, file=sys.stderr)
    raise SystemExit(1)
'@

$arguments = @('exec', '-n', 'security-ops', 'deployment/ai-agent-orchestrator', '-c', 'server', '--',
    'python', '-c', $python, $TargetPod, $TargetUid, $SiblingUid, $TrivyDigest)
$output = @(& kubectl "--context=$Context" @arguments 2>&1)
if ($LASTEXITCODE -ne 0) { throw "Authenticated read-only MCP runtime probe failed: $($output -join ' ')" }
Write-Output ($output -join [Environment]::NewLine)
