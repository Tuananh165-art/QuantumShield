[CmdletBinding(PositionalBinding = $false)]
param(
    [string] $Context,
    [string] $IncidentId,
    [string] $TargetPod,
    [string] $TargetUid,
    [switch] $SelfTest
)

$ErrorActionPreference = 'Stop'

function Test-QsEvidenceProbeUuid([string] $Value) {
    return $Value -match '\A[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\z'
}

function Assert-QsEvidenceProbeInputs {
    if ($Context -cne 'kind-quantumshield' -or
        !(Test-QsEvidenceProbeUuid $IncidentId) -or
        $TargetPod -notmatch '\Apaymentservice-[a-z0-9]+-[a-z0-9]+\z' -or
        !(Test-QsEvidenceProbeUuid $TargetUid)) {
        throw 'Specify the dedicated kind context, incident UUID, exact payment Pod name, and Pod UID.'
    }
}

if ($SelfTest) {
    $valid = @{
        Context = 'kind-quantumshield'
        IncidentId = '1b7c83de-0dcc-4efe-bd00-76caa00a3c9d'
        TargetPod = 'paymentservice-64bbffbf7d-9qr8b'
        TargetUid = 'a420550c-2c21-45e2-a811-8275b858fb23'
    }
    $Context, $IncidentId, $TargetPod, $TargetUid =
        $valid.Context, $valid.IncidentId, $valid.TargetPod, $valid.TargetUid
    Assert-QsEvidenceProbeInputs
    foreach ($mutation in @(
        @{Context='kind-cloud'; IncidentId=$valid.IncidentId; TargetPod=$valid.TargetPod; TargetUid=$valid.TargetUid},
        @{Context=$valid.Context; IncidentId='invalid'; TargetPod=$valid.TargetPod; TargetUid=$valid.TargetUid},
        @{Context=$valid.Context; IncidentId=$valid.IncidentId; TargetPod='frontend-abc-123'; TargetUid=$valid.TargetUid},
        @{Context=$valid.Context; IncidentId=$valid.IncidentId; TargetPod=$valid.TargetPod; TargetUid='invalid'}
    )) {
        $Context, $IncidentId, $TargetPod, $TargetUid =
            $mutation.Context, $mutation.IncidentId, $mutation.TargetPod, $mutation.TargetUid
        $rejected = $false
        try { Assert-QsEvidenceProbeInputs } catch { $rejected = $true }
        if (!$rejected) { throw 'An invalid forensic receipt verification target was accepted.' }
    }
    Write-Output 'Forensic receipt verification probe fixture tests passed.'
    return
}

Assert-QsEvidenceProbeInputs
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
    throw 'The exact incident Pod is not Running, Ready, and quarantined.'
}

$deployment = Get-QsJson @('get', 'deployment', 'ai-agent-orchestrator', '-n', 'security-ops', '-o', 'json')
if ($deployment.status.readyReplicas -ne 1 -or $deployment.status.availableReplicas -ne 1) {
    throw 'The single-replica orchestrator Deployment is not Ready.'
}
$forensicsPods = Get-QsJson @('get', 'pods', '-n', 'security-ops', '-l', 'app=forensics-mcp', '-o', 'json')
$readyForensicsPods = @($forensicsPods.items | Where-Object {
    $_.status.phase -eq 'Running' -and
    @($_.status.containerStatuses).Count -gt 0 -and
    @($_.status.containerStatuses | Where-Object { $_.ready -ne $true }).Count -eq 0
})
if ($readyForensicsPods.Count -ne 1 -or $readyForensicsPods[0].status.containerStatuses[0].restartCount -ne 0) {
    throw 'The single forensics MCP Pod is not uniquely Ready with a stable container.'
}
$forensicsStartedAt = $readyForensicsPods[0].status.containerStatuses[0].state.running.startedAt
if (!$forensicsStartedAt) { throw 'The forensics MCP container start time is unavailable.' }

$python = @'
import asyncio, os, sys
from datetime import datetime
import httpx2
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from qshield.runtime import load_mcp_tokens

incident_id, pod_name, pod_uid, forensics_started_at = sys.argv[1:]
stage = 'startup'

class ProbeFailure(Exception):
    def __init__(self, code):
        self.code = code

async def main():
    global stage
    stage = 'operator_api'
    operator_token = os.environ.get('QS_OPERATOR_TOKEN', '')
    if not operator_token:
        raise RuntimeError('operator_authentication_unavailable')
    url = 'http://127.0.0.1:8080/api/incidents/' + incident_id
    async with httpx2.AsyncClient(timeout=5.0, follow_redirects=False) as client:
        response = await client.get(url, headers={'Authorization': 'Bearer ' + operator_token})
    if response.status_code != 200:
        raise RuntimeError('incident_lookup_failed')
    incident = response.json()
    evidence = incident.get('evidence')
    incident_target = incident.get('target')
    manifest = evidence.get('manifest') if isinstance(evidence, dict) else None
    manifest_target = manifest.get('target') if isinstance(manifest, dict) else None
    if (not isinstance(incident_target, dict) or not isinstance(manifest_target, dict)
            or incident_target.get('name') != pod_name or incident_target.get('uid') != pod_uid
            or incident_target.get('namespace') != 'boutique'
            or manifest_target.get('name') != pod_name or manifest_target.get('uid') != pod_uid
            or evidence.get('status') != 'EVIDENCE_VERIFIED'
            or evidence.get('provenance') != 'local_mock'):
        raise RuntimeError('incident_receipt_binding_invalid')
    captured_at = datetime.fromisoformat(manifest['captured_at'].replace('Z', '+00:00'))
    process_started_at = datetime.fromisoformat(forensics_started_at.replace('Z', '+00:00'))
    if captured_at < process_started_at:
        raise ProbeFailure('receipt_predates_forensics_process')

    tokens = load_mcp_tokens()
    token = tokens.get('forensics-mcp')
    if not token:
        raise RuntimeError('forensics_mcp_authentication_unavailable')
    stage = 'forensics_mcp'
    async with httpx2.AsyncClient(
        headers={'Authorization': 'Bearer ' + token},
        timeout=httpx2.Timeout(30.0, read=300.0),
    ) as http_client:
        async with streamable_http_client(
            'http://forensics-mcp.security-ops.svc:8001/mcp', http_client=http_client,
        ) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                result = await session.call_tool('verify_forensic_evidence', {'receipt': evidence})
    if result.is_error:
        error_items = [
            item.text for item in result.content
            if getattr(item, 'type', None) == 'text' and isinstance(getattr(item, 'text', None), str)
        ]
        detail = ' '.join(error_items).lower()
        code = 'mcp_tool_error'
        if 'evidence verification failed' in detail:
            code = 'stored_receipt_or_worm_object_rejected'
        elif 'signer key id mismatch' in detail or 'signature verification failed' in detail:
            code = 'stored_signature_rejected'
        elif 'retention' in detail:
            code = 'stored_retention_rejected'
        elif 'unauthorized' in detail:
            code = 'mcp_auth_rejected'
        elif 'too large' in detail or 'request body' in detail and 'limit' in detail:
            code = 'mcp_request_limit_rejected'
        elif 'not found' in detail or 'keyerror' in detail or 'no such key' in detail:
            code = 'stored_worm_object_missing'
        raise ProbeFailure(code + '_content_chars_' + str(sum(map(len, error_items))))
    verified = result.structured_content
    if not isinstance(verified, dict):
        raise ProbeFailure('mcp_result_missing_structured_content')
    if (verified.get('status') != 'EVIDENCE_VERIFIED'
            or verified.get('target', {}).get('uid') != pod_uid
            or verified.get('archive_sha256') != evidence.get('archive_sha256')
            or verified.get('version_id') != evidence.get('version_id')
            or verified.get('provenance') != 'local_mock'):
        raise ProbeFailure('verified_result_binding_mismatch')
    print('authenticated_forensics_mcp=PASS exact_uid=true signature_archive_retention=true provenance=local_mock')

try:
    asyncio.run(main())
except Exception as exc:
    detail = ' code=' + exc.code if isinstance(exc, ProbeFailure) else ' type=' + type(exc).__name__
    print('FORENSIC_RECEIPT_PROBE_FAILED stage=' + stage + detail, file=sys.stderr)
    raise SystemExit(1)
'@

$arguments = @('exec', '-n', 'security-ops', 'deployment/ai-agent-orchestrator', '-c', 'server', '--',
    'python', '-c', $python, $IncidentId, $TargetPod, $TargetUid, $forensicsStartedAt)
$output = @(& kubectl "--context=$Context" @arguments 2>&1)
if ($LASTEXITCODE -ne 0) { throw "Authenticated read-only forensic receipt verification failed: $($output -join ' ')" }
Write-Output ($output -join [Environment]::NewLine)
