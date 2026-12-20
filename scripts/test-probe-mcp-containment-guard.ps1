$ErrorActionPreference = 'Stop'
$probePath = Join-Path $PSScriptRoot 'probe-mcp-containment-guard.ps1'
if (!(Test-Path -LiteralPath $probePath -PathType Leaf)) {
    throw 'Disposable authenticated containment guard probe is missing.'
}

$source = Get-Content -LiteralPath $probePath -Raw
foreach ($token in @(
    'check-local-context.ps1', 'local-kube-delete.ps1', 'quantumshield-canary',
    'registry.k8s.io/pause:3.10', 'imagePullPolicy = ''Never''',
    'load_approval_key', 'load_mcp_tokens', 'sign_approval', 'ApprovalDecision',
    'containment-mcp', 'isolate_pod_network', 'target_unchanged=true',
    'ProbeCheckError', 'exception_type_names', 'Invoke-QsLocalUidDelete', 'SelfTest'
)) {
    if (!$source.Contains($token)) { throw "Containment guard probe omits required safety behavior: $token" }
}
if ($source -match '(?im)kubectl[^\r\n]*\b(apply|patch|delete)\b|kubectl[^\r\n]*get\s+secret|Write-(Host|Output)[^\r\n]*(token|secret)') {
    throw 'Containment guard probe must not directly mutate Kubernetes, read Secrets, or print credentials.'
}
if ($source -match '(?im)(str|repr)\(exc\)|exception.*message') {
    throw 'Containment guard probe diagnostics must report exception types only, not potentially sensitive messages.'
}
if (!$source.Contains('$current.metadata.uid -cne $podUid')) {
    throw 'Containment probe cleanup must preserve a same-name replacement Pod with a different UID.'
}
$uidCheckIndex = $source.IndexOf('$current.metadata.uid -cne $podUid')
$deleteIndex = $source.IndexOf('Invoke-QsLocalUidDelete')
if ($deleteIndex -lt 0 -or $uidCheckIndex -gt $deleteIndex) {
    throw 'Containment probe cleanup must check the created UID before deleting the Pod.'
}

$output = & $probePath -SelfTest
if (($output | Out-String) -notmatch 'Containment guard probe fixture tests passed\.') {
    throw 'Containment guard probe fixtures failed.'
}
Write-Output 'Disposable authenticated containment guard probe contract tests passed.'
