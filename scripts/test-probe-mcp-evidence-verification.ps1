$ErrorActionPreference = 'Stop'
$probePath = Join-Path $PSScriptRoot 'probe-mcp-evidence-verification.ps1'
if (!(Test-Path -LiteralPath $probePath -PathType Leaf)) {
    throw 'Read-only authenticated forensic receipt verification probe is missing.'
}

$source = Get-Content -LiteralPath $probePath -Raw
foreach ($token in @(
    'check-local-context.ps1', 'verify_forensic_evidence', 'QS_OPERATOR_TOKEN',
    '127.0.0.1:8080/api/incidents/', 'follow_redirects=False', 'local_mock',
    'quantumshield.io/network-state', 'containerStatuses', 'load_mcp_tokens',
    'streamable_http_client', 'result.is_error', 'startedAt',
    'receipt_predates_forensics_process', 'SelfTest'
)) {
    if (!$source.Contains($token)) { throw "Forensic verification probe omits its read-only guard: $token" }
}
if ($source -match '(?im)kubectl[^\r\n]*(\bapply\b|\bpatch\b|\bdelete\b)|kubectl[^\r\n]*get\s+secret|capture_and_sign_pod_forensics|Write-(Host|Output)[^\r\n]*(token|secret)') {
    throw 'Forensic verification probe must not mutate Kubernetes, read Secrets, capture new evidence, or print credentials.'
}

$output = & $probePath -SelfTest
if (($output | Out-String) -notmatch 'Forensic receipt verification probe fixture tests passed\.') {
    throw 'Forensic verification probe input fixtures failed.'
}
Write-Output 'Authenticated forensic receipt verification probe contract tests passed.'
