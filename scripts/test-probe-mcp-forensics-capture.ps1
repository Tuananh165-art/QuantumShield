$ErrorActionPreference = 'Stop'
$probePath = Join-Path $PSScriptRoot 'probe-mcp-forensics-capture.ps1'
if (!(Test-Path -LiteralPath $probePath -PathType Leaf)) {
    throw 'Disposable authenticated forensics MCP capture probe is missing.'
}

$source = Get-Content -LiteralPath $probePath -Raw
foreach ($token in @(
    'check-local-context.ps1', 'local-kube-delete.ps1', 'quantumshield-canary',
    'registry.k8s.io/pause:3.10', 'imagePullPolicy = ''Never''', 'collect_evidence',
    'load_mcp_tokens', 'local_mock', 'Invoke-QsLocalUidDelete', 'SelfTest',
    '[Text.Encoding]::UTF8.GetString($receiptBytes)', '[IO.FileMode]::CreateNew'
)) {
    if (!$source.Contains($token)) { throw "Forensics MCP capture probe omits required safety behavior: $token" }
}
if ($source -match '(?im)kubectl[^\r\n]*\bapply\b|kubectl[^\r\n]*get\s+secret|capture_and_sign_pod_forensics[^\r\n]*TargetPod|Write-(Host|Output)[^\r\n]*(token|secret)') {
    throw 'Forensics MCP capture probe must not apply aggregate manifests, read Secrets, target payment, or print credentials.'
}
if (!$source.Contains('$current.metadata.uid -cne $podUid')) {
    throw 'Forensics probe cleanup must preserve a same-name replacement Pod with a different UID.'
}
$uidCheckIndex = $source.IndexOf('$current.metadata.uid -cne $podUid')
$deleteIndex = $source.IndexOf('Invoke-QsLocalUidDelete')
if ($deleteIndex -lt 0 -or $uidCheckIndex -gt $deleteIndex) {
    throw 'Forensics probe cleanup must check the created UID before deleting the Pod.'
}
$tryIndex = $source.IndexOf("`ntry {")
$manifestWriteIndex = $source.IndexOf('[IO.File]::WriteAllText($manifestPath')
if ($tryIndex -lt 0 -or $manifestWriteIndex -lt $tryIndex) {
    throw 'Forensics smoke manifest creation must be covered by the cleanup finally block.'
}

$output = & $probePath -SelfTest
if (($output | Out-String) -notmatch 'Forensics MCP capture probe fixture tests passed\.') {
    throw 'Forensics MCP capture probe fixtures failed.'
}
Write-Output 'Disposable authenticated forensics MCP capture probe contract tests passed.'
