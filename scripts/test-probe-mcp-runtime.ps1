$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$probePath = Join-Path $PSScriptRoot 'probe-mcp-runtime.ps1'
if (!(Test-Path -LiteralPath $probePath -PathType Leaf)) {
    throw 'Authenticated MCP runtime probe is missing.'
}

$source = Get-Content -LiteralPath $probePath -Raw
$required = @(
    "check-local-context.ps1",
    "verify_isolation_target",
    "inspect_pod",
    "preview_remediation",
    "read_image_scan",
    "load_mcp_tokens",
    "deployment/ai-agent-orchestrator",
    "quantumshield.io/network-state",
    "endpointslices",
    "SelfTest"
)
foreach ($token in $required) {
    if (!$source.Contains($token)) { throw "Authenticated MCP probe is missing required guard/operation: $token" }
}
if ($source -notmatch 'MCP_RUNTIME_PROBE_FAILED stage=' -or
    $source -notmatch "CURRENT_STAGE = 'bind_arguments'" -or
    !$source.Contains("trivy_digest = sys.argv[4] if len(sys.argv) > 4 else ''") -or
    $source -notmatch "CURRENT_STAGE = 'build_target'" -or
    $source -notmatch "CURRENT_STAGE = 'k8s_inspect'" -or
    $source -notmatch "CURRENT_STAGE = 'k8s_verify_isolation'" -or
    $source -notmatch "CURRENT_STAGE = 'github_preview'") {
    throw 'Authenticated MCP runtime failures must identify the safe operation stage without printing exception details.'
}
if (!$source.Contains('@($target.status.containerStatuses).Count -lt 1') -or
    !$source.Contains('@($siblings[0].status.containerStatuses).Count -lt 1')) {
    throw 'Authenticated MCP probe must reject Pods without observed container readiness status.'
}
if ($source -match '(?im)kubectl[^\r\n]*(\bapply\b|\bpatch\b|\bdelete\b)|kubectl[^\r\n]*get\s+secret|Write-(Host|Output)[^\r\n]*(token|secret)') {
    throw 'Authenticated MCP probe must not mutate Kubernetes or print credentials.'
}

$output = & $probePath -SelfTest
$probeSucceeded = $?
if (!$probeSucceeded -or ($output | Out-String) -notmatch 'MCP runtime probe fixture tests passed\.') {
    throw 'Authenticated MCP probe input fixtures failed.'
}
Write-Output 'Authenticated MCP runtime probe contract tests passed.'
