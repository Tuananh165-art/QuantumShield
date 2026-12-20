$ErrorActionPreference = 'Stop'
$probePath = Join-Path $PSScriptRoot 'probe-cloudflare-pqc.ps1'
$probe = Get-Content -LiteralPath $probePath -Raw
$issuer = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'issue_readiness_report.py') -Raw
$readiness = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\src\ai-agent-orchestrator\qshield\readiness.py') -Raw
$pqcSpec = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\docs\specs\02-pqc-cryptography-and-cbom-spec.md') -Raw
$tokens = $null
$parseErrors = $null
[System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path -LiteralPath $probePath), [ref]$tokens, [ref]$parseErrors) | Out-Null
if ($parseErrors.Count) { throw "Cloudflare probe PowerShell syntax failed: $($parseErrors[0].Message)" }
foreach ($required in @(
    "'kind-quantumshield'", "check-local-context.ps1", "--post-quantum", "--protocol",
    "'quic'", '/ready', "StatusCode", "imageID", "replica_set_uid", "deployment_template_sha256",
    "Assert-QsStableSnapshot", "cloudflare-pqc-deployment-evidence.v1", "strict_post_quantum", "imagePin",
    "workload_manifest_sha256", "127.0.0.1", "CreateNew"
)) {
    if (!$probe.Contains($required)) { throw "Cloudflare probe omitted required runtime evidence guard: $required" }
}
if ($probe -match '(?im)kubectl\s+(apply|delete|patch|replace|scale|rollout|exec)\b' -or
    $probe -match '(?im)kubectl.{0,120}\b(secrets?|logs?|events?)\b' -or
    $probe -match '(?im)docker\s+(pull|build)\b' -or
    !$issuer.Contains('def _read_cloudflare_report') -or
    !$issuer.Contains('cloudflare_pqc_tunnel_v1') -or
    !$readiness.Contains('"Cloudflare tunnel": "cloudflare_pqc_tunnel_v1"') -or
    $pqcSpec -notmatch 'Issuer hỗ trợ Cloudflare tunnel \(0\.20\)' -or
    $pqcSpec -match 'Issuer hỗ trợ NGINX origin TLS.*Cloudflare, HBONE and Go remain 0') {
    throw 'Cloudflare runtime proof must remain read-only, secret/log-free, image-pinned, and accepted only by its dedicated proof verifier.'
}
Write-Output 'Cloudflare strict-PQ runtime probe source contract passed.'
