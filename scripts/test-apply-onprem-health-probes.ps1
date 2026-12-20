$ErrorActionPreference = 'Stop'
$applyScript = Join-Path $PSScriptRoot 'apply-onprem-health-probes.ps1'
if (!(Test-Path -LiteralPath $applyScript -PathType Leaf)) {
    throw 'Guarded per-service health-probe rollout script is missing.'
}

& $applyScript -SelfTest
if ($LASTEXITCODE -ne 0) { throw 'Health-probe rollout self-test failed.' }

$source = Get-Content -LiteralPath $applyScript -Raw
$allowlistMatch = [regex]::Match($source, '(?s)\$healthProbeDeployments\s*=\s*@\((?<targets>.*?)\)')
if (!$allowlistMatch.Success) { throw 'Health-probe rollout allowlist is missing.' }
$targets = $allowlistMatch.Groups['targets'].Value
foreach ($required in @('cartservice', 'checkoutservice', 'currencyservice', 'emailservice', 'frontend', 'productcatalogservice', 'recommendationservice', 'shippingservice')) {
    if ($targets -notmatch "(?m)^\s*'$required',?\s*$") { throw "Safe stateless target missing from allowlist: $required" }
}
foreach ($forbidden in @('paymentservice', 'redis-cart', 'ai-agent-orchestrator', 'k8s-mcp', 'forensics-mcp', 'github-mcp', 'containment-mcp', 'trivy-mcp')) {
    if ($targets -match "(?m)^\s*'$forbidden',?\s*$") { throw "Protected workload entered the health-probe rollout allowlist: $forbidden" }
}

$contextCheck = $source.IndexOf('check-local-context.ps1', [StringComparison]::Ordinal)
$paymentReadBefore = $source.IndexOf('Get-QsPaymentState $kubeconfig $Context', [StringComparison]::Ordinal)
$patch = $source.IndexOf('patch "deployment/$Deployment"', [StringComparison]::Ordinal)
$rollout = $source.IndexOf('rollout status', [StringComparison]::Ordinal)
$paymentReadAfter = $source.LastIndexOf('Get-QsPaymentState $kubeconfig $Context', [StringComparison]::Ordinal)
if ($contextCheck -lt 0 -or $paymentReadBefore -le $contextCheck -or $patch -le $paymentReadBefore -or
    $rollout -le $patch -or $paymentReadAfter -le $rollout) {
    throw 'Local context, protected-Pod preflight, targeted patch, rollout and protected-Pod post-check are out of order.'
}
if ($source -match 'apply\s+-k\s+kustomize\b') { throw 'Per-service rollout must not apply the aggregate overlay.' }
if ($source -notmatch 'timeoutSeconds\s*=\s*3' -or $source -notmatch 'failureThreshold\s*=\s*5') {
    throw 'Targeted patch must apply the reviewed readiness/liveness probe bounds.'
}
if ($source -notmatch '\$probeNeedsUpdate\s*=') { throw 'Health-probe rollout must be idempotent when settings already match.' }
if ($source -notmatch 'replacementDeadline' -or $source -notmatch 'did not converge to exactly one Pod') {
    throw 'Health-probe rollout must wait for the single-replica surge replacement to settle.'
}

Write-Output 'Guarded per-service health-probe rollout fixture tests passed.'
$stableWindowStart = $source.IndexOf('$stableDeadline', [StringComparison]::Ordinal)
$stableWindowEnd = $source.IndexOf('Write-Output "PASS:', [StringComparison]::Ordinal)
if ($stableWindowStart -lt 0 -or $stableWindowEnd -le $stableWindowStart) { throw 'Health-probe stability window is missing.' }
$stableWindow = $source.Substring($stableWindowStart, $stableWindowEnd - $stableWindowStart)
if ($stableWindow -notmatch 'get endpointslices' -or $stableWindow -notmatch 'readyServiceEndpoints' -or $stableWindow -notmatch 'targetRef\.uid') {
    throw 'Health-probe stability window must recheck the exact Ready service endpoint for the stable Pod.'
}
