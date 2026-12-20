$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$script = [System.IO.File]::ReadAllText((Join-Path $PSScriptRoot 'set-aws-cni-strict.ps1'))
$verifier = [System.IO.File]::ReadAllText((Join-Path $PSScriptRoot 'check-aws-cni-strict.ps1'))
$guide = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'docs/guides/03-aws-terraform-deploy-guide.md'))
$systemNamespaces = [System.IO.File]::ReadAllText((Join-Path $repoRoot 'argocd/apps/00-system-namespaces.yaml'))

$preflight = $script.IndexOf('-PreflightOnly', [StringComparison]::Ordinal)
$mutation = $script.IndexOf('set env daemonset/aws-node --containers=aws-node NETWORK_POLICY_ENFORCING_MODE=strict', [StringComparison]::Ordinal)
$rollout = $script.IndexOf('rollout status daemonset/aws-node', [StringComparison]::Ordinal)
$verify = $script.LastIndexOf('& $verifier -ClusterName', [StringComparison]::Ordinal)
if ($preflight -lt 0 -or $mutation -le $preflight -or $rollout -le $mutation -or $verify -le $rollout) {
    throw 'AWS CNI strict-mode setup must preflight, mutate, wait for rollout, and verify in that order.'
}
if ([regex]::Matches($script, '\$LASTEXITCODE -ne 0').Count -lt 3) {
    throw 'AWS CNI strict-mode setup must fail when preflight, mutation, rollout, or verification fails.'
}
if ($guide -match 'kubectl --context \$eksContext -n kube-system set env daemonset/aws-node') {
    throw 'The AWS guide must use the guarded strict-mode setup script.'
}
if ($guide -notmatch 'set-aws-cni-strict\.ps1') {
    throw 'The AWS guide must document the guarded strict-mode setup script.'
}
$renderer = $guide.IndexOf('scripts/render-aws-forensics-egress.ps1', [StringComparison]::Ordinal)
$namespaceBootstrap = $guide.IndexOf('kubectl --context $eksContext apply -f argocd/bootstrap/argocd-namespace.yaml -f argocd/apps/00-system-namespaces.yaml', [StringComparison]::Ordinal)
$policyApply = $guide.IndexOf('kubectl --context $eksContext apply -f kustomize/overlays/aws/coredns-upstream-egress.yaml', [StringComparison]::Ordinal)
$strictPreflight = $guide.IndexOf('.\scripts\check-aws-cni-strict.ps1', [StringComparison]::Ordinal)
if ($renderer -lt 0 -or $namespaceBootstrap -le $renderer -or $policyApply -le $namespaceBootstrap -or
    $strictPreflight -le $policyApply -or !$systemNamespaces.Contains('name: security-ops') -or
    !$guide.Contains('kustomize/overlays/aws/ebs-csi-egress.yaml') -or
    !$guide.Contains('kustomize/overlays/aws/forensics-s3-egress.yaml')) {
    throw 'The AWS guide must create the target namespaces, apply all endpoint/DNS policies and only then run strict-mode preflight.'
}
foreach ($requiredPolicy in @(
        'kustomize/overlays/aws/coredns-upstream-egress.yaml',
        'kustomize/overlays/aws/ebs-csi-egress.yaml',
        'kustomize/overlays/aws/forensics-s3-egress.yaml',
        'argocd/bootstrap/argocd-namespace.yaml',
        'argocd/apps/00-system-namespaces.yaml',
        'argocd/apps/01-argocd-egress.yaml',
        'argocd/apps/02-kyverno-egress.yaml'
    )) {
    if (!$verifier.Contains("'$requiredPolicy'")) {
        throw "Strict-mode preflight must compare required policy $requiredPolicy before enabling enforcement."
    }
}
Write-Output 'AWS CNI strict-mode setup source contract passed.'
