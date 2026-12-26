$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$config = Get-Content (Join-Path $root 'kustomize/overlays/onprem/kind-cluster.yaml') -Raw
$script = Get-Content (Join-Path $PSScriptRoot 'setup-local-cluster.ps1') -Raw
$guide = Get-Content (Join-Path $root 'docs/guides/02-onprem-setup-guide.md') -Raw

if ([regex]::Matches($config, 'kindest/node:v1\.35\.0@sha256:[0-9a-f]{64}').Count -ne 3 -or
    $config -notmatch '(?m)^\s*disableDefaultCNI:\s*true\s*$' -or
    $config -notmatch '(?m)^\s*serviceSubnet:\s*10\.96\.0\.0/12\s*$') {
    throw 'Kind config must pin all three v1.35.0 nodes, disable kindnet, and preserve the on-prem API service CIDR.'
}
foreach ($required in @('get clusters', 'Test-Path -LiteralPath $KubeconfigPath', 'OwnershipMarkerPath', 'OwnershipToken',
        'create cluster --name $clusterName', "@('docker', 'kind', 'kubectl', 'helm')", 'cosign-windows-amd64',
        '$ErrorActionPreference = ''Continue''', 'No kind clusters found.', '$clusterExitCode -ne 0',
        '$bootstrapRbacDeadline = [DateTime]::UtcNow.AddMinutes(3)', 'while ([DateTime]::UtcNow -lt $bootstrapRbacDeadline)',
        'within 180 seconds', 'get clusterrole cluster-admin -o name',
        'auth can-i get nodes --quiet', 'Start-Sleep -Seconds 2',
        '$lastRoleExitCode = -1', '$lastAuthorizationExitCode = -1',
        'clusterrole exit=$lastRoleExitCode', 'auth-can-i exit=$lastAuthorizationExitCode',
        'version --client -o json', 'kubectl must be Kubernetes 1.34, 1.35, or 1.36',
        "kind v0.33.0 is required", "Cosign v3.1.6 is required", "Helm v4.3.3 is required",
        "kind v0\.33\.0", "v3\.1\.6", "v4\.3\.3",
        'verify -o json', "--certificate-identity-regexp '^https://github\.com/cilium/cilium/.*$'",
        "--certificate-oidc-issuer 'https://token.actions.githubusercontent.com'", "'docker-manifest-digest'",
        'chartDigests.Count -ne 1', "'^sha256:[0-9a-f]{64}$'",
        'chartReference = "oci://quay.io/cilium/charts/cilium@$($chartDigests[0])"',
        'show chart $chartReference', '$helm.Source install cilium $chartReference',
        '--set l7Proxy=true',
        "no cluster was created.", '--kube-context $context',
        'check-local-context.ps1', 'wait --for=condition=Ready nodes', '$docker.Source exec $workerNode',
        '/var/local-path-provisioner/qshield', 'chown 10001:10001', 'chmod 0700',
        'helm uninstall', 'kind delete cluster')) {
    if ($required -in @('helm uninstall', 'kind delete cluster')) {
        if ($script.Contains($required)) { throw "Bootstrap must never destroy local resources: $required" }
    } elseif (!$script.Contains($required)) {
        throw "Bootstrap is missing required safety/installation step: $required"
    }
}
if ($script.Contains('auth can-i get nodes 2>&1') -or $script.Contains(".Trim() -ceq 'yes'")) {
    throw 'Bootstrap RBAC authorization must use kubectl quiet-mode exit status, not parse warning-prone output.'
}
$createIndex = $script.IndexOf('create cluster --name $clusterName')
$kubectlVersionIndex = $script.IndexOf('$kubectlVersionOutput =')
$createSuccessIndex = $script.IndexOf('if ($LASTEXITCODE -ne 0) { throw ''kind failed to create the local cluster; resources were left for inspection.'' }')
$volumePrepIndex = $script.IndexOf('$workerNode = "$clusterName-worker"')
$verifyIndex = $script.IndexOf('$cosign.Source verify -o json')
$metadataIndex = $script.IndexOf('$helm.Source show chart $chartReference')
$kubeconfigDirectoryIndex = $script.IndexOf('New-Item -ItemType Directory -Path $parent')
$ciliumIndex = $script.IndexOf('$helm.Source install cilium $chartReference')
$markerIndex = $script.IndexOf('Set-Content -LiteralPath $OwnershipMarkerPath')
$markerParentIndex = $script.IndexOf('$markerParent = Split-Path -Parent $OwnershipMarkerPath')
$markerDirectoryIndex = $script.IndexOf('New-Item -ItemType Directory -Path $markerParent')
$pathOverlapIndex = $script.IndexOf('Kubeconfig and ownership marker paths must not overlap.')
if ($createIndex -lt 0 -or $kubectlVersionIndex -lt 0 -or $kubectlVersionIndex -ge $createIndex -or
    $createSuccessIndex -le $createIndex -or
    $verifyIndex -lt 0 -or $verifyIndex -ge $createIndex -or
    $metadataIndex -le $verifyIndex -or $metadataIndex -ge $createIndex -or
    $verifyIndex -ge $kubeconfigDirectoryIndex -or $metadataIndex -ge $kubeconfigDirectoryIndex -or
    $volumePrepIndex -le $createSuccessIndex -or $ciliumIndex -le $volumePrepIndex -or
    !$script.Contains('does not contain expected chart version') -or
    $markerIndex -le $createSuccessIndex -or
    $markerParentIndex -lt 0 -or $markerDirectoryIndex -lt $markerParentIndex -or $markerDirectoryIndex -gt $createIndex -or
    $pathOverlapIndex -lt 0 -or $pathOverlapIndex -gt $createIndex -or
    !$script.Contains('Refusing to overwrite ownership marker:') -or
    !$script.Contains('An ownership token is required when creating a cluster ownership marker.') -or
    !$script.Contains('"$context|$OwnershipToken"')) {
    throw 'The CI ownership marker must be unique and written only after this script creates its cluster.'
}
if ($script.Contains('install cilium oci://quay.io/cilium/charts/cilium:') -or
    $script.Contains('--version $chartVersion')) {
    throw 'Cilium must be installed from the verified OCI manifest digest, not a mutable tag.'
}
if (!$script.Contains("Get-Command 'cosign-windows-amd64'")) {
    throw 'Bootstrap must support the Windows WinGet alias for the pinned Cosign binary.'
}
if (!$script.Contains('NetworkPolicy enforcement still needs the packet probe.') -or
    $script.Contains('enforcing Kubernetes NetworkPolicy.')) {
    throw 'Bootstrap readiness must not claim packet enforcement before the real CNI probe passes.'
}
$cniProbeIndex = $guide.IndexOf('.\scripts\test-local-cni-enforcement.ps1 -Context $context')
$renderIndex = $guide.IndexOf('kubectl kustomize kustomize')
if ($cniProbeIndex -lt 0 -or $renderIndex -le $cniProbeIndex -or
    !$guide.Contains('# Required acceptance: prove real Cilium TCP policy enforcement before deploying workloads.')) {
    throw 'The on-prem guide must require real local CNI enforcement before rendering or deploying workloads.'
}
if (!$script.Contains('Assert-SafeOutputPath $KubeconfigPath ''Kubeconfig''') -or
    !$script.Contains('Assert-SafeOutputPath $OwnershipMarkerPath ''Ownership marker''') -or
    !$script.Contains('Kubeconfig and ownership marker paths must not overlap.') -or
    !$script.Contains('Get-Item -LiteralPath $candidate -Force -ErrorAction Stop') -or
    !$script.Contains('must be outside the repository') -or
    !$script.Contains('cannot be written through a junction or symbolic link')) {
    throw 'Bootstrap output files must stay outside the repository and avoid reparse-point paths.'
}
Write-Output 'Local kind/Cilium bootstrap contract checks passed.'
