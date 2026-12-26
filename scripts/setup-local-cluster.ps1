[CmdletBinding(PositionalBinding = $false)]
param(
    [string] $KubeconfigPath = (Join-Path $env:TEMP 'quantumshield-kind-kubeconfig'),
    [string] $OwnershipMarkerPath,
    [string] $OwnershipToken
)

$ErrorActionPreference = 'Stop'
$clusterName = 'quantumshield'
$context = 'kind-quantumshield'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$config = Join-Path $root 'kustomize/overlays/onprem/kind-cluster.yaml'
$chartVersion = '1.20.5'
$repoPrefix = $root.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar

function Assert-SafeOutputPath([string] $Path, [string] $Description) {
    if ($Path.Equals($root, [StringComparison]::OrdinalIgnoreCase) -or
        $Path.StartsWith($repoPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw "$Description must be outside the repository."
    }
    $paths = @($Path)
    $ancestor = [IO.Directory]::GetParent($Path)
    while ($ancestor) {
        $paths += $ancestor.FullName
        $ancestor = [IO.Directory]::GetParent($ancestor.FullName)
    }
    foreach ($candidate in $paths) {
        try { $item = Get-Item -LiteralPath $candidate -Force -ErrorAction Stop }
        catch [System.Management.Automation.ItemNotFoundException] { $item = $null }
        if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "$Description cannot be written through a junction or symbolic link: $candidate"
        }
    }
}

foreach ($name in @('docker', 'kind', 'kubectl', 'helm')) {
    if (!(Get-Command $name -ErrorAction SilentlyContinue)) { throw "Required local tool is missing: $name" }
}
$cosign = Get-Command cosign -ErrorAction SilentlyContinue
if (!$cosign) { $cosign = Get-Command 'cosign-windows-amd64' -ErrorAction SilentlyContinue }
if (!$cosign) { throw 'Required local tool is missing: cosign (or Windows WinGet alias cosign-windows-amd64)' }
$kubectl = Get-Command kubectl
$kubectlVersionOutput = @(& $kubectl.Source version --client -o json 2>&1)
if ($LASTEXITCODE -ne 0) { throw 'Could not determine the kubectl client version; no cluster was created.' }
try { $kubectlVersion = (($kubectlVersionOutput -join [Environment]::NewLine) | ConvertFrom-Json).clientVersion.gitVersion }
catch { throw 'kubectl returned invalid client version JSON; no cluster was created.' }
$kubectlMatch = [regex]::Match([string]$kubectlVersion, '\Av1\.(\d+)\.\d+(?:[-+].*)?\z')
if (!$kubectlMatch.Success -or [int]$kubectlMatch.Groups[1].Value -lt 34 -or
    [int]$kubectlMatch.Groups[1].Value -gt 36) {
    throw 'kubectl must be Kubernetes 1.34, 1.35, or 1.36 for the pinned Kubernetes 1.35 cluster.'
}

$kind = Get-Command kind
$kindVersion = @(& $kind.Source version 2>&1)
if ($LASTEXITCODE -ne 0 -or ($kindVersion -join "`n") -notmatch '(?m)^kind v0\.33\.0(?:\s|$)') {
    throw 'kind v0.33.0 is required for the pinned Kubernetes 1.35 local cluster.'
}
$cosignVersion = @(& $cosign.Source version 2>&1)
if ($LASTEXITCODE -ne 0 -or ($cosignVersion -join "`n") -notmatch '(?m)^GitVersion:\s*v3\.1\.6\s*$') {
    throw 'Cosign v3.1.6 is required to verify the pinned Cilium chart signature.'
}

$docker = Get-Command docker
& $docker.Source info *> $null
if ($LASTEXITCODE -ne 0) { throw 'Docker Engine is unavailable; no cluster changes were made.' }

$previousErrorActionPreference = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try {
    $clusterOutput = @(& $kind.Source get clusters 2>&1)
    $clusterExitCode = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $previousErrorActionPreference
}
if ($clusterExitCode -ne 0) { throw "Could not inspect local kind clusters: $($clusterOutput -join ' ')" }
$clusterErrors = @($clusterOutput | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
$unexpectedClusterErrors = @($clusterErrors | Where-Object { $_.ToString().Trim() -cne 'No kind clusters found.' })
if ($unexpectedClusterErrors.Count -gt 0) {
    throw "Could not inspect local kind clusters: $($unexpectedClusterErrors -join ' ')"
}
$clusters = @($clusterOutput | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] } |
    ForEach-Object { "$($_)".Trim() } | Where-Object { $_ })
if ($clusterName -in $clusters) { throw "kind cluster '$clusterName' already exists; inspect it instead of overwriting it." }

$KubeconfigPath = [System.IO.Path]::GetFullPath($KubeconfigPath)
Assert-SafeOutputPath $KubeconfigPath 'Kubeconfig'
if (Test-Path -LiteralPath $KubeconfigPath) { throw "Refusing to overwrite kubeconfig: $KubeconfigPath" }
if ($OwnershipMarkerPath) {
    if (!$OwnershipToken) { throw 'An ownership token is required when creating a cluster ownership marker.' }
    $OwnershipMarkerPath = [System.IO.Path]::GetFullPath($OwnershipMarkerPath)
    Assert-SafeOutputPath $OwnershipMarkerPath 'Ownership marker'
    $separators = [char[]]@([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar)
    $kubeconfigPrefix = $KubeconfigPath.TrimEnd($separators) + [IO.Path]::DirectorySeparatorChar
    $markerPrefix = $OwnershipMarkerPath.TrimEnd($separators) + [IO.Path]::DirectorySeparatorChar
    if ([string]::Equals($KubeconfigPath, $OwnershipMarkerPath, [StringComparison]::OrdinalIgnoreCase) -or
        $OwnershipMarkerPath.StartsWith($kubeconfigPrefix, [StringComparison]::OrdinalIgnoreCase) -or
        $KubeconfigPath.StartsWith($markerPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Kubeconfig and ownership marker paths must not overlap.'
    }
    if (Test-Path -LiteralPath $OwnershipMarkerPath) { throw "Refusing to overwrite ownership marker: $OwnershipMarkerPath" }
}

$helm = Get-Command helm
$helmVersion = @(& $helm.Source version --short 2>&1)
if ($LASTEXITCODE -ne 0 -or ($helmVersion -join "`n") -notmatch '(?m)^v4\.3\.3(?:\+|$)') {
    throw 'Helm v4.3.3 is required for the pinned OCI chart install.'
}
$chartTag = "quay.io/cilium/charts/cilium:$chartVersion"
$verifiedPayload = @(& $cosign.Source verify -o json `
    --certificate-identity-regexp '^https://github\.com/cilium/cilium/.*$' `
    --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' $chartTag)
if ($LASTEXITCODE -ne 0) { throw 'Cilium chart signature verification failed; no cluster was created.' }
try { $verifiedSignatures = @(($verifiedPayload -join [Environment]::NewLine) | ConvertFrom-Json) }
catch { throw 'Cosign returned invalid JSON for the verified Cilium chart; no cluster was created.' }
$chartDigests = @($verifiedSignatures | ForEach-Object { $_.critical.image.'docker-manifest-digest' } |
    Where-Object { $_ } | Sort-Object -Unique)
if ($chartDigests.Count -ne 1 -or $chartDigests[0] -notmatch '^sha256:[0-9a-f]{64}$') {
    throw 'Cosign did not return exactly one valid Cilium chart digest; no cluster was created.'
}
$chartReference = "oci://quay.io/cilium/charts/cilium@$($chartDigests[0])"
$chartMetadata = @(& $helm.Source show chart $chartReference)
$versionPattern = "(?m)^version:\s*$([regex]::Escape($chartVersion))\s*$"
if ($LASTEXITCODE -ne 0 -or ($chartMetadata -join [Environment]::NewLine) -notmatch $versionPattern) {
    throw "The verified Cilium chart digest does not contain expected chart version $chartVersion; no cluster was created."
}

$parent = Split-Path -Parent $KubeconfigPath
if (!(Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
if ($OwnershipMarkerPath) {
    $markerParent = Split-Path -Parent $OwnershipMarkerPath
    if (!(Test-Path -LiteralPath $markerParent)) {
        New-Item -ItemType Directory -Path $markerParent -Force | Out-Null
    }
    if (!(Test-Path -LiteralPath $markerParent -PathType Container)) {
        throw "Ownership marker parent is not a directory: $markerParent"
    }
}

$oldKubeconfig = $env:KUBECONFIG
try {
    & $kind.Source create cluster --name $clusterName --config $config --kubeconfig $KubeconfigPath
    if ($LASTEXITCODE -ne 0) { throw 'kind failed to create the local cluster; resources were left for inspection.' }
    if ($OwnershipMarkerPath) {
        Set-Content -LiteralPath $OwnershipMarkerPath -Value "$context|$OwnershipToken" -NoNewline -Encoding ascii
    }

    $workerNode = "$clusterName-worker"
    & $docker.Source exec $workerNode sh -c 'mkdir -p /var/local-path-provisioner/qshield && chown 10001:10001 /var/local-path-provisioner/qshield && chmod 0700 /var/local-path-provisioner/qshield'
    if ($LASTEXITCODE -ne 0) { throw 'Could not prepare the private local PV directory; cluster was left in place for inspection.' }

    $env:KUBECONFIG = $KubeconfigPath
    & (Join-Path $PSScriptRoot 'check-local-context.ps1') -Context $context | Out-Null

    $kubectl = Get-Command kubectl
    $bootstrapRbacReady = $false
    $lastRoleExitCode = -1
    $lastRoleOutput = @()
    $lastAuthorizationExitCode = -1
    $lastAuthorizationOutput = @()
    $bootstrapRbacDeadline = [DateTime]::UtcNow.AddMinutes(3)
    while ([DateTime]::UtcNow -lt $bootstrapRbacDeadline) {
        $lastRoleOutput = @()
        $lastRoleExitCode = -1
        $lastAuthorizationOutput = @()
        $lastAuthorizationExitCode = -1
        $previousErrorActionPreference = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $lastRoleOutput = @(& $kubectl.Source --kubeconfig $KubeconfigPath --context $context get clusterrole cluster-admin -o name 2>&1)
            $lastRoleExitCode = $LASTEXITCODE
            if ($lastRoleExitCode -eq 0 -and ($lastRoleOutput -join [Environment]::NewLine).Trim() -ceq 'clusterrole.rbac.authorization.k8s.io/cluster-admin') {
                # Suppress kubectl's benign cluster-scope warning; authorization is determined by its exit code.
                $lastAuthorizationOutput = @(& $kubectl.Source --kubeconfig $KubeconfigPath --context $context auth can-i get nodes --quiet 2>&1)
                $lastAuthorizationExitCode = $LASTEXITCODE
                if ($lastAuthorizationExitCode -eq 0) {
                    $bootstrapRbacReady = $true
                    break
                }
            }
        } finally {
            $ErrorActionPreference = $previousErrorActionPreference
        }
        Start-Sleep -Seconds 2
    }
    if (!$bootstrapRbacReady) {
        $roleDiagnostic = (@($lastRoleOutput | ForEach-Object { "$($_)".Trim() } | Where-Object { $_ }) -join ' ')
        $authorizationDiagnostic = (@($lastAuthorizationOutput | ForEach-Object { "$($_)".Trim() } | Where-Object { $_ }) -join ' ')
        if ($roleDiagnostic.Length -gt 200) { $roleDiagnostic = $roleDiagnostic.Substring(0, 200) }
        if ($authorizationDiagnostic.Length -gt 200) { $authorizationDiagnostic = $authorizationDiagnostic.Substring(0, 200) }
        throw "Kubernetes bootstrap RBAC did not become ready within 180 seconds; cluster was left in place for inspection. Last probes: clusterrole exit=$lastRoleExitCode output='$roleDiagnostic'; auth-can-i exit=$lastAuthorizationExitCode output='$authorizationDiagnostic'."
    }

    & $helm.Source install cilium $chartReference `
        --namespace kube-system --kubeconfig $KubeconfigPath --kube-context $context `
        --set image.pullPolicy=IfNotPresent --set ipam.mode=kubernetes --set l7Proxy=true --wait --timeout 10m
    if ($LASTEXITCODE -ne 0) { throw 'Cilium installation failed; cluster was left in place for inspection.' }

    & $kubectl.Source --kubeconfig $KubeconfigPath --context $context wait --for=condition=Ready nodes --all --timeout=5m
    if ($LASTEXITCODE -ne 0) { throw 'Cilium did not make all kind nodes ready; cluster was left in place for inspection.' }
    & $kubectl.Source --kubeconfig $KubeconfigPath --context $context -n kube-system rollout status daemonset/cilium --timeout=5m
    if ($LASTEXITCODE -ne 0) { throw 'Cilium agent rollout did not complete; cluster was left in place for inspection.' }

    Write-Output "Local cluster '$context' is ready with Cilium $chartVersion. NetworkPolicy enforcement still needs the packet probe."
    Write-Output "KUBECONFIG=$KubeconfigPath"
} finally {
    if ($null -eq $oldKubeconfig) { Remove-Item Env:KUBECONFIG -ErrorAction SilentlyContinue }
    else { $env:KUBECONFIG = $oldKubeconfig }
}
