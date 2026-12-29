[CmdletBinding(PositionalBinding = $false)]
param(
    [string] $ClusterName,
    [string] $Context,
    [string] $Region,
    [string] $ExpectedAccountId,
    [switch] $PreflightOnly,
    [switch] $SelfTest
)

$ErrorActionPreference = 'Stop'

function Assert-QsCniStrictState(
    [object] $AddonConfiguration,
    [string] $AddonVersion,
    [object] $DaemonSet,
    [bool] $RequireStrictMode = $true
) {
    if ($AddonVersion -notmatch '\Av(?<major>[0-9]+)[.](?<minor>[0-9]+)[.](?<patch>[0-9]+)-eksbuild[.][0-9]+\z' -or
        [int]$Matches.major -lt 1 -or ([int]$Matches.major -eq 1 -and [int]$Matches.minor -lt 21)) {
        throw 'VPC CNI add-on version must be 1.21.0-eksbuild.1 or newer for NetworkPolicy.'
    }
    if ($AddonConfiguration.enableNetworkPolicy -cne 'true') {
        throw 'VPC CNI add-on does not confirm enableNetworkPolicy=true.'
    }
    $containers = @($DaemonSet.spec.template.spec.containers | Where-Object { $_.name -ceq 'aws-node' })
    if ($containers.Count -ne 1) { throw 'aws-node DaemonSet template has no unique aws-node container.' }
    $mode = @($containers[0].env | Where-Object { $_.name -ceq 'NETWORK_POLICY_ENFORCING_MODE' })
    if ($RequireStrictMode -and ($mode.Count -ne 1 -or $mode[0].value -cne 'strict')) {
        throw 'aws-node does not have exactly one NETWORK_POLICY_ENFORCING_MODE=strict value.'
    }
    if (!$RequireStrictMode -and ($mode.Count -gt 1 -or
            $mode.Count -eq 1 -and $mode[0].value -cnotin @('standard', 'strict'))) {
        throw 'aws-node has an ambiguous or unsupported NetworkPolicy enforcing mode.'
    }
    $agents = @($DaemonSet.spec.template.spec.containers | Where-Object { $_.name -ceq 'aws-eks-nodeagent' })
    if ($agents.Count -ne 1) { throw 'aws-node DaemonSet has no unique aws-eks-nodeagent container.' }
    $policyArgs = @($agents[0].args | Where-Object { $_ -match '\A--enable-network-policy=' })
    if ($policyArgs.Count -ne 1 -or $policyArgs[0] -cne '--enable-network-policy=true') {
        throw 'aws-node must have one enabled aws-eks-nodeagent network-policy container.'
    }
    $desired = $DaemonSet.status.desiredNumberScheduled
    # Kubernetes omits zero-valued optional status counters from JSON output.
    # Treat an absent counter as zero while still rejecting non-zero values.
    $unavailable = if ($null -eq $DaemonSet.status.numberUnavailable) { 0 } else { [int]$DaemonSet.status.numberUnavailable }
    $misscheduled = if ($null -eq $DaemonSet.status.numberMisscheduled) { 0 } else { [int]$DaemonSet.status.numberMisscheduled }
    if ($null -eq $desired -or $desired -lt 1 -or
        $DaemonSet.status.observedGeneration -lt $DaemonSet.metadata.generation -or
        $DaemonSet.status.updatedNumberScheduled -ne $desired -or
        $DaemonSet.status.numberReady -ne $desired -or
        $DaemonSet.status.numberAvailable -ne $desired -or
        $unavailable -ne 0 -or
        $misscheduled -ne 0) {
        throw 'aws-node DaemonSet is not fully updated and Ready on every desired node.'
    }
}

function Assert-QsExpectedAccount([string] $Expected, [string] $Observed) {
    if ($Expected -notmatch '\A[0-9]{12}\z' -or $Observed -cne $Expected) {
        throw 'AWS caller account does not match the explicitly expected 12-digit account.'
    }
}

function Assert-QsDiffExitCode([string] $Manifest, [int] $ExitCode) {
    if ($ExitCode -eq 1) { throw "Required strict-mode policy is missing or differs from $Manifest." }
    if ($ExitCode -ne 0) { throw "Could not compare required strict-mode policy $Manifest." }
}

function ConvertTo-QsEndpoint([string] $Value) {
    $uri = $null
    if (![Uri]::TryCreate($Value, [UriKind]::Absolute, [ref]$uri) -or
        $uri.Scheme -cne 'https' -or $uri.UserInfo -or $uri.AbsolutePath -ne '/' -or $uri.Query -or $uri.Fragment) {
        throw 'AWS and kubeconfig endpoints must be HTTPS origins without credentials, paths, queries or fragments.'
    }
    return $uri.AbsoluteUri.TrimEnd('/')
}

if ($SelfTest) {
    $configuration = [pscustomobject]@{ enableNetworkPolicy = 'true' }
    $daemonSet = [pscustomobject]@{
        metadata = [pscustomobject]@{ generation = 3 }
        spec = [pscustomobject]@{ template = [pscustomobject]@{ spec = [pscustomobject]@{ containers = @(
            [pscustomobject]@{ name = 'aws-node'; env = @([pscustomobject]@{ name = 'NETWORK_POLICY_ENFORCING_MODE'; value = 'strict' }) },
            [pscustomobject]@{ name = 'aws-eks-nodeagent'; args = @('--enable-network-policy=true') }
        ) } } }
        status = [pscustomobject]@{
            desiredNumberScheduled = 2; observedGeneration = 3
            updatedNumberScheduled = 2; numberReady = 2; numberAvailable = 2
            numberUnavailable = 0; numberMisscheduled = 0
        }
    }
    Assert-QsCniStrictState $configuration 'v1.21.0-eksbuild.1' $daemonSet
    [void]$daemonSet.status.PSObject.Properties.Remove('numberUnavailable')
    [void]$daemonSet.status.PSObject.Properties.Remove('numberMisscheduled')
    Assert-QsCniStrictState $configuration 'v1.21.0-eksbuild.1' $daemonSet
    $daemonSet.status | Add-Member -NotePropertyName numberUnavailable -NotePropertyValue 0
    $daemonSet.status | Add-Member -NotePropertyName numberMisscheduled -NotePropertyValue 0
    $daemonSet.spec.template.spec.containers[0].env[0].value = 'standard'
    Assert-QsCniStrictState $configuration 'v1.21.0-eksbuild.1' $daemonSet $false
    $rejected = $false
    try { Assert-QsCniStrictState $configuration 'v1.21.0-eksbuild.1' $daemonSet } catch { $rejected = $true }
    if (!$rejected) { throw 'Self-test failed: standard network policy mode was accepted.' }
    $daemonSet.spec.template.spec.containers[0].env[0].value = 'strict'
    $daemonSet.spec.template.spec.containers[1].args = @('--enable-network-policy=false')
    $rejected = $false
    try { Assert-QsCniStrictState $configuration 'v1.21.0-eksbuild.1' $daemonSet } catch { $rejected = $true }
    if (!$rejected) { throw 'Self-test failed: a disabled network policy agent was accepted.' }
    $daemonSet.spec.template.spec.containers[1].args = @('--enable-network-policy=true')
    $daemonSet.spec.template.spec.containers = @($daemonSet.spec.template.spec.containers[0])
    $rejected = $false
    try { Assert-QsCniStrictState $configuration 'v1.21.0-eksbuild.1' $daemonSet } catch { $rejected = $true }
    if (!$rejected) { throw 'Self-test failed: a missing network policy agent was accepted.' }
    $daemonSet.spec.template.spec.containers += [pscustomobject]@{ name = 'aws-eks-nodeagent'; args = @('--enable-network-policy=true') }
    $daemonSet.status.numberReady = 1
    $rejected = $false
    try { Assert-QsCniStrictState $configuration 'v1.21.0-eksbuild.1' $daemonSet } catch { $rejected = $true }
    if (!$rejected) { throw 'Self-test failed: an unready aws-node DaemonSet was accepted.' }
    $daemonSet.status.numberReady = 2
    $daemonSet.status.numberMisscheduled = 1
    $rejected = $false
    try { Assert-QsCniStrictState $configuration 'v1.21.0-eksbuild.1' $daemonSet } catch { $rejected = $true }
    if (!$rejected) { throw 'Self-test failed: a misscheduled aws-node Pod was accepted.' }
    $daemonSet.status.numberMisscheduled = 0
    $configuration.enableNetworkPolicy = 'false'
    $rejected = $false
    try { Assert-QsCniStrictState $configuration 'v1.21.0-eksbuild.1' $daemonSet } catch { $rejected = $true }
    if (!$rejected) { throw 'Self-test failed: disabled VPC CNI network policy was accepted.' }
    $configuration.enableNetworkPolicy = 'true'
    $rejected = $false
    try { Assert-QsCniStrictState $configuration 'v1.20.9-eksbuild.1' $daemonSet } catch { $rejected = $true }
    if (!$rejected) { throw 'Self-test failed: VPC CNI below the NetworkPolicy minimum was accepted.' }
    if ((ConvertTo-QsEndpoint 'https://example.eks.amazonaws.com') -ne 'https://example.eks.amazonaws.com') {
        throw 'Self-test failed: a valid EKS endpoint was changed.'
    }
    $rejected = $false
    try { ConvertTo-QsEndpoint 'http://example.eks.amazonaws.com' | Out-Null } catch { $rejected = $true }
    if (!$rejected) { throw 'Self-test failed: a non-HTTPS EKS endpoint was accepted.' }
    Assert-QsExpectedAccount '123456789012' '123456789012'
    $rejected = $false
    try { Assert-QsExpectedAccount '123456789012' '210987654321' } catch { $rejected = $true }
    if (!$rejected) { throw 'Self-test failed: an unexpected AWS account was accepted.' }
    Assert-QsDiffExitCode 'policy.yaml' 0
    foreach ($exitCode in @(1, 2)) {
        $rejected = $false
        try { Assert-QsDiffExitCode 'policy.yaml' $exitCode } catch { $rejected = $true }
        if (!$rejected) { throw "Self-test failed: kubectl diff exit $exitCode was accepted." }
    }
    Write-Output 'AWS CNI strict-mode verifier self-tests passed.'
    return
}

if (!$ClusterName -or $ClusterName -notmatch '\A[A-Za-z0-9][A-Za-z0-9_-]{0,99}\z' -or
    !$Region -or $Region -notmatch '\A[a-z0-9-]+\z' -or
    !$ExpectedAccountId -or $ExpectedAccountId -notmatch '\A[0-9]{12}\z' -or
    $Context -cne "quantumshield-eks-$ClusterName") {
    throw 'Supply the EKS cluster name, region, expected 12-digit AWS account, and matching quantumshield-eks-<cluster-name> context alias.'
}
$aws = Get-Command aws -ErrorAction SilentlyContinue
$kubectl = Get-Command kubectl -ErrorAction SilentlyContinue
if (!$aws -or !$kubectl) { throw 'AWS CLI and kubectl are required for the read-only EKS check.' }

$accountOutput = @(& $aws.Source sts get-caller-identity --query Account --output text --region $Region 2>$null)
if ($LASTEXITCODE -ne 0) { throw 'AWS could not verify the current caller account.' }
Assert-QsExpectedAccount $ExpectedAccountId (($accountOutput -join '').Trim())

$clusterOutput = @(& $aws.Source eks describe-cluster --name $ClusterName --region $Region --output json 2>$null)
if ($LASTEXITCODE -ne 0) { throw 'AWS could not describe the requested EKS cluster.' }
$cluster = ($clusterOutput -join [Environment]::NewLine) | ConvertFrom-Json
if ($cluster.cluster.name -cne $ClusterName) { throw 'AWS returned a different EKS cluster.' }
$awsEndpoint = ConvertTo-QsEndpoint ([string]$cluster.cluster.endpoint)
$contextOutput = @(& $kubectl.Source config view "--context=$Context" --minify -o json 2>$null)
if ($LASTEXITCODE -ne 0) { throw 'kubectl could not read the requested kubeconfig context.' }
$contextConfig = ($contextOutput -join [Environment]::NewLine) | ConvertFrom-Json
if (@($contextConfig.clusters).Count -ne 1 -or
    (ConvertTo-QsEndpoint ([string]$contextConfig.clusters[0].cluster.server)) -cne $awsEndpoint) {
    throw 'The kubeconfig context endpoint does not match the requested AWS EKS cluster.'
}

$addonOutput = @(& $aws.Source eks describe-addon --cluster-name $ClusterName --addon-name vpc-cni --region $Region --output json 2>$null)
if ($LASTEXITCODE -ne 0) { throw 'AWS could not describe the VPC CNI add-on.' }
$addon = ($addonOutput -join [Environment]::NewLine) | ConvertFrom-Json
if ($addon.addon.clusterName -cne $ClusterName -or $addon.addon.addonName -cne 'vpc-cni' -or
    $addon.addon.status -cne 'ACTIVE') {
    throw 'The requested VPC CNI add-on is not active on the selected EKS cluster.'
}
if (!$addon.addon.configurationValues) { throw 'VPC CNI add-on has no explicit configuration values.' }
$addonConfiguration = $addon.addon.configurationValues | ConvertFrom-Json
$daemonSetOutput = @(& $kubectl.Source --context $Context -n kube-system get daemonset aws-node -o json 2>$null)
if ($LASTEXITCODE -ne 0) { throw 'kubectl could not read the aws-node DaemonSet.' }
$daemonSet = ($daemonSetOutput -join [Environment]::NewLine) | ConvertFrom-Json
$addonVersion = [string]$addon.addon.addonVersion
Assert-QsCniStrictState $addonConfiguration $addonVersion $daemonSet (-not $PreflightOnly)
if ($PreflightOnly) {
    $repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
    $policyFiles = @(
        'kustomize/overlays/aws/coredns-upstream-egress.yaml',
        'kustomize/overlays/aws/ebs-csi-egress.yaml',
        'kustomize/overlays/aws/forensics-s3-egress.yaml',
        'argocd/bootstrap/argocd-namespace.yaml',
        'argocd/apps/00-system-namespaces.yaml',
        'argocd/apps/01-argocd-egress.yaml',
        'argocd/apps/02-kyverno-egress.yaml'
    )
    foreach ($relativePath in $policyFiles) {
        $manifestPath = Join-Path $repoRoot $relativePath
        if (!(Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
            throw "Render or prepare the required strict-mode policy manifest: $relativePath"
        }
        & $kubectl.Source "--context=$Context" diff -f $manifestPath *> $null
        Assert-QsDiffExitCode $relativePath $LASTEXITCODE
    }
    Write-Output "PASS: AWS account $ExpectedAccountId / $Region and EKS cluster '$ClusterName' match the context; VPC CNI $addonVersion and aws-node are ready for strict-mode setup."
} else {
    Write-Output "PASS: AWS account $ExpectedAccountId / $Region and EKS cluster '$ClusterName' match the context; VPC CNI $addonVersion and aws-eks-nodeagent enforce NetworkPolicy; aws-node is Ready in strict mode."
}
