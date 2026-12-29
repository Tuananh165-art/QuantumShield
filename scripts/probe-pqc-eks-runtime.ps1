[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory)][string] $Profile,
    [Parameter(Mandatory)][string] $Region,
    [Parameter(Mandatory)][string] $ExpectedProjectId,
    [Parameter(Mandatory)][string] $Context,
    [Parameter(Mandatory)][string] $KubeconfigPath,
    [Parameter(Mandatory)][string] $ReportPath,
    [string] $ClusterName = 'quantumshield'
)

$ErrorActionPreference = 'Stop'
if ($Region -cne 'ap-southeast-2' -or $ExpectedProjectId -cne '310649434686' -or
    $ClusterName -cne 'quantumshield' -or $Context -cne 'quantumshield-eks-quantumshield') {
    throw 'This runtime probe is pinned to the QuantumShield project, selected Region, and EKS cluster.'
}
if (!(Test-Path -LiteralPath $KubeconfigPath -PathType Leaf)) { throw 'The specified EKS kubeconfig does not exist.' }
$KubeconfigPath = (Resolve-Path -LiteralPath $KubeconfigPath).Path
$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$reportFullPath = [IO.Path]::GetFullPath($ReportPath)
$repoPrefix = $repoRoot.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
if ($reportFullPath.StartsWith($repoPrefix, [StringComparison]::OrdinalIgnoreCase) -or
    (Test-Path -LiteralPath $reportFullPath)) {
    throw 'Runtime probe output must be a new file outside the repository.'
}
$reportParent = Get-Item -LiteralPath ([IO.Path]::GetDirectoryName($reportFullPath)) -Force -ErrorAction Stop
while ($reportParent) {
    if (($reportParent.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Runtime evidence path cannot traverse a junction or symbolic link.' }
    $parentPath = [IO.Directory]::GetParent($reportParent.FullName)
    $reportParent = if ($parentPath) { Get-Item -LiteralPath $parentPath.FullName -Force } else { $null }
}

$aws = Get-Command aws -ErrorAction Stop
$kubectl = Get-Command kubectl -ErrorAction Stop
$env:AWS_PROFILE = $Profile
$env:AWS_REGION = $Region
$env:AWS_DEFAULT_REGION = $Region
$env:KUBECONFIG = $KubeconfigPath

$identityOutput = & $aws.Source sts get-caller-identity --profile $Profile --region $Region --output json
if ($LASTEXITCODE -ne 0) { throw 'AWS identity check failed.' }
$identity = $identityOutput | ConvertFrom-Json
if ($identity.Account -cne $ExpectedProjectId) { throw 'AWS credentials resolved to a different project.' }

$clusterOutput = & $aws.Source eks describe-cluster --name $ClusterName --region $Region --profile $Profile --output json
if ($LASTEXITCODE -ne 0) { throw 'Could not inspect the selected EKS cluster.' }
$cluster = ($clusterOutput | ConvertFrom-Json).cluster
$expectedClusterArn = "arn:aws:eks:${Region}:${ExpectedProjectId}:cluster/$ClusterName"
if ($cluster.arn -cne $expectedClusterArn -or $cluster.status -cne 'ACTIVE') { throw 'EKS cluster ARN or status does not match the expected project.' }

& $kubectl.Source config use-context $Context | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not select the expected kubeconfig context.' }
$currentContext = & $kubectl.Source config current-context
if ($LASTEXITCODE -ne 0 -or $currentContext -cne $Context) { throw 'Kubeconfig context differs from the expected EKS cluster alias.' }
$kubeconfigView = & $kubectl.Source config view --minify -o json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $kubeconfigView.clusters.Count -ne 1 -or
    $kubeconfigView.clusters[0].cluster.server.TrimEnd('/') -cne $cluster.endpoint.TrimEnd('/')) {
    throw 'Selected kubeconfig API endpoint does not match the AWS EKS cluster endpoint.'
}
$argocdOutput = & $kubectl.Source -n argocd get application quantumshield-aws -o json
if ($LASTEXITCODE -ne 0) { throw 'Could not read the AWS Argo CD Application before the runtime probe.' }
$argocdApplication = $argocdOutput | ConvertFrom-Json
if ($argocdApplication.status.health.status -cne 'Healthy' -or
    $argocdApplication.status.operationState.phase -ceq 'Running') {
    throw 'Runtime PQC evidence requires a Healthy AWS application with no Argo CD operation in progress.'
}
$syncHistory = @($argocdApplication.status.history)
if ($syncHistory.Count -eq 0) { throw 'Argo CD has no successful sync history for the AWS application.' }
$deployedGitopsCommit = [string]$syncHistory[-1].revision
if ($deployedGitopsCommit -notmatch '^[0-9a-f]{40}$') {
    throw 'Argo CD last successful sync history does not contain a full Git commit.'
}

$namespace = 'pqc-edge'
$deploymentName = 'qshield-pqc-nginx-public'
$serviceName = 'qshield-pqc-nginx-public'
$deploymentOutput = & $kubectl.Source -n $namespace get deployment $deploymentName -o json
if ($LASTEXITCODE -ne 0) { throw 'Could not read the public PQC gateway Deployment.' }
$deployment = $deploymentOutput | ConvertFrom-Json
if ($deployment.spec.replicas -ne 1 -or $deployment.status.readyReplicas -ne 1 -or
    $deployment.status.updatedReplicas -ne 1 -or $deployment.status.availableReplicas -ne 1 -or
    $deployment.status.observedGeneration -lt $deployment.metadata.generation) {
    throw 'The public PQC gateway is not a fully observed single Ready replica.'
}
$selectorParts = @($deployment.spec.selector.matchLabels.PSObject.Properties | ForEach-Object { "$($_.Name)=$($_.Value)" })
if ($selectorParts.Count -eq 0) { throw 'PQC gateway Deployment selector is empty.' }
$podsOutput = & $kubectl.Source -n $namespace get pods -l ($selectorParts -join ',') -o json
if ($LASTEXITCODE -ne 0) { throw 'Could not read the public PQC gateway Pod.' }
$pods = ($podsOutput | ConvertFrom-Json).items
if (@($pods).Count -ne 1) { throw 'PQC gateway selector did not resolve to exactly one Pod.' }
$pod = $pods[0]
$readyCondition = @($pod.status.conditions | Where-Object { $_.type -ceq 'Ready' -and $_.status -ceq 'True' })
$containers = @($pod.status.containerStatuses | Where-Object { $_.name -ceq 'nginx' -and $_.ready })
if ($pod.status.phase -cne 'Running' -or $readyCondition.Count -ne 1 -or $containers.Count -ne 1) {
    throw 'The selected PQC gateway Pod is not Running and Ready.'
}
$digestMatch = [regex]::Match([string]$containers[0].imageID, '(?:@)?(sha256:[0-9a-f]{64})\z')
if (!$digestMatch.Success) { throw 'Kubernetes did not report an immutable gateway image digest.' }
$desiredContainer = @($deployment.spec.template.spec.containers | Where-Object { $_.name -ceq 'nginx' })
if ($desiredContainer.Count -ne 1 -or $desiredContainer[0].image -notmatch [regex]::Escape($digestMatch.Groups[1].Value)) {
    throw 'PQC gateway Pod image digest does not match the Deployment template.'
}

$serviceOutput = & $kubectl.Source -n $namespace get service $serviceName -o json
if ($LASTEXITCODE -ne 0) { throw 'Could not read the public PQC gateway Service.' }
$service = $serviceOutput | ConvertFrom-Json
$servicePort = @($service.spec.ports | Where-Object { $_.port -eq 8443 -and $_.targetPort -in @(8443, 'https') -and $_.nodePort -eq 30443 })
if ($service.spec.type -cne 'NodePort' -or $servicePort.Count -ne 1 -or
    $service.spec.selector.app -cne $deploymentName) {
    throw 'Public PQC Service port/type/selector does not match the expected NodePort gateway.'
}

# Fetch only the public certificate field. The TLS private-key field is never requested.
$encodedCertificate = & $kubectl.Source -n $namespace get secret qshield-pqc-tls -o 'jsonpath={.data.tls\.crt}'
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($encodedCertificate)) {
    throw 'Could not read the public TLS certificate from the Kubernetes Secret.'
}
$certificateBytes = [Convert]::FromBase64String($encodedCertificate.Trim())
$encodedCertificate = $null
$certificatePath = Join-Path ([IO.Path]::GetTempPath()) ("qshield-pqc-cert-$([guid]::NewGuid().ToString('N')).crt")
[IO.File]::WriteAllBytes($certificatePath, $certificateBytes)
$certificateBytes = $null

$opensslPath = 'C:\Program Files\Git\usr\bin\openssl.exe'
if (!(Test-Path -LiteralPath $opensslPath -PathType Leaf)) {
    $opensslCommand = Get-Command openssl -ErrorAction SilentlyContinue
    if (!$opensslCommand) { Remove-Item -LiteralPath $certificatePath -Force -ErrorAction SilentlyContinue; throw 'OpenSSL 3.5+ is required for the verified PQC handshake probe.' }
    $opensslPath = $opensslCommand.Source
}
$opensslVersion = & $opensslPath version 2>&1
if ($LASTEXITCODE -ne 0 -or $opensslVersion -notmatch '^OpenSSL 3\.[5-9]') {
    Remove-Item -LiteralPath $certificatePath -Force -ErrorAction SilentlyContinue
    throw 'OpenSSL 3.5 or newer is required for X25519MLKEM768.'
}
$opensslDirectory = Split-Path -Parent $opensslPath
$oldPath = $env:PATH
$env:PATH = "$opensslDirectory;$oldPath"

$portForward = $null
$stdoutPath = [IO.Path]::GetTempFileName()
$stderrPath = [IO.Path]::GetTempFileName()
try {
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    try { $listener.Start(); $localPort = [int]$listener.LocalEndpoint.Port } finally { $listener.Stop() }
    $portForward = Start-Process -PassThru -WindowStyle Hidden -FilePath $kubectl.Source `
        -ArgumentList @('-n', $namespace, 'port-forward', '--address', '127.0.0.1', "svc/$serviceName", "${localPort}:8443") `
        -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath
    $deadline = [DateTimeOffset]::UtcNow.AddSeconds(30)
    $forwardReady = $false
    do {
        $portForward.Refresh()
        if ($portForward.HasExited) { throw 'kubectl port-forward exited before PQC probe.' }
        $forwardOutput = (Get-Content -LiteralPath $stdoutPath, $stderrPath -Raw -ErrorAction SilentlyContinue) -join "`n"
        $client = [Net.Sockets.TcpClient]::new()
        try { $connect = $client.ConnectAsync('127.0.0.1', $localPort); $tcpConnected = $connect.Wait(250) -and !$connect.IsFaulted }
        catch { $tcpConnected = $false }
        finally { $client.Dispose() }
        if ($tcpConnected -and $forwardOutput -cmatch ("(?m)^Forwarding from 127\.0\.0\.1:$localPort -> 8443\r?$")) { $forwardReady = $true; break }
        Start-Sleep -Milliseconds 200
    } while ([DateTimeOffset]::UtcNow -lt $deadline)
    if (!$forwardReady) { throw 'kubectl did not confirm the expected loopback port-forward.' }

    $handshake = & (Join-Path $PSScriptRoot 'probe-pqc-handshake.ps1') `
        -Server 127.0.0.1 -Port $localPort -CaFile $certificatePath -ReturnEvidence -AllowEphemeralLoopbackPort
    if ($handshake.schema -cne 'quantumshield.pqc-handshake-evidence.v2' -or
        $handshake.scope -cne 'loopback_handshake_unbound' -or
        !$handshake.certificate_chain_verified -or !$handshake.classical_only_rejected -or
        $handshake.hybrid_group -cne 'X25519MLKEM768') {
        throw 'TLS probe did not prove certificate verification, hybrid negotiation, and classical-only rejection.'
    }
    $probe = [ordered]@{
        schema = 'quantumshield.pqc-eks-runtime-evidence.v1'
        scope = 'aws_eks_runtime_operator_probe'
        status = 'PASS'
        aws_project_id = $ExpectedProjectId
        region = $Region
        cluster = $ClusterName
        cluster_arn = $cluster.arn
        context = $Context
        source_commit = $deployedGitopsCommit
        gitops_commit = $deployedGitopsCommit
        namespace = $namespace
        deployment = $deploymentName
        pod_name = [string]$pod.metadata.name
        pod_uid = [string]$pod.metadata.uid
        gateway_image_digest = $digestMatch.Groups[1].Value
        service = $serviceName
        handshake = $handshake
        observed_at_utc = [DateTimeOffset]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
    if ($probe.source_commit -notmatch '^[0-9a-f]{40}$') { throw 'Could not bind probe to the current GitOps commit.' }
    $probeJson = $probe | ConvertTo-Json -Depth 12
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes($probeJson + [Environment]::NewLine)
    $stream = [IO.File]::Open($reportFullPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
    Write-Output "PASS: EKS gateway image $($digestMatch.Groups[1].Value) verified X25519MLKEM768 and rejected X25519-only."
    Write-Output "PQC runtime evidence: $reportFullPath"
} finally {
    $env:PATH = $oldPath
    if ($portForward) {
        $portForward.Refresh()
        if (!$portForward.HasExited) { Stop-Process -Id $portForward.Id -Force -ErrorAction SilentlyContinue }
    }
    Remove-Item -LiteralPath $certificatePath, $stdoutPath, $stderrPath -Force -ErrorAction SilentlyContinue
}
