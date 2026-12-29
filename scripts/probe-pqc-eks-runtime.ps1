[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory)][string] $Profile,
    [Parameter(Mandatory)][string] $Region,
    [Parameter(Mandatory)][string] $ExpectedProjectId,
    [Parameter(Mandatory)][string] $Context,
    [Parameter(Mandatory)][string] $KubeconfigPath,
    [Parameter(Mandatory)][string] $ReportPath,
    [string] $PublisherReportPath,
    [string] $ClusterName = 'quantumshield'
)

$ErrorActionPreference = 'Stop'

function Write-QsCandidatePodDiagnostics([string] $KubectlPath, [string] $Namespace, [string] $PodName) {
    $oldPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $podOutput = @(& $KubectlPath -n $Namespace get pod $PodName -o json 2>$null)
        $podExitCode = $LASTEXITCODE
        if ($podExitCode -eq 0 -and $podOutput.Count -gt 0) {
            $diagnosticPod = ($podOutput -join [Environment]::NewLine) | ConvertFrom-Json
            Write-Output "Candidate Pod phase: $($diagnosticPod.status.phase)"
            foreach ($containerStatus in @($diagnosticPod.status.containerStatuses | Where-Object { $_ })) {
                $stateText = 'unknown'
                if ($containerStatus.state.waiting) { $stateText = "waiting/$($containerStatus.state.waiting.reason)" }
                elseif ($containerStatus.state.terminated) { $stateText = "terminated/$($containerStatus.state.terminated.reason)/exit=$($containerStatus.state.terminated.exitCode)" }
                elseif ($containerStatus.state.running) { $stateText = 'running' }
                $lastText = 'none'
                if ($containerStatus.lastState.terminated) {
                    $lastText = "$($containerStatus.lastState.terminated.reason)/exit=$($containerStatus.lastState.terminated.exitCode)"
                }
                Write-Output "Container $($containerStatus.name): ready=$($containerStatus.ready), restarts=$($containerStatus.restartCount), state=$stateText, last=$lastText"
            }
            foreach ($condition in @($diagnosticPod.status.conditions | Where-Object { $_ -and $_.status -ne 'True' })) {
                Write-Output "Condition $($condition.type): status=$($condition.status), reason=$($condition.reason), message=$($condition.message)"
            }
        } else {
            Write-Output 'Candidate Pod status is no longer available.'
        }

        $eventOutput = @(& $KubectlPath -n $Namespace get events --field-selector "involvedObject.name=$PodName" -o json 2>$null)
        $eventExitCode = $LASTEXITCODE
        if ($eventExitCode -eq 0 -and $eventOutput.Count -gt 0) {
            $eventList = ($eventOutput -join [Environment]::NewLine) | ConvertFrom-Json
            foreach ($event in @($eventList.items | Sort-Object { $_.metadata.creationTimestamp })) {
                Write-Output "Event $($event.type)/$($event.reason): $($event.message)"
            }
        }

        $logOutput = @(& $KubectlPath -n $Namespace logs "pod/$PodName" -c nginx --previous --tail=60 --timestamps 2>&1)
        $logExitCode = $LASTEXITCODE
        if ($logExitCode -ne 0) {
            $logOutput = @(& $KubectlPath -n $Namespace logs "pod/$PodName" -c nginx --tail=60 --timestamps 2>&1)
        }
        if ($logOutput.Count -gt 0) {
            Write-Output 'Last nginx container log lines (up to 60):'
            $logOutput
        }
    } catch {
        Write-Output 'Could not collect all candidate Pod diagnostics.'
    } finally {
        $ErrorActionPreference = $oldPreference
    }
}

if ($Region -cne 'ap-southeast-2' -or $ExpectedProjectId -cne '310649434686' -or
    $ClusterName -cne 'quantumshield' -or $Context -cne 'quantumshield-eks-quantumshield') {
    throw 'This runtime probe is pinned to the QuantumShield project, selected Region, and EKS cluster.'
}
$candidateRelease = -not [string]::IsNullOrWhiteSpace($PublisherReportPath)
$candidateImageRef = $null
$candidateDigest = $null
if ($candidateRelease) {
    $publisherReportFullPath = (Resolve-Path -LiteralPath $PublisherReportPath -ErrorAction Stop).Path
    $publisherReportItem = Get-Item -LiteralPath $publisherReportFullPath -Force
    if (($publisherReportItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'Publisher report cannot be a junction or symbolic link.'
    }
    try { $publisherReport = [IO.File]::ReadAllText($publisherReportFullPath) | ConvertFrom-Json }
    catch { throw 'Publisher report is not valid JSON.' }
    $sourceCommit = [string]$publisherReport.sourceCommit
    $tagMatch = [regex]::Match([string]$publisherReport.tag, '^qs-\d{14}-([0-9a-f]{7,12})-[0-9a-f]{8}$')
    if ($publisherReport.account -cne $ExpectedProjectId -or $publisherReport.region -cne $Region -or
        $publisherReport.sourceTreeClean -ne $true -or $sourceCommit -notmatch '^[0-9a-f]{40}$' -or
        !$tagMatch.Success -or !$sourceCommit.StartsWith($tagMatch.Groups[1].Value) -or
        @($publisherReport.images.PSObject.Properties).Count -ne 23 -or
        @($publisherReport.sboms.PSObject.Properties).Count -ne 23) {
        throw 'Publisher report does not describe a clean, complete release for this project and Region.'
    }
    $pqcImageProperty = $publisherReport.images.PSObject.Properties['pqc-nginx']
    if (!$pqcImageProperty -or $pqcImageProperty.Value -isnot [string]) {
        throw 'Publisher report does not contain the immutable pqc-nginx image reference.'
    }
    $pqcImageMatch = [regex]::Match([string]$pqcImageProperty.Value,
        "\A${ExpectedProjectId}\.dkr\.ecr\.${Region}\.amazonaws\.com/quantumshield/pqc-nginx@(?<digest>sha256:[0-9a-f]{64})\z")
    if (!$pqcImageMatch.Success) { throw 'Publisher pqc-nginx image does not match the expected ECR project and Region.' }
    $candidateImageRef = [string]$pqcImageProperty.Value
    $candidateDigest = $pqcImageMatch.Groups['digest'].Value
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
$cniStrictCheckPath = Join-Path $PSScriptRoot 'check-aws-cni-strict.ps1'
if (!(Test-Path -LiteralPath $cniStrictCheckPath -PathType Leaf)) {
    throw 'The AWS CNI strict-mode verifier is missing; candidate probes require strict NetworkPolicy enforcement.'
}
& $cniStrictCheckPath -ClusterName $ClusterName -Context $Context -Region $Region -ExpectedAccountId $ExpectedProjectId
if (-not $?) { throw 'Candidate probe requires a passing AWS CNI strict-mode check.' }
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

$probePodName = [string]$pod.metadata.name
$probePodUid = [string]$pod.metadata.uid
$probeTarget = "svc/$serviceName"
$candidatePodCreated = $false
$candidatePolicyCreated = $false
$candidatePodCleanupFailed = $false
$candidatePolicyName = $null
$candidatePolicyManifestPath = $null
$candidatePodManifestPath = $null
$certificatePath = $null
$stdoutPath = $null
$stderrPath = $null
$portForward = $null
$oldPath = $env:PATH
$candidateCleanupFailed = $false
try {
if ($candidateRelease) {
    $candidatePodName = 'qshield-pqc-probe-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
    $candidateTemplateSpecJson = $deployment.spec.template.spec | ConvertTo-Json -Depth 40 -Compress
    $candidatePodSpec = $candidateTemplateSpecJson | ConvertFrom-Json
    $candidateContainers = @($candidatePodSpec.containers)
    # Windows PowerShell 5.1 counts @($null) as one item. Kubernetes omits
    # initContainers when the template has none, so filter null before counting.
    $candidateInitContainers = @($candidatePodSpec.initContainers | Where-Object { $null -ne $_ })
    $candidateNginx = @($candidateContainers | Where-Object { $_.name -ceq 'nginx' })
    if ($candidateContainers.Count -ne 1 -or $candidateNginx.Count -ne 1 -or
        $candidateInitContainers.Count -gt 0) {
        throw 'Live PQC gateway template must contain only one nginx container and no init containers.'
    }
    $candidateEnv = @($candidateNginx[0].env | Where-Object { $null -ne $_ })
    $candidateEnvFrom = @($candidateNginx[0].envFrom | Where-Object { $null -ne $_ })
    if ($candidateEnv.Count -gt 0 -or $candidateEnvFrom.Count -gt 0) {
        throw 'Candidate probe will not copy container environment values; review the gateway template first.'
    }
    $candidateNginx[0].image = $candidateImageRef
    $candidateNginx[0].imagePullPolicy = 'IfNotPresent'

    $candidateLabels = [ordered]@{}
    if ($deployment.spec.template.metadata.labels) {
        foreach ($property in $deployment.spec.template.metadata.labels.PSObject.Properties) {
            $candidateLabels[$property.Name] = [string]$property.Value
        }
    }
    $candidateLabels['app'] = $candidatePodName
    $candidateLabels['quantumshield.io/pqc-candidate-probe'] = 'true'
    $wouldMatchPublicService = $true
    foreach ($selectorProperty in $service.spec.selector.PSObject.Properties) {
        if (-not $candidateLabels.Contains($selectorProperty.Name) -or
            $candidateLabels[$selectorProperty.Name] -cne [string]$selectorProperty.Value) {
            $wouldMatchPublicService = $false
            break
        }
    }
    if ($wouldMatchPublicService) { throw 'Candidate probe Pod must not be selected by the public NodePort Service.' }

    $requiredVolumes = @($candidatePodSpec.volumes)
    $hasGatewayConfig = @($requiredVolumes | Where-Object { $_.configMap.name -ceq 'qshield-pqc-nginx-public' }).Count -eq 1
    $hasGatewayTls = @($requiredVolumes | Where-Object { $_.secret.secretName -ceq 'qshield-pqc-tls' }).Count -eq 1
    if (!$hasGatewayConfig -or !$hasGatewayTls) {
        throw 'Live PQC gateway template does not reference the expected ConfigMap and TLS Secret.'
    }

    $candidatePolicyName = "$candidatePodName-isolate"
    $candidatePolicyManifest = [ordered]@{
        apiVersion = 'networking.k8s.io/v1'
        kind = 'NetworkPolicy'
        metadata = [ordered]@{
            name = $candidatePolicyName
            namespace = $namespace
        }
        spec = [ordered]@{
            podSelector = [ordered]@{
                matchLabels = [ordered]@{
                    app = $candidatePodName
                    'quantumshield.io/pqc-candidate-probe' = 'true'
                }
            }
            policyTypes = @('Ingress', 'Egress')
            # The production nginx config resolves frontend.boutique.svc.cluster.local
            # during startup. Keep ingress denied and allow only DNS to CoreDNS so the
            # isolated candidate can start; it cannot reach the frontend or other egress.
            egress = @(
                [ordered]@{
                    to = @(
                        [ordered]@{
                            namespaceSelector = [ordered]@{
                                matchLabels = [ordered]@{
                                    'kubernetes.io/metadata.name' = 'kube-system'
                                }
                            }
                            podSelector = [ordered]@{
                                matchLabels = [ordered]@{
                                    'k8s-app' = 'kube-dns'
                                }
                            }
                        }
                    )
                    ports = @(
                        [ordered]@{ protocol = 'UDP'; port = 53 }
                        [ordered]@{ protocol = 'TCP'; port = 53 }
                    )
                }
            )
        }
    }
    $candidatePolicyManifestPath = Join-Path ([IO.Path]::GetTempPath()) ("qshield-pqc-candidate-policy-$([guid]::NewGuid().ToString('N')).json")
    $candidatePolicyJson = $candidatePolicyManifest | ConvertTo-Json -Depth 12
    [IO.File]::WriteAllText($candidatePolicyManifestPath, $candidatePolicyJson, [Text.UTF8Encoding]::new($false))
    $candidatePolicyCreated = $true
    & $kubectl.Source -n $namespace create -f $candidatePolicyManifestPath | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the isolated EKS candidate NetworkPolicy.' }

    $candidatePodManifest = [ordered]@{
        apiVersion = 'v1'
        kind = 'Pod'
        metadata = [ordered]@{
            name = $candidatePodName
            namespace = $namespace
            labels = $candidateLabels
        }
        spec = $candidatePodSpec
    }
    $candidatePodManifestPath = Join-Path ([IO.Path]::GetTempPath()) ("qshield-pqc-candidate-$([guid]::NewGuid().ToString('N')).json")
    $candidatePodJson = $candidatePodManifest | ConvertTo-Json -Depth 40
    [IO.File]::WriteAllText($candidatePodManifestPath, $candidatePodJson, [Text.UTF8Encoding]::new($false))
    $candidatePodCreated = $true
    & $kubectl.Source -n $namespace create -f $candidatePodManifestPath | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the isolated EKS candidate probe Pod.' }

    $oldPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $waitOutput = @(& $kubectl.Source -n $namespace wait --for=condition=Ready "pod/$candidatePodName" --timeout=120s 2>&1)
        $waitExitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $oldPreference
    }
    if ($waitExitCode -ne 0) {
        if ($waitOutput.Count -gt 0) { Write-Output ($waitOutput -join [Environment]::NewLine) }
        Write-QsCandidatePodDiagnostics $kubectl.Source $namespace $candidatePodName
        throw 'The isolated EKS candidate probe Pod did not become Ready.'
    }
    $candidatePodOutput = & $kubectl.Source -n $namespace get pod $candidatePodName -o json
    if ($LASTEXITCODE -ne 0) { throw 'Could not inspect the isolated EKS candidate probe Pod.' }
    $candidatePod = $candidatePodOutput | ConvertFrom-Json
    $candidateReady = @($candidatePod.status.conditions | Where-Object { $_.type -ceq 'Ready' -and $_.status -ceq 'True' })
    $candidateStatuses = @($candidatePod.status.containerStatuses | Where-Object { $_.name -ceq 'nginx' -and $_.ready })
    $candidateImageIdMatch = if ($candidateStatuses.Count -eq 1) {
        [regex]::Match([string]$candidateStatuses[0].imageID, '(?:@)?(sha256:[0-9a-f]{64})\z')
    } else { $null }
    if ($candidatePod.status.phase -cne 'Running' -or $candidateReady.Count -ne 1 -or
        $candidateStatuses.Count -ne 1 -or !$candidateImageIdMatch.Success -or
        $candidateImageIdMatch.Groups[1].Value -cne $candidateDigest) {
        throw 'Candidate probe Pod is not Ready on the exact pqc-nginx digest from the publisher report.'
    }
    $probePodName = [string]$candidatePod.metadata.name
    $probePodUid = [string]$candidatePod.metadata.uid
    $digestMatch = [regex]::Match($candidateImageRef, '@(sha256:[0-9a-f]{64})\z')
    $probeTarget = "pod/$candidatePodName"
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

$stdoutPath = [IO.Path]::GetTempFileName()
$stderrPath = [IO.Path]::GetTempFileName()
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    try { $listener.Start(); $localPort = [int]$listener.LocalEndpoint.Port } finally { $listener.Stop() }
    $portForward = Start-Process -PassThru -WindowStyle Hidden -FilePath $kubectl.Source `
        -ArgumentList @('-n', $namespace, 'port-forward', '--address', '127.0.0.1', $probeTarget, "${localPort}:8443") `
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
    $probeScope = if ($candidateRelease) { 'aws_eks_candidate_image_probe' } else { 'aws_eks_runtime_operator_probe' }
    $probeTargetKind = if ($candidateRelease) { 'isolated_candidate_pod' } else { 'public_service' }
    $probe = [ordered]@{
        schema = 'quantumshield.pqc-eks-runtime-evidence.v1'
        scope = $probeScope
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
        pod_name = $probePodName
        pod_uid = $probePodUid
        gateway_image_digest = $digestMatch.Groups[1].Value
        service = $serviceName
        probe_target = $probeTargetKind
        handshake = $handshake
        observed_at_utc = [DateTimeOffset]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
    if ($probe.source_commit -notmatch '^[0-9a-f]{40}$') { throw 'Could not bind probe to the current GitOps commit.' }
    $probeJson = $probe | ConvertTo-Json -Depth 12
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes($probeJson + [Environment]::NewLine)
    $stream = [IO.File]::Open($reportFullPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
    $probeTargetLabel = if ($candidateRelease) { 'isolated candidate Pod' } else { 'public EKS gateway' }
    Write-Output "PASS: $probeTargetLabel image $($digestMatch.Groups[1].Value) verified X25519MLKEM768 and rejected X25519-only."
    Write-Output "PQC runtime evidence: $reportFullPath"
} finally {
    $env:PATH = $oldPath
    if ($portForward) {
        $portForward.Refresh()
        if (!$portForward.HasExited) { Stop-Process -Id $portForward.Id -Force -ErrorAction SilentlyContinue }
    }
    if ($candidatePodCreated) {
        $oldPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            & $kubectl.Source -n $namespace delete pod $candidatePodName --ignore-not-found=true --wait=true --timeout=120s | Out-Null
            $candidateCleanupExit = $LASTEXITCODE
        } catch {
            $candidateCleanupExit = 1
        } finally {
            $ErrorActionPreference = $oldPreference
        }
        if ($candidateCleanupExit -ne 0) {
            $candidateCleanupFailed = $true
            $candidatePodCleanupFailed = $true
        }
    }
    if ($candidatePolicyCreated -and !$candidatePodCleanupFailed) {
        $oldPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            & $kubectl.Source -n $namespace delete networkpolicy $candidatePolicyName --ignore-not-found=true --wait=true --timeout=120s | Out-Null
            $candidatePolicyCleanupExit = $LASTEXITCODE
        } catch {
            $candidatePolicyCleanupExit = 1
        } finally {
            $ErrorActionPreference = $oldPreference
        }
        if ($candidatePolicyCleanupExit -ne 0) { $candidateCleanupFailed = $true }
    }
    if ($candidatePodManifestPath) {
        Remove-Item -LiteralPath $candidatePodManifestPath -Force -ErrorAction SilentlyContinue
    }
    if ($candidatePolicyManifestPath) {
        Remove-Item -LiteralPath $candidatePolicyManifestPath -Force -ErrorAction SilentlyContinue
    }
    $temporaryPaths = @($certificatePath, $stdoutPath, $stderrPath) | Where-Object { $_ }
    if ($temporaryPaths.Count -gt 0) {
        Remove-Item -LiteralPath $temporaryPaths -Force -ErrorAction SilentlyContinue
    }
    if ($candidateCleanupFailed) {
        Remove-Item -LiteralPath $reportFullPath -Force -ErrorAction SilentlyContinue
        throw 'Could not remove all temporary candidate probe resources; evidence was discarded. Any Pod that remains is still covered by the deny-all NetworkPolicy.'
    }
}
