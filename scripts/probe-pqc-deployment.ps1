[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory)][string] $Context,
    [Parameter(Mandatory)][string] $CaFile,
    [Parameter(Mandatory)][string] $ReportPath,
    [string] $DockerImage = 'quantumshield/pqc-nginx:local-v1'
)

$ErrorActionPreference = 'Stop'
$namespace = 'pqc-edge'
$deploymentName = 'qshield-pqc-nginx'
$serviceName = 'qshield-pqc-nginx'
$localPort = 8443
$script:Kubectl = Get-Command kubectl -ErrorAction Stop

function Invoke-QsKubectlJson([string[]] $Arguments) {
    $fullArguments = @("--context=$Context") + $Arguments
    $oldPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = @(& $script:Kubectl.Source @fullArguments 2>&1)
        $exitCode = $LASTEXITCODE
    } finally { $ErrorActionPreference = $oldPreference }
    if ($exitCode -ne 0) { throw "Read-only kubectl query failed (exit $exitCode)." }
    try { return (($output -join "`n") | ConvertFrom-Json) }
    catch { throw 'Read-only kubectl query returned invalid JSON.' }
}

function Get-QsJsonSha256([object] $Value) {
    $json = $Value | ConvertTo-Json -Depth 64 -Compress
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes($json)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Get-QsGatewaySnapshot {
    $clusterNamespace = Invoke-QsKubectlJson @('get', 'namespace', 'kube-system', '-o', 'json')
    if (!$clusterNamespace.metadata.uid) { throw 'Cluster incarnation UID is missing.' }
    $deployment = Invoke-QsKubectlJson @('get', 'deployment', $deploymentName, '-n', $namespace, '-o', 'json')
    if ($deployment.spec.replicas -ne 1 -or $deployment.status.readyReplicas -ne 1 -or
        $deployment.status.updatedReplicas -ne 1 -or $deployment.status.availableReplicas -ne 1 -or
        $deployment.status.observedGeneration -lt $deployment.metadata.generation -or
        $deployment.spec.selector.matchLabels.app -cne $deploymentName) {
        throw 'PQC gateway Deployment is not a single, fully observed Ready replica.'
    }

    $pods = Invoke-QsKubectlJson @('get', 'pods', '-n', $namespace, '-l', "app=$deploymentName", '-o', 'json')
    $podItems = @($pods.items)
    if ($podItems.Count -ne 1) { throw 'PQC gateway selector must resolve to exactly one Pod.' }
    $pod = $podItems[0]
    $ready = @($pod.status.conditions | Where-Object { $_.type -ceq 'Ready' -and $_.status -ceq 'True' }).Count -eq 1
    if ($pod.status.phase -cne 'Running' -or !$ready -or $pod.metadata.deletionTimestamp -or
        !$pod.status.podIP -or $pod.metadata.labels.app -cne $deploymentName -or
        !$pod.metadata.labels.'pod-template-hash') {
        throw 'PQC gateway Pod is not Running, Ready, or stable.'
    }
    $controller = @($pod.metadata.ownerReferences | Where-Object { $_.controller -eq $true })
    if ($controller.Count -ne 1 -or $controller[0].kind -cne 'ReplicaSet') {
        throw 'PQC gateway Pod has no unique ReplicaSet controller.'
    }
    $replicaSet = Invoke-QsKubectlJson @('get', 'replicaset', $controller[0].name, '-n', $namespace, '-o', 'json')
    $replicaSetDeployment = @($replicaSet.metadata.ownerReferences | Where-Object {
        $_.controller -eq $true -and $_.kind -ceq 'Deployment'
    })
    if ($replicaSet.metadata.uid -cne $controller[0].uid -or $replicaSetDeployment.Count -ne 1 -or
        $replicaSetDeployment[0].uid -cne $deployment.metadata.uid -or
        $replicaSetDeployment[0].name -cne $deploymentName -or
        $replicaSet.metadata.labels.'pod-template-hash' -cne $pod.metadata.labels.'pod-template-hash') {
        throw 'PQC gateway Pod is not owned by the selected Deployment.'
    }
    $desiredContainers = @($deployment.spec.template.spec.containers | Where-Object { $_.name -ceq 'nginx' })
    $replicaSetContainers = @($replicaSet.spec.template.spec.containers | Where-Object { $_.name -ceq 'nginx' })
    $podContainers = @($pod.spec.containers | Where-Object { $_.name -ceq 'nginx' })
    if ($desiredContainers.Count -ne 1 -or $replicaSetContainers.Count -ne 1 -or
        $podContainers.Count -ne 1 -or
        $replicaSetContainers[0].image -cne $desiredContainers[0].image -or
        $podContainers[0].image -cne $desiredContainers[0].image) {
        throw 'PQC gateway Pod and ReplicaSet do not use the current Deployment container image.'
    }
    $container = @($pod.status.containerStatuses | Where-Object { $_.name -ceq 'nginx' })
    if ($container.Count -ne 1 -or !$container[0].ready) {
        throw 'PQC gateway nginx container is not uniquely Ready.'
    }
    $imageMatch = [regex]::Match([string]$container[0].imageID, '(?:@)?(sha256:[0-9a-f]{64})\z')
    if (!$imageMatch.Success) { throw 'Kubernetes did not report a pinned runtime image digest for the gateway.' }

    $service = Invoke-QsKubectlJson @('get', 'service', $serviceName, '-n', $namespace, '-o', 'json')
    if ($service.spec.type -cne 'ClusterIP' -or !$service.metadata.uid -or !$service.spec.clusterIP -or
        @($service.spec.selector.PSObject.Properties).Count -ne 1 -or
        $service.spec.selector.app -cne $deploymentName -or
        @($service.spec.ports | Where-Object { $_.port -eq 8443 -and $_.targetPort -ceq 'https' }).Count -ne 1) {
        throw 'PQC gateway Service selector or TLS port differs from the expected contract.'
    }

    $slices = Invoke-QsKubectlJson @(
        'get', 'endpointslices.discovery.k8s.io', '-n', $namespace,
        '-l', "kubernetes.io/service-name=$serviceName", '-o', 'json'
    )
    $endpointRecords = @($slices.items | ForEach-Object {
        $slice = $_
        foreach ($endpoint in @($slice.endpoints)) {
            [pscustomobject]@{ slice_uid = [string]$slice.metadata.uid; endpoint = $endpoint }
        }
    })
    if ($endpointRecords.Count -ne 1 -or !$endpointRecords[0].slice_uid -or
        $endpointRecords[0].endpoint.targetRef.uid -cne $pod.metadata.uid -or
        $endpointRecords[0].endpoint.conditions.ready -ne $true -or
        @($endpointRecords[0].endpoint.addresses).Count -ne 1 -or
        @($endpointRecords[0].endpoint.addresses)[0] -cne $pod.status.podIP) {
        throw 'PQC gateway Service endpoint does not resolve exclusively to the selected Ready Pod.'
    }
    $deploymentTemplateSha256 = Get-QsJsonSha256 $deployment.spec.template

    return [pscustomobject]@{
        context = $Context
        cluster_incarnation_uid = [string]$clusterNamespace.metadata.uid
        namespace = $namespace
        pod_name = [string]$pod.metadata.name
        pod_uid = [string]$pod.metadata.uid
        pod_ip = [string]$pod.status.podIP
        image_id = [string]$container[0].imageID
        image_digest = $imageMatch.Groups[1].Value
        deployment_uid = [string]$deployment.metadata.uid
        deployment_generation = [int]$deployment.metadata.generation
        deployment_template_sha256 = $deploymentTemplateSha256
        replica_set_uid = [string]$replicaSet.metadata.uid
        pod_template_hash = [string]$pod.metadata.labels.'pod-template-hash'
        service_name = $serviceName
        service_uid = [string]$service.metadata.uid
        service_cluster_ip = [string]$service.spec.clusterIP
        endpoint_slice_uid = $endpointRecords[0].slice_uid
        endpoint_pod_uid = [string]$endpointRecords[0].endpoint.targetRef.uid
        restart_count = [int]$container[0].restartCount
    }
}

function Assert-QsStableGatewaySnapshot([object] $Initial, [object] $Final) {
    foreach ($field in @('context', 'cluster_incarnation_uid', 'namespace', 'pod_name', 'pod_uid', 'pod_ip', 'image_id',
                         'image_digest', 'deployment_uid', 'deployment_generation',
                         'deployment_template_sha256', 'replica_set_uid', 'pod_template_hash',
                         'service_name', 'service_uid',
                         'service_cluster_ip', 'endpoint_slice_uid', 'endpoint_pod_uid', 'restart_count')) {
        if ([string]$Initial.$field -cne [string]$Final.$field) {
            throw "PQC gateway identity changed during probe ($field)."
        }
    }
}

function Assert-QsEvidencePath([string] $RequestedPath) {
    $fullPath = [IO.Path]::GetFullPath($RequestedPath)
    $repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
    $repoPrefix = $repoRoot.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    if ($fullPath.StartsWith($repoPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'PQC runtime evidence must be written outside the source repository.'
    }
    if (Test-Path -LiteralPath $fullPath) { throw 'Refusing to overwrite PQC runtime evidence.' }
    $parent = [IO.Path]::GetDirectoryName($fullPath)
    if (!(Test-Path -LiteralPath $parent -PathType Container)) {
        throw 'PQC runtime evidence parent directory must already exist.'
    }
    $cursor = Get-Item -LiteralPath $parent -Force
    while ($cursor) {
        if (($cursor.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'PQC runtime evidence path cannot traverse a junction or symbolic link.'
        }
        $ancestor = [IO.Directory]::GetParent($cursor.FullName)
        $cursor = if ($ancestor) { Get-Item -LiteralPath $ancestor.FullName -Force } else { $null }
    }
    return $fullPath
}

function Write-QsReportAtomically([string] $Path, [object] $Report) {
    $temporaryPath = "$Path.tmp-$([guid]::NewGuid().ToString('N'))"
    try {
        $json = $Report | ConvertTo-Json -Depth 12
        $bytes = [Text.UTF8Encoding]::new($false).GetBytes($json + [Environment]::NewLine)
        $stream = [IO.File]::Open($temporaryPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
        [IO.File]::Move($temporaryPath, $Path)
    } finally {
        if (Test-Path -LiteralPath $temporaryPath) { Remove-Item -LiteralPath $temporaryPath -Force }
    }
}

if ($Context -cnotin @('kind-quantumshield', 'docker-desktop', 'k3d-quantumshield', 'k3s-local', 'minikube')) {
    throw 'PQC deployment probe requires an explicit allowlisted local Kubernetes context.'
}
if (!(Test-Path -LiteralPath $CaFile -PathType Leaf)) { throw 'A local CA certificate file is required.' }
$CaFile = (Resolve-Path -LiteralPath $CaFile).Path
$ReportPath = Assert-QsEvidencePath $ReportPath
& (Join-Path $PSScriptRoot 'check-local-context.ps1') -Context $Context | Out-Null

$portForward = $null
$stdoutPath = [IO.Path]::GetTempFileName()
$stderrPath = [IO.Path]::GetTempFileName()
try {
    $initial = Get-QsGatewaySnapshot
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $localPort)
    try { $listener.Start() } finally { $listener.Stop() }

    $portForward = Start-Process -PassThru -WindowStyle Hidden -FilePath $script:Kubectl.Source `
        -ArgumentList @("--context=$Context", '-n', $namespace, 'port-forward', '--address', '127.0.0.1',
                        "svc/$serviceName", "${localPort}:8443") `
        -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath
    $deadline = [DateTimeOffset]::UtcNow.AddSeconds(30)
    $forwardReady = $false
    do {
        $portForward.Refresh()
        if ($portForward.HasExited) { throw 'kubectl port-forward exited before the PQC probe.' }
        $forwardOutput = (Get-Content -LiteralPath $stdoutPath, $stderrPath -Raw -ErrorAction SilentlyContinue) -join "`n"
        $expectedForward = "(?m)^Forwarding from 127\.0\.0\.1:$localPort -> 8443\r?$"
        $client = [Net.Sockets.TcpClient]::new()
        $tcpConnected = $false
        try {
            $connect = $client.ConnectAsync('127.0.0.1', $localPort)
            $tcpConnected = $connect.Wait(250) -and !$connect.IsFaulted
        } catch { }
        finally { $client.Dispose() }
        if ($tcpConnected -and $forwardOutput -cmatch $expectedForward) {
            $portForward.Refresh()
            if ($portForward.HasExited) { throw 'kubectl port-forward exited while the PQC probe was becoming ready.' }
            $forwardReady = $true
            break
        }
        Start-Sleep -Milliseconds 100
    } while ([DateTimeOffset]::UtcNow -lt $deadline)
    if (!$forwardReady) { throw 'kubectl did not confirm the expected loopback port-forward before the PQC probe.' }

    $handshake = & (Join-Path $PSScriptRoot 'probe-pqc-handshake.ps1') `
        -Server 127.0.0.1 -Port $localPort -CaFile $CaFile -DockerImage $DockerImage -ReturnEvidence
    $portForward.Refresh()
    $forwardOutput = (Get-Content -LiteralPath $stdoutPath, $stderrPath -Raw -ErrorAction SilentlyContinue) -join "`n"
    if ($portForward.HasExited -or $forwardOutput -cnotmatch $expectedForward) {
        throw 'kubectl port-forward identity was lost during the PQC handshake probe.'
    }
    if ($handshake.schema -cne 'quantumshield.pqc-handshake-evidence.v2' -or
        $handshake.scope -cne 'loopback_handshake_unbound' -or
        !$handshake.certificate_chain_verified -or !$handshake.classical_only_rejected) {
        throw 'Loopback PQC probe returned an invalid handshake receipt.'
    }

    $final = Get-QsGatewaySnapshot
    Assert-QsStableGatewaySnapshot $initial $final
    $probePath = Join-Path $PSScriptRoot 'probe-pqc-handshake.ps1'
    $manifestPath = Join-Path $PSScriptRoot '..\kustomize\components\pqc-nginx\workload.yaml'
    $report = [ordered]@{
        schema = 'quantumshield.pqc-deployment-evidence.v2'
        scope = 'local_deployment_operator_attestation'
        status = 'PASS'
        source = 'local_kubernetes_operator_probe'
        context = $Context
        cluster_incarnation_uid = $final.cluster_incarnation_uid
        namespace = $namespace
        deployment = $deploymentName
        service = $serviceName
        pod_name = $final.pod_name
        pod_uid = $final.pod_uid
        pod_ip = $final.pod_ip
        deployment_uid = $final.deployment_uid
        deployment_generation = $final.deployment_generation
        deployment_template_sha256 = $final.deployment_template_sha256
        replica_set_uid = $final.replica_set_uid
        pod_template_hash = $final.pod_template_hash
        image_id = $final.image_id
        image_digest = $final.image_digest
        service_uid = $final.service_uid
        service_cluster_ip = $final.service_cluster_ip
        endpoint_slice_uid = $final.endpoint_slice_uid
        endpoint_pod_uid = $final.endpoint_pod_uid
        runtime_deployment_verified = $true
        operator_attestation = $true
        handshake = $handshake
        tls_client_image_id = $handshake.client_image_id
        probe_script_sha256 = (Get-FileHash -LiteralPath $probePath -Algorithm SHA256).Hash.ToLowerInvariant()
        deployment_wrapper_sha256 = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant()
        workload_manifest_sha256 = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
        observed_at_utc = [DateTimeOffset]::UtcNow.ToString('o')
    }
    Write-QsReportAtomically $ReportPath $report
    Write-Output "PQC runtime evidence report: $ReportPath"
} finally {
    if ($portForward) {
        $portForward.Refresh()
        if (!$portForward.HasExited) { Stop-Process -Id $portForward.Id -Force -ErrorAction SilentlyContinue }
    }
    Remove-Item -LiteralPath $stdoutPath, $stderrPath -Force -ErrorAction SilentlyContinue
}
