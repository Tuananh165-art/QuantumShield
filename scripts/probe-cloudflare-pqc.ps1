[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory)][string] $Context,
    [Parameter(Mandatory)][string] $ReportPath
)

$ErrorActionPreference = 'Stop'
$namespace = 'boutique'
$deploymentName = 'cloudflared'
$metricsPort = 2000
$script:Kubectl = Get-Command kubectl -ErrorAction Stop

function Invoke-QsKubectlJson([string[]] $Arguments) {
    $oldPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = @(& $script:Kubectl.Source @("--context=$Context") @Arguments 2>&1)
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

function Get-QsCloudflareSnapshot {
    $cluster = Invoke-QsKubectlJson @('get', 'namespace', 'kube-system', '-o', 'json')
    $deployment = Invoke-QsKubectlJson @('get', 'deployment', $deploymentName, '-n', $namespace, '-o', 'json')
    if (!$cluster.metadata.uid -or $deployment.spec.replicas -ne 1 -or
        $deployment.status.readyReplicas -ne 1 -or $deployment.status.updatedReplicas -ne 1 -or
        $deployment.status.availableReplicas -ne 1 -or
        $deployment.status.observedGeneration -lt $deployment.metadata.generation -or
        $deployment.spec.selector.matchLabels.app -cne $deploymentName) {
        throw 'Cloudflare Deployment is not a single, fully observed Ready replica.'
    }
    $desired = @($deployment.spec.template.spec.containers | Where-Object { $_.name -ceq 'cloudflared' })
    if ($desired.Count -ne 1 -or
        @($desired[0].command | Where-Object { $_ -ceq '--post-quantum' }).Count -ne 1 -or
        @($desired[0].command | Where-Object { $_ -ceq '--protocol' }).Count -ne 1) {
        throw 'Cloudflare Deployment must require post-quantum mode and pin its transport.'
    }
    $manifestPath = Join-Path $PSScriptRoot '..\kustomize\components\cloudflared\cloudflared.yaml'
    $manifestText = Get-Content -LiteralPath $manifestPath -Raw
    $imagePin = [regex]::Match($manifestText, '(?m)^\s+image:\s+(?<image>cloudflare/cloudflared:[^\s@]+@(?<digest>sha256:[0-9a-f]{64}))\s*$')
    if (!$imagePin.Success -or $desired[0].image -cne $imagePin.Groups['image'].Value) {
        throw 'Cloudflare Deployment image differs from the reviewed digest-pinned workload manifest.'
    }
    $protocolIndex = [array]::IndexOf([string[]]$desired[0].command, '--protocol')
    if ($protocolIndex -lt 0 -or $protocolIndex + 1 -ge $desired[0].command.Count -or
        $desired[0].command[$protocolIndex + 1] -cne 'quic') {
        throw 'Cloudflare Deployment must use QUIC with strict post-quantum mode.'
    }
    $pods = Invoke-QsKubectlJson @('get', 'pods', '-n', $namespace, '-l', 'app=cloudflared', '-o', 'json')
    $items = @($pods.items)
    if ($items.Count -ne 1) { throw 'Cloudflare selector must resolve to exactly one Pod.' }
    $pod = $items[0]
    $ready = @($pod.status.conditions | Where-Object { $_.type -ceq 'Ready' -and $_.status -ceq 'True' }).Count -eq 1
    if ($pod.status.phase -cne 'Running' -or !$ready -or $pod.metadata.deletionTimestamp -or
        !$pod.status.podIP -or $pod.metadata.labels.'quantumshield.io/network-state' -cne 'active' -or
        !$pod.metadata.labels.'pod-template-hash') {
        throw 'Cloudflare Pod is not Running, Ready, active, or stable.'
    }
    $podOwner = @($pod.metadata.ownerReferences | Where-Object { $_.controller -eq $true })
    if ($podOwner.Count -ne 1 -or $podOwner[0].kind -cne 'ReplicaSet') {
        throw 'Cloudflare Pod has no unique ReplicaSet controller.'
    }
    $replicaSet = Invoke-QsKubectlJson @('get', 'replicaset', $podOwner[0].name, '-n', $namespace, '-o', 'json')
    $rsOwner = @($replicaSet.metadata.ownerReferences | Where-Object {
        $_.controller -eq $true -and $_.kind -ceq 'Deployment'
    })
    $rsContainers = @($replicaSet.spec.template.spec.containers | Where-Object { $_.name -ceq 'cloudflared' })
    $podContainers = @($pod.spec.containers | Where-Object { $_.name -ceq 'cloudflared' })
    $desiredInvocation = [ordered]@{ command = @($desired[0].command); args = @($desired[0].args) }
    $replicaSetInvocation = if ($rsContainers.Count -eq 1) {
        [ordered]@{ command = @($rsContainers[0].command); args = @($rsContainers[0].args) }
    } else { $null }
    $podInvocation = if ($podContainers.Count -eq 1) {
        [ordered]@{ command = @($podContainers[0].command); args = @($podContainers[0].args) }
    } else { $null }
    if ($replicaSet.metadata.uid -cne $podOwner[0].uid -or $rsOwner.Count -ne 1 -or
        $rsOwner[0].uid -cne $deployment.metadata.uid -or $rsOwner[0].name -cne $deploymentName -or
        $replicaSet.metadata.labels.'pod-template-hash' -cne $pod.metadata.labels.'pod-template-hash' -or
        $rsContainers.Count -ne 1 -or $podContainers.Count -ne 1 -or
        $rsContainers[0].image -cne $desired[0].image -or $podContainers[0].image -cne $desired[0].image -or
        (Get-QsJsonSha256 $replicaSetInvocation) -cne (Get-QsJsonSha256 $desiredInvocation) -or
        (Get-QsJsonSha256 $podInvocation) -cne (Get-QsJsonSha256 $desiredInvocation)) {
        throw 'Cloudflare Pod and ReplicaSet do not match the current Deployment command and image.'
    }
    $status = @($pod.status.containerStatuses | Where-Object { $_.name -ceq 'cloudflared' })
    if ($status.Count -ne 1 -or !$status[0].ready) { throw 'Cloudflare container is not uniquely Ready.' }
    $imageMatch = [regex]::Match([string]$status[0].imageID, '(?:@)?(sha256:[0-9a-f]{64})\z')
    if (!$imageMatch.Success) { throw 'Kubernetes did not report a pinned Cloudflare runtime image digest.' }
    return [pscustomobject]@{
        context = $Context
        cluster_incarnation_uid = [string]$cluster.metadata.uid
        pod_name = [string]$pod.metadata.name
        pod_uid = [string]$pod.metadata.uid
        pod_ip = [string]$pod.status.podIP
        image_id = [string]$status[0].imageID
        image_digest = $imageMatch.Groups[1].Value
        image_reference_digest = $imagePin.Groups['digest'].Value
        deployment_uid = [string]$deployment.metadata.uid
        deployment_generation = [int]$deployment.metadata.generation
        deployment_template_sha256 = Get-QsJsonSha256 $deployment.spec.template
        replica_set_uid = [string]$replicaSet.metadata.uid
        pod_template_hash = [string]$pod.metadata.labels.'pod-template-hash'
        restart_count = [int]$status[0].restartCount
        command_sha256 = Get-QsJsonSha256 $podInvocation
    }
}

function Assert-QsStableSnapshot([object] $Initial, [object] $Final) {
    foreach ($field in @('context', 'cluster_incarnation_uid', 'pod_name', 'pod_uid', 'pod_ip',
                         'image_id', 'image_digest', 'image_reference_digest', 'deployment_uid', 'deployment_generation',
                         'deployment_template_sha256', 'replica_set_uid', 'pod_template_hash',
                         'restart_count', 'command_sha256')) {
        if ([string]$Initial.$field -cne [string]$Final.$field) {
            throw "Cloudflare identity changed during probe ($field)."
        }
    }
}

function Assert-QsEvidencePath([string] $RequestedPath) {
    $fullPath = [IO.Path]::GetFullPath($RequestedPath)
    $repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
    if ($fullPath.StartsWith($repoRoot.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Cloudflare runtime evidence must be written outside the source repository.'
    }
    if (Test-Path -LiteralPath $fullPath) { throw 'Refusing to overwrite Cloudflare runtime evidence.' }
    $parent = [IO.Path]::GetDirectoryName($fullPath)
    if (!(Test-Path -LiteralPath $parent -PathType Container)) { throw 'Evidence parent directory must already exist.' }
    $cursor = Get-Item -LiteralPath $parent -Force
    while ($cursor) {
        if (($cursor.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'Evidence path cannot traverse a junction or symbolic link.'
        }
        $ancestor = [IO.Directory]::GetParent($cursor.FullName)
        $cursor = if ($ancestor) { Get-Item -LiteralPath $ancestor.FullName -Force } else { $null }
    }
    return $fullPath
}

if ($Context -cnotin @('kind-quantumshield', 'docker-desktop', 'k3d-quantumshield', 'k3s-local', 'minikube')) {
    throw 'Cloudflare probe requires an explicit allowlisted local Kubernetes context.'
}
& (Join-Path $PSScriptRoot 'check-local-context.ps1') -Context $Context | Out-Null
$ReportPath = Assert-QsEvidencePath $ReportPath
$initial = Get-QsCloudflareSnapshot
$localPort = Get-Random -Minimum 20000 -Maximum 40000
$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $localPort)
try { $listener.Start() } finally { $listener.Stop() }
$stdoutPath = [IO.Path]::GetTempFileName()
$stderrPath = [IO.Path]::GetTempFileName()
$forward = $null
try {
    $forward = Start-Process -PassThru -WindowStyle Hidden -FilePath $script:Kubectl.Source `
        -ArgumentList @("--context=$Context", '-n', $namespace, 'port-forward', '--address', '127.0.0.1',
                        "pod/$($initial.pod_name)", "${localPort}:$metricsPort") `
        -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath
    $deadline = [DateTimeOffset]::UtcNow.AddSeconds(30)
    $expectedForward = "(?m)^Forwarding from 127\.0\.0\.1:$localPort -> $metricsPort\r?$"
    $ready = $false
    do {
        $forward.Refresh()
        if ($forward.HasExited) { throw 'kubectl port-forward exited before the Cloudflare readiness probe.' }
        $output = (Get-Content -LiteralPath $stdoutPath, $stderrPath -Raw -ErrorAction SilentlyContinue) -join "`n"
        if ($output -cmatch $expectedForward) {
            try {
                $response = Invoke-WebRequest -Uri "http://127.0.0.1:$localPort/ready" -TimeoutSec 2 -UseBasicParsing
                if ([int]$response.StatusCode -eq 200) { $ready = $true; break }
            } catch { }
        }
        Start-Sleep -Milliseconds 250
    } while ([DateTimeOffset]::UtcNow -lt $deadline)
    if (!$ready) { throw 'Cloudflare /ready did not return HTTP 200 while strict PQ QUIC was configured.' }
    $forward.Refresh()
    $output = (Get-Content -LiteralPath $stdoutPath, $stderrPath -Raw -ErrorAction SilentlyContinue) -join "`n"
    if ($forward.HasExited -or $output -cnotmatch $expectedForward) {
        throw 'kubectl port-forward identity was lost during the Cloudflare probe.'
    }
    $final = Get-QsCloudflareSnapshot
    Assert-QsStableSnapshot $initial $final
    $report = [ordered]@{
        schema = 'quantumshield.cloudflare-pqc-deployment-evidence.v1'
        scope = 'local_deployment_operator_attestation'
        status = 'PASS'
        source = 'local_kubernetes_operator_probe'
        context = $Context
        cluster_incarnation_uid = $final.cluster_incarnation_uid
        namespace = $namespace
        deployment = $deploymentName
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
        image_reference_digest = $final.image_reference_digest
        command_sha256 = $final.command_sha256
        ready_http_status = 200
        strict_post_quantum = $true
        transport = 'quic'
        runtime_deployment_verified = $true
        operator_attestation = $true
        probe_script_sha256 = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant()
        workload_manifest_sha256 = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
        observed_at_utc = [DateTimeOffset]::UtcNow.ToString('o')
    }
    $json = $report | ConvertTo-Json -Depth 12
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes($json + [Environment]::NewLine)
    $stream = [IO.File]::Open($ReportPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
    Write-Output "Cloudflare PQC runtime evidence report: $ReportPath"
} finally {
    if ($forward) {
        $forward.Refresh()
        if (!$forward.HasExited) { Stop-Process -Id $forward.Id -Force -ErrorAction SilentlyContinue }
    }
    Remove-Item -LiteralPath $stdoutPath, $stderrPath -Force -ErrorAction SilentlyContinue
}
