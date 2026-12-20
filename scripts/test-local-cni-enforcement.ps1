[CmdletBinding(PositionalBinding = $false, DefaultParameterSetName = 'SelfTest')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Live')][string] $Context,
    [Parameter(Mandatory, ParameterSetName = 'Live')][string] $ReportPath,
    [Parameter(Mandatory, ParameterSetName = 'SelfTest')][switch] $SelfTest
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$suffix = [guid]::NewGuid().ToString('N')
$namespace = "qshield-cni-smoke-$suffix"
$manifest = Join-Path $root 'kustomize/security/cni-packet-smoke.yaml'
$controlManifest = Join-Path $root 'kustomize/security/cni-quarantined-target-control.yaml'
$script:probeResults = [System.Collections.Generic.List[object]]::new()
$script:probePodEvidence = @{}
$script:finalPodEvidence = @{}

function Assert-QsReportPath([string] $Path) {
    $fullPath = [IO.Path]::GetFullPath($Path)
    $repoPrefix = $root.TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    if ([string]::Equals($fullPath, $root, [StringComparison]::OrdinalIgnoreCase) -or
        $fullPath.StartsWith($repoPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'CNI evidence report must be outside the source repository.'
    }
    if (Test-Path -LiteralPath $fullPath) { throw "Refusing to overwrite CNI evidence report: $fullPath" }
    $parent = [IO.Path]::GetDirectoryName($fullPath)
    if (!(Test-Path -LiteralPath $parent -PathType Container)) { throw "CNI evidence report parent must already exist: $parent" }
    $current = Get-Item -LiteralPath $parent -Force -ErrorAction Stop
    while ($current) {
        if (($current.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "CNI evidence report path cannot traverse a junction or symbolic link: $($current.FullName)"
        }
        $ancestor = [IO.Directory]::GetParent($current.FullName)
        $current = if ($ancestor) { Get-Item -LiteralPath $ancestor.FullName -Force } else { $null }
    }
    return $fullPath
}

function Write-QsReportAtomically([string] $Path, [object] $Report) {
    $temporaryPath = "$Path.tmp-$([guid]::NewGuid().ToString('N'))"
    try {
        $json = $Report | ConvertTo-Json -Depth 12
        $bytes = [Text.UTF8Encoding]::new($false).GetBytes($json + [Environment]::NewLine)
        $stream = [IO.File]::Open($temporaryPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
        [IO.File]::Move($temporaryPath, $Path)
    } finally {
        if (Test-Path -LiteralPath $temporaryPath) { Remove-Item -LiteralPath $temporaryPath -Force }
    }
}

function Invoke-QsKubectl([string[]] $Arguments) {
    $stderrPath = [IO.Path]::GetTempFileName()
    try {
        $output = @(& kubectl "--context=$Context" @Arguments 2> $stderrPath)
        $exitCode = $LASTEXITCODE
        $stderr = @(Get-Content -LiteralPath $stderrPath -ErrorAction SilentlyContinue)
        if ($exitCode -ne 0) {
            throw "kubectl failed ($($Arguments -join ' ')): $(($stderr + $output) -join ' ')"
        }
        if ($stderr.Count) { Write-Warning ($stderr -join ' ') }
        return $output
    } finally {
        Remove-Item -LiteralPath $stderrPath -Force -ErrorAction SilentlyContinue
    }
}

function Remove-QsNamespace([string] $Name, [string] $Uid) {
    $stdoutPath = [IO.Path]::GetTempFileName()
    $stderrPath = [IO.Path]::GetTempFileName()
    $proxyProcess = $null
    try {
        $kubectlPath = (Get-Command kubectl).Source
        $acceptPath = "^/api/v1/namespaces/$([regex]::Escape($Name))$"
        $startOptions = @{
            FilePath = $kubectlPath
            ArgumentList = @("--context=$Context", 'proxy', '--address=127.0.0.1', '--port=0', "--accept-paths=$acceptPath")
            PassThru = $true
            RedirectStandardOutput = $stdoutPath
            RedirectStandardError = $stderrPath
        }
        if ($env:OS -eq 'Windows_NT') { $startOptions.WindowStyle = 'Hidden' }
        $proxyProcess = Start-Process @startOptions
        $deadline = [DateTime]::UtcNow.AddSeconds(10)
        $proxyUri = $null
        do {
            if ($proxyProcess.HasExited) { throw 'kubectl proxy exited before namespace cleanup.' }
            $proxyOutput = Get-Content -LiteralPath $stdoutPath -Raw
            if ($null -eq $proxyOutput) { $proxyOutput = '' }
            $match = [regex]::Match($proxyOutput, 'Starting to serve on 127\.0\.0\.1:(\d+)')
            if ($match.Success) { $proxyUri = "http://127.0.0.1:$($match.Groups[1].Value)" }
            else { Start-Sleep -Milliseconds 100 }
        } while (!$proxyUri -and [DateTime]::UtcNow -lt $deadline)
        if (!$proxyUri) { throw 'kubectl proxy did not report its loopback port.' }

        $options = @{
            apiVersion = 'v1'; kind = 'DeleteOptions'; propagationPolicy = 'Background'
            preconditions = @{ uid = $Uid }
        } | ConvertTo-Json -Compress
        $null = Invoke-RestMethod -Method Delete -Uri "$proxyUri/api/v1/namespaces/$Name" `
            -ContentType 'application/json' -Body $options -TimeoutSec 10 -MaximumRedirection 0

        $deadline = [DateTime]::UtcNow.AddMinutes(2)
        do {
            try {
                $current = Invoke-RestMethod -Method Get -Uri "$proxyUri/api/v1/namespaces/$Name" `
                    -TimeoutSec 10 -MaximumRedirection 0
                if ($current.metadata.uid -cne $Uid) {
                    throw "A replacement namespace $Name exists; it was preserved."
                }
                Start-Sleep -Seconds 1
            } catch {
                $statusCode = if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { 0 }
                if ($statusCode -eq 404) { return }
                throw
            }
        } while ([DateTime]::UtcNow -lt $deadline)
        throw "Timed out waiting for smoke namespace $Name to be removed."
    } finally {
        if ($proxyProcess -and !$proxyProcess.HasExited) {
            Stop-Process -Id $proxyProcess.Id -Force
            $proxyProcess.WaitForExit()
        }
        Remove-Item -LiteralPath $stdoutPath, $stderrPath -Force -ErrorAction SilentlyContinue
    }
}

function Invoke-QsTcpProbe([string] $FromPod, [string] $Container, [string] $Address) {
    $command = 'nc -z -w 3 "$1" "$2"; result=$?; printf QS_PROBE_EXIT=%s "$result"'
    $output = Invoke-QsKubectl @(
        'exec', '-n', $namespace, $FromPod, '-c', $Container, '--',
        '/bin/sh', '-c', $command, 'qshield-probe', $Address, '15005'
    )
    $match = [regex]::Match(($output -join "`n"), '(?m)^QS_PROBE_EXIT=(\d+)\r?$')
    if (!$match.Success -or [int]$match.Groups[1].Value -gt 255) {
        throw "TCP probe from $FromPod did not return a valid exit status."
    }
    return [int]$match.Groups[1].Value
}

function Assert-QsListener([string] $PodName, [string] $ContainerName, [bool] $WaitForReady = $true) {
    $command = 'if nc -z -w 1 127.0.0.1 15005; then printf %s QS_LISTENER_READY; else printf %s QS_LISTENER_ABSENT; fi'
    $deadline = [DateTime]::UtcNow.AddSeconds(15)
    do {
        $output = Invoke-QsKubectl @(
            'exec', '-n', $namespace, $PodName, '-c', $ContainerName, '--',
            '/bin/sh', '-c', $command
        )
        $status = ($output -join "`n").Trim()
        if ($status -ceq 'QS_LISTENER_READY') { return }
        if ($status -cne 'QS_LISTENER_ABSENT') { throw "$PodName listener check returned invalid status: $status" }
        if (!$WaitForReady) { throw "$PodName listener stopped accepting connections during the blocked-packet probe." }
        Start-Sleep -Milliseconds 100
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "$PodName listener did not become ready before the blocked-packet probe."
}

function Assert-QsBlocked(
    [string] $FromPod, [string] $Container, [string] $Address,
    [string] $ListenerPodName, [string] $ListenerContainer
) {
    Assert-QsListener $ListenerPodName $ListenerContainer $true
    $code = Invoke-QsTcpProbe $FromPod $Container $Address
    if ($code -eq 0) { throw "FAIL: TCP probe $FromPod -> $Address connected despite the expected NetworkPolicy block." }
    if ($code -ne 1) { throw "FAIL: TCP probe $FromPod -> $Address returned unexpected nc exit=$code." }
    Assert-QsListener $ListenerPodName $ListenerContainer $false
    $sourcePod = $script:probePodEvidence[$FromPod]
    $listenerEvidence = $script:probePodEvidence[$ListenerPodName]
    $script:probeResults.Add([pscustomobject]@{
        observedAtUtc = [DateTimeOffset]::UtcNow.ToString('o')
        source = [pscustomobject]@{ name = $FromPod; container = $Container; uid = $sourcePod.uid; podIP = $sourcePod.podIP }
        destination = [pscustomobject]@{
            address = $Address; port = 15005; listenerPodName = $ListenerPodName
            listenerPodUid = $listenerEvidence.uid; listenerPodIP = $listenerEvidence.podIP
        }
        expected = 'blocked'
        result = 'blocked'
        ncExitCode = $code
        listenerReadyBeforeAndAfter = $true
    })
    Write-Output "PASS: CNI blocked TCP from $FromPod to $Address."
}

function Assert-QsIpAddress([string] $Name, [string] $Address, [ValidateSet('Pod', 'Service')][string] $Network) {
    $parsed = $null
    if ([string]::IsNullOrWhiteSpace($Address) -or ![System.Net.IPAddress]::TryParse($Address, [ref]$parsed)) {
        throw "$Name did not provide a usable IPv4 address."
    }
    $octets = $parsed.GetAddressBytes()
    # Keep packet destinations inside the disposable kind cluster's configured CIDRs.
    $inClusterNetwork = $parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -and
        $octets[0] -eq 10 -and
        $(if ($Network -eq 'Pod') { $octets[1] -eq 244 } else { $octets[1] -ge 96 -and $octets[1] -le 111 })
    if (!$inClusterNetwork -or $parsed.ToString() -cne $Address) {
        throw "$Name address is outside the configured kind $Network network."
    }
}

function Assert-QsDistinctPods([object[]] $Pods) {
    if ($Pods.Count -ne 3) { throw 'CNI smoke requires exactly three probe Pods.' }
    $uids = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $addresses = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($pod in $Pods) {
        $candidateUid = [string]$pod.metadata.uid
        $parsedUid = [guid]::Empty
        if (![guid]::TryParse($candidateUid, [ref]$parsedUid) -or !$uids.Add($parsedUid.ToString('D'))) {
            throw 'CNI smoke Pods must have distinct, valid Kubernetes UIDs.'
        }
        $candidateAddress = [string]$pod.status.podIP
        $parsedAddress = $null
        if (![System.Net.IPAddress]::TryParse($candidateAddress, [ref]$parsedAddress) -or
            $parsedAddress.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork -or
            $parsedAddress.ToString() -cne $candidateAddress -or
            !$addresses.Add($candidateAddress)) {
            throw 'CNI smoke Pods must have distinct canonical IPv4 Pod addresses.'
        }
    }
}

function Test-QsPodSnapshotUnchanged {
    param(
        [Parameter(Mandatory)][object] $Current,
        [Parameter(Mandatory)][object] $Expected,
        [Parameter(Mandatory)][string] $App,
        [Parameter(Mandatory)][string] $NetworkState
    )
    $labels = $Current.metadata.labels
    $statuses = @($Current.status.containerStatuses)
    $containersUnchanged = Test-QsContainerStatusesUnchanged $statuses @($Expected.status.containerStatuses)
    if ($Expected.metadata.deletionTimestamp -or $current.metadata.deletionTimestamp -or
        !$Expected.spec.nodeName -or $Current.spec.nodeName -cne $Expected.spec.nodeName -or
        $Current.metadata.uid -cne $Expected.metadata.uid -or
        $Current.status.podIP -cne $Expected.status.podIP -or
        $labels.app -cne $App -or
        $labels.'quantumshield.io/network-state' -cne $NetworkState -or
        $Current.status.phase -cne 'Running' -or
        $statuses.Count -ne @($Current.spec.containers).Count -or
        $statuses.Count -eq 0 -or
        @($statuses | Where-Object { $_.ready -ne $true }).Count -gt 0 -or
        !$containersUnchanged) {
        return $false
    }
    return $true
}

function Assert-QsPodUnchanged {
    param(
        [Parameter(Mandatory)][string] $Name,
        [Parameter(Mandatory)][string] $App,
        [Parameter(Mandatory)][string] $NetworkState,
        [Parameter(Mandatory)][object] $Expected
    )
    $current = (Invoke-QsKubectl @('get', 'pod', $Name, '-n', $namespace, '-o', 'json') | Out-String) | ConvertFrom-Json
    if (!(Test-QsPodSnapshotUnchanged -Current $current -Expected $Expected -App $App -NetworkState $NetworkState)) {
        throw "CNI probe Pod $Name changed identity, address, readiness or container execution state during packet checks."
    }
    $script:finalPodEvidence[$Name] = ConvertTo-QsPodEvidence $current
}

function ConvertTo-QsPodEvidence([object] $Pod) {
    return [pscustomobject]@{
        name = [string]$Pod.metadata.name
        uid = [string]$Pod.metadata.uid
        podIP = [string]$Pod.status.podIP
        nodeName = [string]$Pod.spec.nodeName
        app = [string]$Pod.metadata.labels.app
        networkState = [string]$Pod.metadata.labels.'quantumshield.io/network-state'
        phase = [string]$Pod.status.phase
        deletionTimestamp = $Pod.metadata.deletionTimestamp
        containers = @($Pod.status.containerStatuses | ForEach-Object {
            [pscustomobject]@{
                name = [string]$_.name
                ready = [bool]$_.ready
                containerID = [string]$_.containerID
                restartCount = [int]$_.restartCount
                startedAt = [string]$_.state.running.startedAt
            }
        })
    }
}

function Test-QsContainerStatusesUnchanged {
    param([object[]] $Current, [object[]] $Expected)
    if ($Current.Count -eq 0 -or $Current.Count -ne $Expected.Count) { return $false }
    foreach ($expectedStatus in $Expected) {
        $matching = @($Current | Where-Object { $_.name -ceq $expectedStatus.name })
        if ($matching.Count -ne 1) { return $false }
        $currentStatus = $matching[0]
        if ($currentStatus.ready -ne $true -or
            $currentStatus.restartCount -ne $expectedStatus.restartCount -or
            !$currentStatus.containerID -or $currentStatus.containerID -cne $expectedStatus.containerID -or
            !$currentStatus.state.running.startedAt -or
            $currentStatus.state.running.startedAt -cne $expectedStatus.state.running.startedAt) {
            return $false
        }
    }
    return $true
}

function Assert-QsServiceEndpoint([object[]] $Endpoints, [string] $ExpectedUid, [string] $ExpectedIp) {
    if ($Endpoints.Count -ne 1) { throw 'Service EndpointSlice must contain exactly one endpoint.' }
    $endpoint = $Endpoints[0]
    $addresses = @($endpoint.addresses)
    if ($endpoint.targetRef.kind -cne 'Pod' -or
        $endpoint.targetRef.uid -cne $ExpectedUid -or
        $addresses.Count -ne 1 -or
        $addresses[0] -cne $ExpectedIp -or
        $endpoint.conditions.ready -ne $true) {
        throw 'Service EndpointSlice must identify the ready sibling Pod at its current Pod IP.'
    }
}

if ($SelfTest) {
    Assert-QsIpAddress 'self-test Pod address' '10.244.0.1' Pod
    Assert-QsIpAddress 'self-test Service address' '10.96.0.1' Service
    foreach ($address in @('', 'not-an-ip', '0.0.0.0', '127.0.0.1', '192.0.2.1', '8.8.8.8', '10.96.0.1')) {
        $rejected = $false
        try { Assert-QsIpAddress 'self-test Pod address' $address Pod } catch { $rejected = $true }
        if (!$rejected) { throw "CNI probe accepted unusable IP address '$address'." }
    }
    foreach ($address in @('10.244.0.1', '172.16.0.1')) {
        $rejected = $false
        try { Assert-QsIpAddress 'self-test Service address' $address Service } catch { $rejected = $true }
        if (!$rejected) { throw "CNI probe accepted Service address outside the configured CIDR '$address'." }
    }
    $endpoint = [pscustomobject]@{
        targetRef = [pscustomobject]@{ kind = 'Pod'; uid = 'sibling-uid' }
        addresses = @('10.0.0.2')
        conditions = [pscustomobject]@{ ready = $true }
    }
    Assert-QsServiceEndpoint @($endpoint) 'sibling-uid' '10.0.0.2'
    foreach ($invalidEndpoint in @(
        [pscustomobject]@{ targetRef = [pscustomobject]@{ kind = 'Pod'; uid = 'other-uid' }; addresses = @('10.0.0.2'); conditions = [pscustomobject]@{ ready = $true } },
        [pscustomobject]@{ targetRef = [pscustomobject]@{ kind = 'Pod'; uid = 'sibling-uid' }; addresses = @('10.0.0.3'); conditions = [pscustomobject]@{ ready = $true } },
        [pscustomobject]@{ targetRef = [pscustomobject]@{ kind = 'Pod'; uid = 'sibling-uid' }; addresses = @('10.0.0.2'); conditions = [pscustomobject]@{ ready = $false } }
    )) {
        $rejected = $false
        try { Assert-QsServiceEndpoint @($invalidEndpoint) 'sibling-uid' '10.0.0.2' } catch { $rejected = $true }
        if (!$rejected) { throw 'CNI probe accepted a stale or unready Service endpoint.' }
    }
    $podIdentityFixture = @(
        [pscustomobject]@{ metadata = [pscustomobject]@{ uid = '11111111-1111-4111-8111-111111111111' }; status = [pscustomobject]@{ podIP = '10.244.0.1' } },
        [pscustomobject]@{ metadata = [pscustomobject]@{ uid = '22222222-2222-4222-8222-222222222222' }; status = [pscustomobject]@{ podIP = '10.244.0.2' } },
        [pscustomobject]@{ metadata = [pscustomobject]@{ uid = '33333333-3333-4333-8333-333333333333' }; status = [pscustomobject]@{ podIP = '10.244.0.3' } }
    )
    Assert-QsDistinctPods $podIdentityFixture
    $duplicateUidPod = [pscustomobject]@{
        metadata = [pscustomobject]@{ uid = $podIdentityFixture[2].metadata.uid }
        status = [pscustomobject]@{ podIP = $podIdentityFixture[2].status.podIP }
    }
    $duplicateUidFixture = @($podIdentityFixture[0], $podIdentityFixture[1], $duplicateUidPod)
    $duplicateUidFixture[2].metadata.uid = $duplicateUidFixture[0].metadata.uid
    $rejected = $false
    try { Assert-QsDistinctPods $duplicateUidFixture } catch { $rejected = $true }
    if (!$rejected) { throw 'CNI probe accepted duplicate Pod UIDs.' }
    $duplicateIpPod = [pscustomobject]@{
        metadata = [pscustomobject]@{ uid = $podIdentityFixture[2].metadata.uid }
        status = [pscustomobject]@{ podIP = $podIdentityFixture[2].status.podIP }
    }
    $duplicateIpFixture = @($podIdentityFixture[0], $podIdentityFixture[1], $duplicateIpPod)
    $duplicateIpFixture[2].status.podIP = $duplicateIpFixture[0].status.podIP
    $rejected = $false
    try { Assert-QsDistinctPods $duplicateIpFixture } catch { $rejected = $true }
    if (!$rejected) { throw 'CNI probe accepted duplicate Pod IPs.' }
    $containerStatus = [pscustomobject]@{
        name = 'server'; ready = $true; restartCount = 0; containerID = 'containerd://original'
        state = [pscustomobject]@{ running = [pscustomobject]@{ startedAt = '2026-12-09T00:00:00Z' } }
    }
    if (!(Test-QsContainerStatusesUnchanged @($containerStatus) @($containerStatus))) {
        throw 'CNI probe rejected an unchanged, running container fixture.'
    }
    $restartedStatus = [pscustomobject]@{
        name = 'server'; ready = $true; restartCount = 1; containerID = 'containerd://replacement'
        state = [pscustomobject]@{ running = [pscustomobject]@{ startedAt = '2026-12-09T00:00:01Z' } }
    }
    if (Test-QsContainerStatusesUnchanged @($restartedStatus) @($containerStatus)) {
        throw 'CNI probe accepted a restarted container after a blocked packet test.'
    }
    $snapshotContainerStatus = [pscustomobject]@{
        name = 'server'; ready = $true; restartCount = 0; containerID = 'containerd://snapshot'
        state = [pscustomobject]@{ running = [pscustomobject]@{ startedAt = 'snapshot-start' } }
    }
    $podSnapshot = [pscustomobject]@{
        metadata = [pscustomobject]@{
            uid = '44444444-4444-4444-8444-444444444444'; deletionTimestamp = $null
            labels = [pscustomobject]@{ app = 'paymentservice'; 'quantumshield.io/network-state' = 'quarantined' }
        }
        spec = [pscustomobject]@{
            nodeName = 'quantumshield-worker'; containers = @([pscustomobject]@{ name = 'server' })
        }
        status = [pscustomobject]@{
            podIP = '10.244.0.4'; phase = 'Running'; containerStatuses = @($snapshotContainerStatus)
        }
    }
    if (!(Test-QsPodSnapshotUnchanged -Current $podSnapshot -Expected $podSnapshot -App 'paymentservice' -NetworkState 'quarantined')) {
        throw 'CNI probe rejected an unchanged running Pod snapshot fixture.'
    }
    $podSnapshotJson = $podSnapshot | ConvertTo-Json -Depth 8 -Compress
    $terminatingPod = $podSnapshotJson | ConvertFrom-Json
    $terminatingPod.metadata.deletionTimestamp = '2026-12-10T00:00:00Z'
    if (Test-QsPodSnapshotUnchanged -Current $terminatingPod -Expected $podSnapshot -App 'paymentservice' -NetworkState 'quarantined') {
        throw 'CNI probe accepted a Pod with a deletion timestamp.'
    }
    $rescheduledPod = $podSnapshotJson | ConvertFrom-Json
    $rescheduledPod.spec.nodeName = 'quantumshield-worker2'
    if (Test-QsPodSnapshotUnchanged -Current $rescheduledPod -Expected $podSnapshot -App 'paymentservice' -NetworkState 'quarantined') {
        throw 'CNI probe accepted a Pod whose node assignment changed.'
    }
    Write-Output 'CNI probe identity, address, Pod-state, EndpointSlice and container-restart self-tests passed.'
    return
}

if ($Context -cne 'kind-quantumshield') { throw 'CNI packet smoke requires the dedicated kind-quantumshield context.' }
$ReportPath = Assert-QsReportPath $ReportPath
& (Join-Path $PSScriptRoot 'check-local-context.ps1') -Context $Context | Out-Null

$ciliumDaemonSet = (Invoke-QsKubectl @('get', 'daemonset', 'cilium', '-n', 'kube-system', '-o', 'json') | Out-String) | ConvertFrom-Json
$ciliumDesired = [int]$ciliumDaemonSet.status.desiredNumberScheduled
$ciliumReady = [int]$ciliumDaemonSet.status.numberReady
$ciliumUpdated = [int]$ciliumDaemonSet.status.updatedNumberScheduled
$ciliumUnavailable = [int]$ciliumDaemonSet.status.numberUnavailable
if (!$ciliumDaemonSet.metadata.uid -or $ciliumDesired -lt 1 -or $ciliumReady -ne $ciliumDesired -or
    $ciliumUpdated -ne $ciliumDesired -or $ciliumUnavailable -ne 0) {
    throw 'Cilium DaemonSet is not fully ready; refusing to treat packet results as CNI acceptance.'
}
$ciliumImages = @($ciliumDaemonSet.spec.template.spec.containers | ForEach-Object { $_.image })
$sourceHashes = [ordered]@{
    probeScriptSha256 = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant()
    smokeManifestSha256 = (Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash.ToLowerInvariant()
    quarantineControlSha256 = (Get-FileHash -LiteralPath $controlManifest -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Assert-QsConnected(
    [string] $FromPod, [string] $Container, [string] $Address,
    [string] $ListenerPodName, [string] $ListenerContainer
) {
    Assert-QsListener $ListenerPodName $ListenerContainer $true
    $code = Invoke-QsTcpProbe $FromPod $Container $Address
    if ($code -ne 0) { throw "FAIL: positive control $FromPod -> $Address did not connect; nc exit=$code." }
    $sourcePod = $script:probePodEvidence[$FromPod]
    $listenerEvidence = $script:probePodEvidence[$ListenerPodName]
    $script:probeResults.Add([pscustomobject]@{
        observedAtUtc = [DateTimeOffset]::UtcNow.ToString('o')
        source = [pscustomobject]@{ name = $FromPod; container = $Container; uid = $sourcePod.uid; podIP = $sourcePod.podIP }
        destination = [pscustomobject]@{
            address = $Address; port = 15005; listenerPodName = $ListenerPodName
            listenerPodUid = $listenerEvidence.uid; listenerPodIP = $listenerEvidence.podIP
        }
        expected = 'connected'
        result = 'connected'
        ncExitCode = $code
        listenerReadyBefore = $true
    })
    Write-Output "PASS: positive control connected from $FromPod to $Address."
}

$namespaceUid = $null
$namespaceRemoved = $false
$runSucceeded = $false
$temporaryManifest = $null
$namespaceManifest = $null
$temporaryControlManifest = $null
try {
    $temporaryManifest = [IO.Path]::GetTempFileName()
    $namespaceManifest = [IO.Path]::GetTempFileName()
    $temporaryControlManifest = [IO.Path]::GetTempFileName()
    $namespaceObject = @{
        apiVersion = 'v1'; kind = 'Namespace'; metadata = @{
            name = $namespace; labels = @{
                'pod-security.kubernetes.io/enforce' = 'restricted'
                'quantumshield.io/owner' = $suffix
            }
        }
    } | ConvertTo-Json -Depth 5 -Compress
    [IO.File]::WriteAllText($namespaceManifest, $namespaceObject, [Text.UTF8Encoding]::new($false))
    try {
        $createdNamespace = (Invoke-QsKubectl @('create', '--save-config', '-f', $namespaceManifest, '-o', 'json') | Out-String) | ConvertFrom-Json
        if ($createdNamespace.metadata.labels.'quantumshield.io/owner' -ne $suffix) {
            throw 'Created smoke namespace does not carry this run ownership marker.'
        }
        $candidateUid = [string]$createdNamespace.metadata.uid
        $parsedNamespaceUid = [guid]::Empty
        if (![guid]::TryParse($candidateUid, [ref]$parsedNamespaceUid)) {
            throw 'kubectl did not return a valid UID for the newly created smoke namespace.'
        }
        $namespaceUid = $candidateUid
    } catch {
        $createError = $_
        $namespaceUid = $null
        try {
            $owned = (Invoke-QsKubectl @('get', 'namespace', $namespace, '-o', 'json') | Out-String) | ConvertFrom-Json
            if ($owned.metadata.labels.'quantumshield.io/owner' -eq $suffix) {
                $candidateUid = [string]$owned.metadata.uid
                $parsedNamespaceUid = [guid]::Empty
                if ([guid]::TryParse($candidateUid, [ref]$parsedNamespaceUid)) { $namespaceUid = $candidateUid }
            }
        } catch {
            $namespaceUid = $null
        }
        throw $createError
    }
    $manifestText = [IO.File]::ReadAllText($manifest).Replace('qshield-cni-smoke', $namespace).Replace(
        '    pod-security.kubernetes.io/enforce: restricted',
        "    pod-security.kubernetes.io/enforce: restricted`n    quantumshield.io/owner: $suffix"
    )
    [IO.File]::WriteAllText($temporaryManifest, $manifestText, [Text.UTF8Encoding]::new($false))
    $controlText = [IO.File]::ReadAllText($controlManifest).Replace('qshield-cni-smoke', $namespace)
    [IO.File]::WriteAllText($temporaryControlManifest, $controlText, [Text.UTF8Encoding]::new($false))
    Invoke-QsKubectl @('apply', '-f', $temporaryManifest) | Out-Null
    Invoke-QsKubectl @('wait', '--for=condition=Ready', 'pod/target', 'pod/sibling', 'pod/source',
        '-n', $namespace, '--timeout=180s') | Out-Null

    $target = (Invoke-QsKubectl @('get', 'pod', 'target', '-n', $namespace, '-o', 'json') | Out-String) | ConvertFrom-Json
    $sibling = (Invoke-QsKubectl @('get', 'pod', 'sibling', '-n', $namespace, '-o', 'json') | Out-String) | ConvertFrom-Json
    $source = (Invoke-QsKubectl @('get', 'pod', 'source', '-n', $namespace, '-o', 'json') | Out-String) | ConvertFrom-Json
    Assert-QsDistinctPods @($target, $sibling, $source)
    if ($target.metadata.labels.app -cne 'paymentservice' -or
        $target.metadata.labels.'quantumshield.io/network-state' -cne 'quarantined' -or
        $sibling.metadata.labels.app -cne 'paymentservice' -or
        $sibling.metadata.labels.'quantumshield.io/network-state' -cne 'active' -or
        $source.metadata.labels.app -cne 'qshield-packet-probe' -or
        $source.metadata.labels.'quantumshield.io/network-state' -cne 'active') {
        throw 'CNI smoke Pod labels do not match the quarantine test roles.'
    }
    Assert-QsIpAddress 'target Pod' $target.status.podIP Pod
    Assert-QsIpAddress 'sibling Pod' $sibling.status.podIP Pod
    Assert-QsIpAddress 'source Pod' $source.status.podIP Pod
    $script:probePodEvidence = @{
        target = ConvertTo-QsPodEvidence $target
        sibling = ConvertTo-QsPodEvidence $sibling
        source = ConvertTo-QsPodEvidence $source
    }
    $service = (Invoke-QsKubectl @('get', 'service', 'paymentservice', '-n', $namespace, '-o', 'json') | Out-String) | ConvertFrom-Json
    if (!$service.spec.clusterIP -or $service.spec.clusterIP -eq 'None') { throw 'paymentservice has no ClusterIP.' }
    Assert-QsIpAddress 'paymentservice ClusterIP' $service.spec.clusterIP Service

    Invoke-QsKubectl @('apply', '-f', $temporaryControlManifest) | Out-Null
    Assert-QsConnected 'source' 'probe' $target.status.podIP 'target' 'server'
    Assert-QsConnected 'target' 'server' $source.status.podIP 'source' 'probe'
    Invoke-QsKubectl @('delete', 'networkpolicy', 'quarantined-target-positive-control', '-n', $namespace, '--wait=true') | Out-Null
    Assert-QsBlocked 'source' 'probe' $target.status.podIP 'target' 'server'
    Assert-QsBlocked 'target' 'server' $source.status.podIP 'source' 'probe'

    Invoke-QsKubectl @('apply', '-f', $temporaryControlManifest) | Out-Null
    Assert-QsConnected 'source' 'probe' $target.status.podIP 'target' 'server'
    Assert-QsConnected 'target' 'server' $source.status.podIP 'source' 'probe'
    Invoke-QsKubectl @('delete', 'networkpolicy', 'quarantined-target-positive-control', '-n', $namespace, '--wait=true') | Out-Null
    Assert-QsBlocked 'source' 'probe' $target.status.podIP 'target' 'server'
    Assert-QsBlocked 'target' 'server' $source.status.podIP 'source' 'probe'

    Assert-QsConnected 'source' 'probe' $sibling.status.podIP 'sibling' 'server'
    $endpointDeadline = [DateTime]::UtcNow.AddSeconds(30)
    $serviceEndpointReady = $false
    do {
        $currentSlices = (Invoke-QsKubectl @('get', 'endpointslices', '-n', $namespace,
            '-l', 'kubernetes.io/service-name=paymentservice', '-o', 'json') | Out-String) | ConvertFrom-Json
        $currentEndpoints = @($currentSlices.items | ForEach-Object { $_.endpoints } | ForEach-Object { $_ })
        try {
            Assert-QsServiceEndpoint $currentEndpoints $sibling.metadata.uid $sibling.status.podIP
            $serviceEndpointReady = $true
        } catch {
            Start-Sleep -Milliseconds 500
        }
    } while (!$serviceEndpointReady -and [DateTime]::UtcNow -lt $endpointDeadline)
    if (!$serviceEndpointReady) { throw 'paymentservice EndpointSlice did not publish the live ready sibling within 30 seconds.' }
    Assert-QsConnected 'source' 'probe' $service.spec.clusterIP 'sibling' 'server'
    Assert-QsBlocked 'target' 'server' $source.status.podIP 'source' 'probe'
    Assert-QsConnected 'sibling' 'server' $source.status.podIP 'source' 'probe'
    Assert-QsPodUnchanged -Name 'target' -App 'paymentservice' -NetworkState 'quarantined' -Expected $target
    Assert-QsPodUnchanged -Name 'sibling' -App 'paymentservice' -NetworkState 'active' -Expected $sibling
    Assert-QsPodUnchanged -Name 'source' -App 'qshield-packet-probe' -NetworkState 'active' -Expected $source

    $slices = (Invoke-QsKubectl @('get', 'endpointslices', '-n', $namespace,
        '-l', 'kubernetes.io/service-name=paymentservice', '-o', 'json') | Out-String) | ConvertFrom-Json
    $endpoints = @($slices.items | ForEach-Object { $_.endpoints } | ForEach-Object { $_ })
    Assert-QsServiceEndpoint $endpoints $sibling.metadata.uid $sibling.status.podIP
    Write-Output 'PASS: paymentservice EndpointSlice contains only the ready sibling Pod after quarantine.'
    $runSucceeded = $true
} finally {
    try {
        if ($namespaceUid) {
            Remove-QsNamespace $namespace $namespaceUid
            $namespaceRemoved = $true
        }
    } finally {
        foreach ($path in @($temporaryManifest, $namespaceManifest, $temporaryControlManifest)) {
            if ($path -and (Test-Path -LiteralPath $path)) {
                Remove-Item -LiteralPath $path -Force
            }
        }
    }
}

if (!$runSucceeded -or !$namespaceRemoved) { throw 'CNI evidence report requires successful packet checks and verified namespace cleanup.' }
$report = [ordered]@{
        schemaVersion = 1
        status = 'PASS'
        observedAtUtc = [DateTimeOffset]::UtcNow.ToString('o')
        context = $Context
        sourceSha256 = $sourceHashes
        cni = [ordered]@{
            daemonSetUid = [string]$ciliumDaemonSet.metadata.uid
            desiredNumberScheduled = $ciliumDesired
            updatedNumberScheduled = $ciliumUpdated
            numberReady = $ciliumReady
            numberUnavailable = $ciliumUnavailable
            images = $ciliumImages
        }
        namespace = [ordered]@{ name = $namespace; uid = $namespaceUid; removed = $namespaceRemoved }
        pods = [ordered]@{
            initial = $script:probePodEvidence
            final = $script:finalPodEvidence
        }
        probeCount = $script:probeResults.Count
        probes = @($script:probeResults.ToArray())
        service = [ordered]@{
            name = 'paymentservice'
            clusterIP = [string]$service.spec.clusterIP
            readyEndpointUid = [string]$sibling.metadata.uid
            readyEndpointPodIP = [string]$sibling.status.podIP
        }
}
Write-QsReportAtomically $ReportPath $report
Write-Output "CNI evidence report: $ReportPath"
