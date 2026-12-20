[CmdletBinding(PositionalBinding = $false)]
param(
    [string] $Context,
    [string] $TargetPod,
    [string] $TargetUid,
    [string] $ProbeImage,
    [string] $ApiUrl,
    [string] $IncidentId,
    [string] $Cluster,
    [switch] $SelfTest
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'local-kube-delete.ps1')
$ProbeImageDigest = 'dc2d74b28e4cf8984fa52af1f39bc7c3d9c73760b41a74d629f5d11b1ab28616'

function Test-QsProbeImage([string] $Value) {
    # This image runs inside the payment Pod's process namespace, so only the repo-pinned probe binary is trusted.
    return $Value -match '\A[^\s@]+@sha256:[0-9a-f]{64}\z' -and
        $Value.EndsWith("@sha256:$ProbeImageDigest", [StringComparison]::Ordinal)
}

function Invoke-QsKubectl([string[]] $Arguments) {
    & kubectl "--context=$Context" @Arguments
    if ($LASTEXITCODE -ne 0) { throw "kubectl failed: $($Arguments -join ' ')" }
}

function Get-QsJson([string[]] $Arguments) {
    $value = Invoke-QsKubectl $Arguments | Out-String
    if (!$value.Trim()) { throw "kubectl returned empty JSON: $($Arguments -join ' ')" }
    return $value | ConvertFrom-Json
}

function Assert-BlockedProbe([int] $ExitCode, [string] $Direction) {
    if ($ExitCode -eq 0) { throw "FAIL: real TCP $Direction probe connected to the quarantined Pod." }
    if ($ExitCode -ne 1) { throw "Probe execution failed ($Direction, exit $ExitCode); cannot attribute the result to NetworkPolicy." }
}

function Assert-ConnectedProbe([int] $ExitCode, [string] $Direction) {
    if ($ExitCode -ne 0) { throw "Control probe failed ($Direction); cannot attribute a timeout to NetworkPolicy." }
}

function Get-QsProbeExitCode([string[]] $Output) {
    $match = [regex]::Match(($Output -join "`n"), '(?m)^QS_PROBE_EXIT=(\d+)\r?$')
    if (!$match.Success -or [int]$match.Groups[1].Value -gt 255) {
        throw "TCP probe did not return an exit status: $($Output -join ' ')"
    }
    return [int]$match.Groups[1].Value
}

function Assert-PodUid([object] $Pod, [string] $Uid) {
    if (!$Pod.metadata.uid -or $Pod.metadata.uid -ne $Uid) {
        throw "Pod UID changed; expected $Uid and observed $($Pod.metadata.uid)."
    }
}

function Test-QsContainerStatusesUnchanged([object] $CurrentPod, [object] $ExpectedPod) {
    $current = @($CurrentPod.status.containerStatuses)
    $expected = @($ExpectedPod.status.containerStatuses)
    if ($expected.Count -eq 0 -or $current.Count -ne $expected.Count -or
        $current.Count -ne @($CurrentPod.spec.containers).Count -or
        $expected.Count -ne @($ExpectedPod.spec.containers).Count) { return $false }
    foreach ($expectedStatus in $expected) {
        $matches = @($current | Where-Object { $_.name -ceq $expectedStatus.name })
        if ($matches.Count -ne 1) { return $false }
        $currentStatus = $matches[0]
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

function Assert-QsProbeAddress([string] $Name, [string] $Address) {
    $parsed = $null
    if ([string]::IsNullOrWhiteSpace($Address) -or
        ![System.Net.IPAddress]::TryParse($Address, [ref]$parsed) -or
        $parsed.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
        throw "$Name did not provide a usable IPv4 Pod-network address."
    }
    $octets = $parsed.GetAddressBytes()
    if ($octets[0] -ne 10 -or $octets[1] -ne 244 -or
        ($octets[2] -eq 0 -and $octets[3] -eq 0) -or
        ($octets[2] -eq 255 -and $octets[3] -eq 255) -or
        $parsed.ToString() -cne $Address) {
        throw "$Name address is outside the dedicated kind Pod CIDR 10.244.0.0/16."
    }
}

function Get-QsSourcePodDeleteRequest([string] $Name, [string] $Uid, [string] $ResourceVersion) {
    if ($Name -notmatch '\Aqss-[a-f0-9]{32}\z' -or
        $Uid -notmatch '\A[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\z' -or
        !$ResourceVersion) {
        throw 'Probe cleanup requires the generated source Pod name, exact UID and resourceVersion.'
    }
    return @{
        Context = $Context; Namespace = 'security-ops'; Kind = 'Pod'; Name = $Name
        Uid = $Uid; ResourceVersion = $ResourceVersion
    }
}

function Get-QsLocalApiUri([string] $Value) {
    $uri = $null
    $address = $null
    if (![Uri]::TryCreate($Value, [UriKind]::Absolute, [ref]$uri) -or
        $uri.Scheme -notin @('http', 'https') -or $uri.UserInfo -or
        $uri.AbsolutePath -ne '/' -or $uri.Query -or $uri.Fragment -or
        ![System.Net.IPAddress]::TryParse($uri.Host, [ref]$address) -or
        ![System.Net.IPAddress]::IsLoopback($address)) {
        throw 'Probe attestation API must use an explicit HTTP(S) loopback URL without a path, credentials, query or fragment.'
    }
    return $uri
}

function New-QsEphemeralPatch([object] $Pod, [string] $Name, [string] $TargetContainer) {
    if (!$Pod.metadata.uid -or !$Pod.metadata.resourceVersion -or !$Name -or !$TargetContainer) {
        throw 'Ephemeral probe patch requires Pod UID, resourceVersion, container name and target container.'
    }
    if (@($Pod.spec.ephemeralContainers | Where-Object { $_.name -eq $Name }).Count) {
        throw "Ephemeral probe container $Name already exists on the target Pod."
    }
    $container = @{
        name = $Name
        image = $ProbeImage
        targetContainerName = $TargetContainer
        command = @('sh', '-c', 'sleep 300')
        securityContext = @{
            allowPrivilegeEscalation = $false
            readOnlyRootFilesystem = $true
            runAsNonRoot = $true
            runAsUser = 10001
            capabilities = @{ drop = @('ALL') }
            seccompProfile = @{ type = 'RuntimeDefault' }
        }
    }
    $operations = [System.Collections.Generic.List[object]]::new()
    $operations.Add(@{ op = 'test'; path = '/metadata/uid'; value = $Pod.metadata.uid })
    $operations.Add(@{ op = 'test'; path = '/metadata/resourceVersion'; value = $Pod.metadata.resourceVersion })
    if ($Pod.spec.PSObject.Properties.Name -contains 'ephemeralContainers' -and $null -ne $Pod.spec.ephemeralContainers) {
        $operations.Add(@{ op = 'add'; path = '/spec/ephemeralContainers/-'; value = $container })
    } else {
        $operations.Add(@{ op = 'add'; path = '/spec/ephemeralContainers'; value = @($container) })
    }
    return ConvertTo-Json -InputObject ($operations.ToArray()) -Depth 20 -Compress
}

function Assert-SiblingEndpoint([object[]] $Slices, [string] $Uid, [string] $ExpectedSiblingUid = '', [string] $ExpectedSiblingIp = '') {
    $all = @($Slices | ForEach-Object { $_.endpoints } | ForEach-Object { $_ })
    if (@($all | Where-Object { !$_.targetRef -or $_.targetRef.kind -ne 'Pod' -or !$_.targetRef.uid }).Count) {
        throw 'paymentservice EndpointSlice contains an unattributed endpoint.'
    }
    $ready = @($all | Where-Object { $_.conditions.ready -eq $true -and $_.targetRef.uid -ne $Uid })
    if (!$ready.Count) { throw 'No ready paymentservice sibling endpoint remains after isolation.' }
    if (@($all | Where-Object { $_.targetRef.uid -eq $Uid }).Count) { throw 'Quarantined Pod is still published by paymentservice.' }
    if ($ExpectedSiblingUid) {
        $expected = @($all | Where-Object { $_.targetRef.uid -eq $ExpectedSiblingUid })
        if (!$ExpectedSiblingIp -or !$expected.Count -or
            @($expected | Where-Object { $_.conditions.ready -ne $true }).Count -or
            @($expected | Where-Object { $_.addresses -contains $ExpectedSiblingIp }).Count -ne 1) {
            throw 'The paymentservice sibling used as the positive control is not a unique ready endpoint for its current Pod IP.'
        }
    }
}

function Start-QsProbe([string] $Pod, [string] $Uid, [string] $TargetContainer, [string] $Name) {
    $podState = Get-QsJson @('get', 'pod', '-n', 'boutique', $Pod, '-o', 'json')
    Assert-PodUid $podState $Uid
    if (!@($podState.spec.containers | Where-Object { $_.name -eq $TargetContainer }).Count) {
        throw "Target container $TargetContainer is no longer present on Pod UID $Uid."
    }
    $patch = New-QsEphemeralPatch $podState $Name $TargetContainer
    $patchPath = Join-Path $env:TEMP ("qshield-ephemeral-patch-" + [guid]::NewGuid().ToString('N') + '.json')
    try {
        [IO.File]::WriteAllText($patchPath, $patch, [Text.UTF8Encoding]::new($false))
        Invoke-QsKubectl @('patch', 'pod', '-n', 'boutique', $Pod, '--subresource=ephemeralcontainers',
            '--type=json', "--patch-file=$patchPath") | Out-Null
    } finally {
        if (Test-Path -LiteralPath $patchPath) { Remove-Item -LiteralPath $patchPath -Force -ErrorAction Stop }
    }
    for ($i = 0; $i -lt 30; $i++) {
        $podState = Get-QsJson @('get', 'pod', '-n', 'boutique', $Pod, '-o', 'json')
        Assert-PodUid $podState $Uid
        $state = @($podState.status.ephemeralContainerStatuses | Where-Object { $_.name -eq $Name }) | Select-Object -First 1
        if ($state.state.running) { return }
        if ($state.state.terminated) { throw "Probe container failed to start: $($state.state.terminated.reason)" }
        Start-Sleep -Seconds 1
    }
    throw "Timed out waiting for probe container $Name."
}

function New-QsSourcePodManifest([string] $Name) {
    return @{
        apiVersion = 'v1'; kind = 'Pod'; metadata = @{ name = $Name; namespace = 'security-ops'; labels = @{
            app = 'qshield-packet-probe'; 'quantumshield.io/network-state' = 'active'
        } }; spec = @{
            automountServiceAccountToken = $false; restartPolicy = 'Never'
            securityContext = @{ runAsNonRoot = $true; runAsUser = 10001; seccompProfile = @{ type = 'RuntimeDefault' } }
            containers = @(@{ name = 'probe'; image = $ProbeImage; command = @('/bin/sh','-c','while true; do nc -l -p 15005 || sleep 1; done')
                ports = @(@{name = 'probe'; containerPort = 15005; protocol = 'TCP'})
                readinessProbe = @{ exec = @{ command = @('/bin/sh', '-c', 'netstat -lnt | grep -q ":15005"') }
                    periodSeconds = 1; timeoutSeconds = 1; failureThreshold = 30 }
                securityContext = @{ allowPrivilegeEscalation = $false; readOnlyRootFilesystem = $true; capabilities = @{ drop = @('ALL') } }
            })
        }
    }
}

function Wait-QsCreatedSourcePod([string] $Name, [scriptblock] $Lookup, [int] $TimeoutSeconds = 10) {
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    $lastError = $null
    do {
        try { $created = & $Lookup $Name }
        catch { $created = $null; $lastError = $_ }
        if ($created) {
            Assert-QsSourcePodIdentity $created $Name
            Assert-QsSourcePodOwnership $created
            return $created
        }
        if ([DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 250 }
    } while ([DateTime]::UtcNow -lt $deadline)
    if ($lastError) { throw "Could not recover the created packet probe Pod UID before cleanup: $($lastError.Exception.Message)" }
    throw 'Could not recover the created packet probe Pod UID before cleanup.'
}

function New-QsSourcePod([string] $Name) {
    $manifest = New-QsSourcePodManifest $Name | ConvertTo-Json -Depth 10 -Compress
    $output = $manifest | & kubectl "--context=$Context" create -f - -o json 2>$null
    $createExitCode = $LASTEXITCODE
    $created = if ($createExitCode -eq 0) { Convert-QsCreatedSourcePod $output $Name } else { $null }
    if (!$created) {
        return Wait-QsCreatedSourcePod $Name {
            param($PodName)
            Get-QsJson @('get', 'pod', '-n', 'security-ops', $PodName, '-o', 'json')
        }
    }
    Assert-QsSourcePodOwnership $created
    return $created
}

function Assert-QsSourcePodIdentity([object] $Pod, [string] $Name) {
    if ($Pod.metadata.name -ne $Name -or $Pod.metadata.namespace -ne 'security-ops' -or
        $Pod.metadata.uid -notmatch '\A[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\z') {
        throw 'The created packet probe Pod did not match the requested identity.'
    }
}

function Convert-QsCreatedSourcePod([string[]] $Output, [string] $Name) {
    try {
        $created = ($Output -join "`n") | ConvertFrom-Json
        Assert-QsSourcePodIdentity $created $Name
        return $created
    } catch {
        return $null
    }
}

function Assert-QsSourcePodOwnership([object] $Pod) {
    if ($Pod.metadata.labels.app -ne 'qshield-packet-probe' -or
        $Pod.metadata.labels.'quantumshield.io/network-state' -ne 'active') {
        throw 'Packet probe Pod ownership labels changed during startup.'
    }
}

function Wait-QsSourcePod([string] $Name, [string] $Uid) {
    for ($i = 0; $i -lt 30; $i++) {
        $podState = Get-QsJson @('get', 'pod', '-n', 'security-ops', $Name, '-o', 'json')
        Assert-PodUid $podState $Uid
        Assert-QsSourcePodIdentity $podState $Name
        Assert-QsSourcePodOwnership $podState
        if ($podState.status.phase -in @('Failed', 'Succeeded')) { throw 'Packet probe Pod did not stay running.' }
        $container = @($podState.status.containerStatuses | Where-Object { $_.name -eq 'probe' } | Select-Object -First 1)[0]
        if ($podState.status.phase -eq 'Running' -and $podState.status.podIP -and $container.ready) { return $podState }
        Start-Sleep -Seconds 1
    }
    throw "Timed out waiting for packet probe Pod $Name."
}

function Invoke-TcpProbe([string] $Namespace, [string] $Pod, [string] $Uid, [string] $Container, [string] $Address, [int] $Port) {
    $before = Get-QsJson @('get', 'pod', '-n', $Namespace, $Pod, '-o', 'json')
    Assert-PodUid $before $Uid
    $output = & kubectl "--context=$Context" exec -n $Namespace $Pod -c $Container -- sh -c 'nc -z -w 3 "$1" "$2"; result=$?; printf "QS_PROBE_EXIT=%s" "$result"' qshield-probe $Address "$Port" 2>&1
    if ($LASTEXITCODE -ne 0) { throw "kubectl exec failed ($Namespace/$Pod): $($output -join ' ')" }
    $exitCode = Get-QsProbeExitCode $output
    $after = Get-QsJson @('get', 'pod', '-n', $Namespace, $Pod, '-o', 'json')
    Assert-PodUid $after $Uid
    return $exitCode
}

if ($SelfTest) {
    $ProbeImage = "busybox:1.38.0@sha256:$ProbeImageDigest"
    if (!(Test-QsProbeImage $ProbeImage) -or
        !(Test-QsProbeImage "mirror.internal/busybox:1.38.0@sha256:$ProbeImageDigest")) {
        throw 'Self-test failed: the repository-pinned probe image or its mirror was rejected.'
    }
    if (Test-QsProbeImage ('busybox:1.38.0@sha256:' + ('a' * 64))) {
        throw 'Self-test failed: an unapproved probe image digest was accepted.'
    }
    Assert-QsProbeAddress 'self-test address' '10.244.0.1'
    $badProbeAddressRejected = $false
    try { Assert-QsProbeAddress 'self-test address' '' } catch { $badProbeAddressRejected = $true }
    if (!$badProbeAddressRejected) { throw 'Self-test failed: an empty probe address was accepted.' }
    foreach ($address in @('10.0.0.1', '10.244.255.255', '127.0.0.1', '2001:db8::1')) {
        $badProbeAddressRejected = $false
        try { Assert-QsProbeAddress 'self-test address' $address } catch { $badProbeAddressRejected = $true }
        if (!$badProbeAddressRejected) { throw "Self-test failed: out-of-cluster probe address '$address' was accepted." }
    }
    $sourceManifest = New-QsSourcePodManifest 'qss-0123456789abcdef0123456789abcdef'
    $sourceContainer = $sourceManifest.spec.containers[0]
    if ($sourceContainer.command[2] -ne 'while true; do nc -l -p 15005 || sleep 1; done' -or
        $sourceContainer.readinessProbe.exec.command[2] -notmatch 'netstat -lnt.*15005') {
        throw 'Self-test failed: packet source must restart the pinned BusyBox listener after each connection, back off on errors, and wait for its TCP socket.'
    }
    $createdPod = [pscustomobject]@{ metadata = [pscustomobject]@{
        name = 'qss-0123456789abcdef0123456789abcdef'; namespace = 'security-ops'
        uid = '01234567-89ab-cdef-0123-456789abcdef'
        resourceVersion = '17'
        labels = [pscustomobject]@{ app = 'mutated'; 'quantumshield.io/network-state' = 'active' }
    } }
    Assert-QsSourcePodIdentity $createdPod 'qss-0123456789abcdef0123456789abcdef'
    $createdPodJson = $createdPod | ConvertTo-Json -Depth 5 -Compress
    $parsedCreatedPod = Convert-QsCreatedSourcePod @($createdPodJson) 'qss-0123456789abcdef0123456789abcdef'
    if ($parsedCreatedPod.metadata.uid -ne $createdPod.metadata.uid -or
        (Convert-QsCreatedSourcePod @('kubectl warning', $createdPodJson) 'qss-0123456789abcdef0123456789abcdef')) {
        throw 'Self-test failed: create output parsing must reject mixed warning text and preserve valid Pod identity.'
    }
    $script:sourceRecoveryAttempts = 0
    $recoverablePod = [pscustomobject]@{ metadata = [pscustomobject]@{
        name = 'qss-0123456789abcdef0123456789abcdef'; namespace = 'security-ops'
        uid = '01234567-89ab-cdef-0123-456789abcdef'
        labels = [pscustomobject]@{ app = 'qshield-packet-probe'; 'quantumshield.io/network-state' = 'active' }
    } }
    $recoveredPod = Wait-QsCreatedSourcePod $recoverablePod.metadata.name {
        param($PodName)
        $script:sourceRecoveryAttempts++
        if ($script:sourceRecoveryAttempts -lt 3) { throw 'simulated API response loss' }
        $recoverablePod
    } 3
    if ($script:sourceRecoveryAttempts -ne 3 -or $recoveredPod.metadata.uid -ne $recoverablePod.metadata.uid) {
        throw 'Self-test failed: source Pod creation recovery did not retry until its UID was observable.'
    }
    $ownershipMutationRejected = $false
    try { Assert-QsSourcePodOwnership $createdPod } catch { $ownershipMutationRejected = $true }
    if (!$ownershipMutationRejected -or
        !(Get-QsSourcePodDeleteRequest $createdPod.metadata.name $createdPod.metadata.uid $createdPod.metadata.resourceVersion)) {
        throw 'Self-test failed: an ownership-mutated created Pod must remain UID-scoped for cleanup.'
    }
    $targetEgressLine = (Select-String -LiteralPath $PSCommandPath -Pattern "Assert-BlockedProbe .* 'egress'" | Select-Object -Last 1).LineNumber
    $sourceIngressControlLine = (Select-String -LiteralPath $PSCommandPath -SimpleMatch 'positive ingress control from active payment sibling' | Select-Object -Last 1).LineNumber
    if (!$targetEgressLine -or !$sourceIngressControlLine -or $targetEgressLine -ge $sourceIngressControlLine) {
        throw 'Self-test failed: target egress must be tested before the single-use source listener positive control.'
    }
    Assert-BlockedProbe 1 'synthetic blocked connection'
    $inconclusiveRejected = $false
    try { Assert-BlockedProbe 127 'synthetic command failure' } catch { $inconclusiveRejected = $true }
    if (!$inconclusiveRejected) { throw 'Self-test failed: command errors must not count as blocked packets.' }
    if ((Get-QsProbeExitCode @('QS_PROBE_EXIT=1')) -ne 1) { throw 'Self-test failed: the nc status sentinel was not parsed.' }
    $missingSentinelRejected = $false
    try { Get-QsProbeExitCode @('kubectl exec failed') | Out-Null } catch { $missingSentinelRejected = $true }
    if (!$missingSentinelRejected) { throw 'Self-test failed: missing packet status was accepted.' }
    $connectedRejected = $false
    try { Assert-BlockedProbe 0 'synthetic connected connection' } catch { $connectedRejected = $true }
    if (!$connectedRejected) { throw 'Self-test failed: a connected quarantine probe must fail the gate.' }
    Assert-ConnectedProbe 0 'synthetic positive control'
    $healthy = @([pscustomobject]@{ endpoints = @(
        [pscustomobject]@{ addresses = @('10.0.0.3'); conditions = [pscustomobject]@{ ready = $true }; targetRef = [pscustomobject]@{ kind = 'Pod'; uid = 'sibling-uid' } }
    ) })
    Assert-SiblingEndpoint $healthy 'target-uid' 'sibling-uid' '10.0.0.3'
    $wrongSiblingRejected = $false
    try { Assert-SiblingEndpoint $healthy 'target-uid' 'other-sibling-uid' '10.0.0.3' } catch { $wrongSiblingRejected = $true }
    if (!$wrongSiblingRejected) { throw 'Self-test failed: the positive-control sibling UID was not enforced.' }
    $staleSiblingIpRejected = $false
    try { Assert-SiblingEndpoint $healthy 'target-uid' 'sibling-uid' '10.0.0.99' } catch { $staleSiblingIpRejected = $true }
    if (!$staleSiblingIpRejected) { throw 'Self-test failed: a stale positive-control sibling IP was accepted.' }
    $bad = @([pscustomobject]@{ endpoints = @(
        [pscustomobject]@{ conditions = [pscustomobject]@{ ready = $true }; targetRef = [pscustomobject]@{ kind = 'Pod'; uid = 'target-uid' } }
    ) })
    $targetPublishedRejected = $false
    try { Assert-SiblingEndpoint $bad 'target-uid' } catch { $targetPublishedRejected = $true }
    if (!$targetPublishedRejected) { throw 'Self-test failed: the isolated UID must not remain a Service endpoint.' }
    $unattributed = @([pscustomobject]@{ endpoints = @(
        [pscustomobject]@{ conditions = [pscustomobject]@{ ready = $true }; targetRef = $null }
    ) })
    $unattributedRejected = $false
    try { Assert-SiblingEndpoint $unattributed 'target-uid' } catch { $unattributedRejected = $true }
    if (!$unattributedRejected) { throw 'Self-test failed: an endpoint without Pod identity was accepted.' }
    $pod = [pscustomobject]@{
        metadata = [pscustomobject]@{ uid = 'target-uid'; resourceVersion = '17' }
        spec = [pscustomobject]@{ ephemeralContainers = @() }
    }
    Assert-PodUid $pod 'target-uid'
    $uidMismatchRejected = $false
    try { Assert-PodUid $pod 'replacement-uid' } catch { $uidMismatchRejected = $true }
    if (!$uidMismatchRejected) { throw 'Self-test failed: a same-name replacement Pod UID was accepted.' }
    $duplicateRejected = $false
    $duplicatePod = [pscustomobject]@{
        metadata = [pscustomobject]@{ uid = 'target-uid'; resourceVersion = '17' }
        spec = [pscustomobject]@{ ephemeralContainers = @([pscustomobject]@{ name = 'qsp-test' }) }
    }
    try { New-QsEphemeralPatch $duplicatePod 'qsp-test' 'server' | Out-Null } catch { $duplicateRejected = $true }
    if (!$duplicateRejected) { throw 'Self-test failed: a duplicate ephemeral probe name was accepted.' }
    $patch = ConvertFrom-Json -InputObject (New-QsEphemeralPatch $pod 'qsp-test' 'server')
    if ($patch[0].op -ne 'test' -or $patch[0].path -ne '/metadata/uid' -or
        $patch[1].op -ne 'test' -or $patch[1].path -ne '/metadata/resourceVersion' -or
        $patch[2].path -ne '/spec/ephemeralContainers/-' -or
        $patch[2].value.targetContainerName -ne 'server' -or
        $patch[2].value.securityContext.allowPrivilegeEscalation -ne $false -or
        $patch[2].value.securityContext.capabilities.drop[0] -ne 'ALL') {
        throw 'Self-test failed: ephemeral probe patch omitted identity preconditions or restricted container settings.'
    }
    $missingListPod = [pscustomobject]@{
        metadata = [pscustomobject]@{ uid = 'target-uid'; resourceVersion = '17' }
        spec = [pscustomobject]@{}
    }
    $missingListPatch = ConvertFrom-Json -InputObject (New-QsEphemeralPatch $missingListPod 'qsp-test' 'server')
    if ($missingListPatch[2].path -ne '/spec/ephemeralContainers' -or
        $missingListPatch[2].value[0].name -ne 'qsp-test') {
        throw 'Self-test failed: ephemeral probe patch did not initialize an absent list.'
    }
    $sourceDeleteRequest = Get-QsSourcePodDeleteRequest 'qss-0123456789abcdef0123456789abcdef' '01234567-89ab-cdef-0123-456789abcdef' '17'
    if ($sourceDeleteRequest.Namespace -ne 'security-ops' -or $sourceDeleteRequest.Uid -ne '01234567-89ab-cdef-0123-456789abcdef' -or
        $sourceDeleteRequest.ResourceVersion -ne '17') {
        throw 'Self-test failed: source Pod cleanup omitted its namespace, UID or resourceVersion precondition.'
    }
    $unsafeDeleteRejected = $false
    try { Get-QsSourcePodDeleteRequest 'paymentservice-abc' '01234567-89ab-cdef-0123-456789abcdef' '17' | Out-Null } catch { $unsafeDeleteRejected = $true }
    if (!$unsafeDeleteRejected) { throw 'Self-test failed: cleanup accepted a non-probe Pod name.' }
    $baselineStatus = [pscustomobject]@{
        name = 'server'; ready = $true; restartCount = 0; containerID = 'containerd://original'
        state = [pscustomobject]@{ running = [pscustomobject]@{ startedAt = '2026-12-09T00:00:00Z' } }
    }
    $baselinePod = [pscustomobject]@{
        spec = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'server' }) }
        status = [pscustomobject]@{ containerStatuses = @($baselineStatus) }
    }
    if (!(Test-QsContainerStatusesUnchanged $baselinePod $baselinePod)) {
        throw 'Self-test failed: unchanged running application containers were rejected.'
    }
    $restartedStatus = [pscustomobject]@{
        name = 'server'; ready = $true; restartCount = 1; containerID = 'containerd://replacement'
        state = [pscustomobject]@{ running = [pscustomobject]@{ startedAt = '2026-12-09T00:00:01Z' } }
    }
    $restartedPod = [pscustomobject]@{
        spec = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'server' }) }
        status = [pscustomobject]@{ containerStatuses = @($restartedStatus) }
    }
    if (Test-QsContainerStatusesUnchanged $restartedPod $baselinePod) {
        throw 'Self-test failed: a restarted application container was accepted after packet probes.'
    }
    $missingStatusPod = [pscustomobject]@{
        spec = [pscustomobject]@{ containers = @([pscustomobject]@{ name = 'server' }) }
        status = [pscustomobject]@{ containerStatuses = @() }
    }
    if (Test-QsContainerStatusesUnchanged $missingStatusPod $baselinePod) {
        throw 'Self-test failed: missing application container status was accepted after packet probes.'
    }
    if ((Get-QsLocalApiUri 'http://127.0.0.1:8080').Host -ne '127.0.0.1') { throw 'Self-test failed: loopback API URL was rejected.' }
    $remoteApiRejected = $false
    try { Get-QsLocalApiUri 'https://example.com' | Out-Null } catch { $remoteApiRejected = $true }
    if (!$remoteApiRejected) { throw 'Self-test failed: remote attestation API URL was accepted.' }
    Write-Output 'Quarantine probe synthetic self-tests passed.'
    return
}

if (!$Context -or !$TargetPod -or !$TargetUid -or !$ProbeImage) { throw 'Context, TargetPod, TargetUid and ProbeImage are required.' }
if ($Context -cne 'kind-quantumshield') { throw 'Quarantine packet acceptance requires the dedicated kind-quantumshield context.' }
if ($TargetPod.Length -gt 253 -or $TargetPod -notmatch '\A[a-z0-9]([-a-z0-9.]*[a-z0-9])?\z' -or
    $TargetUid -notmatch '\A[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\z' -or
    !(Test-QsProbeImage $ProbeImage)) {
    throw 'Supply an exact Pod UID and the repository-pinned BusyBox 1.38.0 probe image digest (a mirror may be used).'
}
$submitCount = @(@($ApiUrl, $IncidentId, $Cluster) | Where-Object { ![string]::IsNullOrWhiteSpace($_) }).Count
if ($submitCount -notin @(0, 3)) { throw 'ApiUrl, IncidentId and Cluster must be supplied together to submit verification.' }
if ($submitCount -eq 3) {
    $apiUri = Get-QsLocalApiUri $ApiUrl
    $parsedIncidentId = [guid]::Empty
    if (![guid]::TryParse($IncidentId, [ref]$parsedIncidentId) -or $Cluster.Length -gt 64 -or
        $Cluster -notmatch '\A[a-zA-Z0-9][a-zA-Z0-9._:-]*\z') {
        throw 'IncidentId must be a UUID and Cluster must be a bounded identifier.'
    }
}
. (Join-Path $PSScriptRoot 'check-local-context.ps1') -Context $Context | Out-Null

$target = Get-QsJson @('get', 'pod', '-n', 'boutique', $TargetPod, '-o', 'json')
if ($target.metadata.uid -ne $TargetUid -or $target.metadata.namespace -ne 'boutique' -or
    $target.metadata.labels.app -ne 'paymentservice' -or
    $target.metadata.labels.'quantumshield.io/network-state' -ne 'quarantined' -or !$target.status.podIP) {
    throw 'Target identity/state mismatch: expected the exact quarantined paymentservice Pod UID.'
}
Assert-QsProbeAddress 'target Pod' $target.status.podIP
$podContainer = @($target.spec.containers | Select-Object -First 1).name
if (!$podContainer) { throw 'Target has no application container to share its network namespace.' }

$endpoints = Get-QsJson @('get', 'endpointslices', '-n', 'boutique', '-l', 'kubernetes.io/service-name=paymentservice', '-o', 'json')
Assert-SiblingEndpoint $endpoints.items $TargetUid

$suffix = [guid]::NewGuid().ToString('N')
$targetProbe = "qsp-$suffix"
$siblingProbe = "qsp-sibling-$suffix"
$sourceProbe = "qss-$suffix"
$sibling = $null
$sourcePodUid = $null
$sourcePodRemoved = $false
$targetAfter = $null
try {
    $sourcePod = New-QsSourcePod $sourceProbe
    $sourcePodUid = $sourcePod.metadata.uid
    $sourcePod = Wait-QsSourcePod $sourceProbe $sourcePodUid
    Assert-QsProbeAddress 'source Pod' $sourcePod.status.podIP
    Start-QsProbe $TargetPod $TargetUid $podContainer $targetProbe
    $sibling = @($endpoints.items | ForEach-Object { $_.endpoints } | ForEach-Object { $_ } |
        Where-Object { $_.conditions.ready -eq $true -and $_.targetRef.uid -ne $TargetUid } | Select-Object -First 1)[0]
    if (!$sibling.addresses.Count) { throw 'Ready sibling endpoint has no Pod IP.' }
    $siblingPod = Get-QsJson @('get', 'pod', '-n', 'boutique', $sibling.targetRef.name, '-o', 'json')
    Assert-QsProbeAddress 'sibling Pod' $siblingPod.status.podIP
    $siblingContainers = @($siblingPod.status.containerStatuses)
    if ($siblingPod.metadata.uid -ne $sibling.targetRef.uid -or
        @($sibling.addresses | Where-Object { $_ -eq $siblingPod.status.podIP }).Count -eq 0 -or
        $siblingPod.metadata.labels.app -ne 'paymentservice' -or
        $siblingPod.metadata.labels.'quantumshield.io/network-state' -ne 'active' -or
        $siblingPod.status.phase -ne 'Running' -or
        !$siblingContainers.Count -or
        @($siblingContainers | Where-Object { $_.ready -ne $true }).Count) {
        throw 'Positive control Pod identity or active state changed during the probe.'
    }
    $siblingContainer = @($siblingPod.spec.containers | Select-Object -First 1).name
    Start-QsProbe $sibling.targetRef.name $sibling.targetRef.uid $siblingContainer $siblingProbe
    Assert-ConnectedProbe (Invoke-TcpProbe 'boutique' $sibling.targetRef.name $sibling.targetRef.uid $siblingProbe $sourcePod.status.podIP 15005) 'positive egress control from active payment sibling'
    Assert-ConnectedProbe (Invoke-TcpProbe 'security-ops' $sourceProbe $sourcePod.metadata.uid 'probe' $siblingPod.status.podIP 50051) 'packet probe to healthy payment sibling'
    Assert-ConnectedProbe (Invoke-TcpProbe 'boutique' $TargetPod $TargetUid $targetProbe $target.status.podIP 50051) 'target Pod-IP payment listener before ingress probe'
    Assert-BlockedProbe (Invoke-TcpProbe 'security-ops' $sourceProbe $sourcePod.metadata.uid 'probe' $target.status.podIP 50051) 'ingress'
    Assert-ConnectedProbe (Invoke-TcpProbe 'boutique' $TargetPod $TargetUid $targetProbe $target.status.podIP 50051) 'target Pod-IP payment listener after ingress probe'
    Assert-BlockedProbe (Invoke-TcpProbe 'boutique' $TargetPod $TargetUid $targetProbe $sourcePod.status.podIP 15005) 'egress'
    Assert-ConnectedProbe (Invoke-TcpProbe 'boutique' $sibling.targetRef.name $sibling.targetRef.uid $siblingProbe $sourcePod.status.podIP 15005) 'positive ingress control from active payment sibling'
    $targetAfter = Get-QsJson @('get', 'pod', '-n', 'boutique', $TargetPod, '-o', 'json')
    Assert-PodUid $targetAfter $TargetUid
    if ($targetAfter.status.podIP -cne $target.status.podIP -or
        $targetAfter.metadata.labels.'quantumshield.io/network-state' -ne 'quarantined' -or
        $targetAfter.metadata.labels.app -ne 'paymentservice') { throw 'Target Pod state changed during packet probes.' }
    if (!(Test-QsContainerStatusesUnchanged $targetAfter $target)) {
        throw 'Target application container restarted or changed during packet probes.'
    }
    $siblingAfter = Get-QsJson @('get', 'pod', '-n', 'boutique', $sibling.targetRef.name, '-o', 'json')
    Assert-PodUid $siblingAfter $sibling.targetRef.uid
    $siblingAfterContainers = @($siblingAfter.status.containerStatuses)
    if ($siblingAfter.status.podIP -cne $siblingPod.status.podIP -or
        $siblingAfter.metadata.labels.app -ne 'paymentservice' -or
        $siblingAfter.metadata.labels.'quantumshield.io/network-state' -ne 'active' -or
        $siblingAfter.status.phase -ne 'Running' -or
        !$siblingAfterContainers.Count -or
        @($siblingAfterContainers | Where-Object { $_.ready -ne $true }).Count) {
        throw 'Positive-control sibling changed identity, address, state or readiness during packet probes.'
    }
    if (!(Test-QsContainerStatusesUnchanged $siblingAfter $siblingPod)) {
        throw 'Positive-control sibling application container restarted or changed during packet probes.'
    }
    $sourceAfter = Get-QsJson @('get', 'pod', '-n', 'security-ops', $sourceProbe, '-o', 'json')
    Assert-PodUid $sourceAfter $sourcePod.metadata.uid
    Assert-QsSourcePodIdentity $sourceAfter $sourceProbe
    Assert-QsSourcePodOwnership $sourceAfter
    if ($sourceAfter.status.podIP -cne $sourcePod.status.podIP -or
        $sourceAfter.status.phase -ne 'Running' -or
        @($sourceAfter.status.containerStatuses | Where-Object { $_.name -eq 'probe' -and $_.ready -eq $true }).Count -ne 1) {
        throw 'Packet probe Pod changed address or readiness during packet checks.'
    }
    if (!(Test-QsContainerStatusesUnchanged $sourceAfter $sourcePod)) {
        throw 'Packet probe listener container restarted or changed during packet checks.'
    }
    $endpointsAfter = Get-QsJson @('get', 'endpointslices', '-n', 'boutique', '-l', 'kubernetes.io/service-name=paymentservice', '-o', 'json')
    Assert-SiblingEndpoint $endpointsAfter.items $TargetUid $sibling.targetRef.uid $siblingAfter.status.podIP
} finally {
    if ($sourcePod) {
        $sourcePodCurrent = Get-QsJson @('get', 'pod', '-n', 'security-ops', $sourceProbe, '-o', 'json')
        Assert-PodUid $sourcePodCurrent $sourcePodUid
        Assert-QsSourcePodIdentity $sourcePodCurrent $sourceProbe
        Assert-QsSourcePodOwnership $sourcePodCurrent
        $deleteRequest = Get-QsSourcePodDeleteRequest $sourceProbe $sourcePodUid $sourcePodCurrent.metadata.resourceVersion
        Invoke-QsLocalUidDelete @deleteRequest
        $sourcePodRemoved = $true
    }
    Write-Warning 'Kubernetes retains ephemeral-container entries on both payment Pods until they are recreated; probe processes exit after five minutes.'
}
if (!$sourcePodRemoved -or !$targetAfter) { throw 'Probe report cannot be created without successful packet checks and source Pod cleanup.' }
$probeReport = @{
    probe_id = [guid]::ParseExact($suffix, 'N').ToString()
    incident_id = $IncidentId
    cluster = $Cluster
    namespace = 'boutique'
    pod_name = $TargetPod
    pod_uid = $TargetUid
    source_pod_uid = $sourcePod.metadata.uid
    sibling_pod_uid = $sibling.targetRef.uid
    resource_version = [string]$targetAfter.metadata.resourceVersion
    probe_image_sha256 = ($ProbeImage -split 'sha256:')[-1]
    observed_at = [DateTime]::UtcNow.ToString('o')
    checks = @{
        ingress_blocked = $true; egress_blocked = $true
        source_to_sibling_reachable = $true; sibling_to_source_reachable = $true
        service_excludes_target = $true; healthy_sibling_remains = $true
        target_still_quarantined = $true; source_probe_removed = $sourcePodRemoved
    }
}
if ($submitCount -eq 3) {
    $secureToken = if ($env:QS_OPERATOR_TOKEN) {
        ConvertTo-SecureString $env:QS_OPERATOR_TOKEN -AsPlainText -Force
    } else { Read-Host 'QuantumShield operator token' -AsSecureString }
    $tokenPointer = [IntPtr]::Zero
    $plainToken = $null
    try {
        $tokenPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureToken)
        $plainToken = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($tokenPointer)
        $response = Invoke-RestMethod -Method Post `
            -Uri ($apiUri.AbsoluteUri.TrimEnd('/') + '/api/incidents/' + [Uri]::EscapeDataString($IncidentId) + '/isolation-verification') `
            -Headers @{ Authorization = "Bearer $plainToken" } -ContentType 'application/json' `
            -Body (ConvertTo-Json -InputObject $probeReport -Depth 6 -Compress) -TimeoutSec 10 -MaximumRedirection 0
        if ($response.status -ne 'ISOLATED_VERIFIED' -or $response.incident_id -ne $IncidentId) {
            throw 'API did not record the probe report as ISOLATED_VERIFIED.'
        }
        Write-Output "PASS: API recorded the packet probe report for incident $IncidentId as ISOLATED_VERIFIED."
    } finally {
        if ($tokenPointer -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($tokenPointer) }
        if ($secureToken) { $secureToken.Dispose() }
        $plainToken = $null
    }
} else {
    Write-Output "PASS: direct packet probes to quarantined UID $TargetUid passed and the scoped probe Pod was removed; no API report was submitted, so incident status remains APPLIED_UNVERIFIED."
}
