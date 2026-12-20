[CmdletBinding(PositionalBinding = $false)]
param(
    [string] $Context,
    [string] $Deployment,
    [ValidateRange(30, 300)] [int] $StableSeconds = 60,
    [switch] $SelfTest
)

$ErrorActionPreference = 'Stop'
$healthProbeDeployments = @(
    'cartservice',
    'checkoutservice',
    'currencyservice',
    'emailservice',
    'frontend',
    'productcatalogservice',
    'recommendationservice',
    'shippingservice'
)

function Assert-QsHealthProbeRolloutTarget([string] $SelectedContext, [string] $SelectedDeployment) {
    if ($SelectedContext -cne 'kind-quantumshield') {
        throw 'Health-probe rollout is restricted to -Context kind-quantumshield.'
    }
    if ($SelectedDeployment -cnotin $healthProbeDeployments) {
        throw "Deployment '$SelectedDeployment' is not in the safe stateless health-probe allowlist."
    }
}

function Get-QsReadyPodSnapshot([object] $PodList, [string] $ExpectedApp) {
    if ($null -eq $PodList -or $null -eq $PodList.items -or
        $PodList.items -isnot [System.Collections.IEnumerable]) {
        throw "Kubernetes returned an invalid Pod list for '$ExpectedApp'."
    }

    $facts = [System.Collections.Generic.List[string]]::new()
    foreach ($pod in $PodList.items) {
        if ($null -eq $pod.metadata -or !$pod.metadata.uid -or !$pod.metadata.name -or
            $pod.metadata.labels.app -cne $ExpectedApp -or $pod.status.phase -cne 'Running') {
            throw "Kubernetes returned an unexpected or non-running Pod for '$ExpectedApp'."
        }
        $containerFacts = [System.Collections.Generic.List[string]]::new()
        foreach ($status in $pod.status.containerStatuses) {
            if (!$status.ready) { throw "Pod '$($pod.metadata.name)' is not Ready." }
            $containerFacts.Add("$($status.name):$($status.image):$($status.restartCount)")
        }
        if ($containerFacts.Count -eq 0) { throw "Pod '$($pod.metadata.name)' has no reported container status." }
        $state = [string]$pod.metadata.labels.'quantumshield.io/network-state'
        $facts.Add("$($pod.metadata.name)|$($pod.metadata.uid)|$state|$($containerFacts -join ',')")
    }
    return (@($facts | Sort-Object) -join "`n")
}

function Get-QsQuarantinedPaymentPods([object] $PodList) {
    if ($null -eq $PodList -or $null -eq $PodList.items -or
        $PodList.items -isnot [System.Collections.IEnumerable]) {
        throw 'Kubernetes returned an invalid paymentservice Pod list; refusing rollout.'
    }

    $active = @()
    $quarantined = @()
    foreach ($pod in $PodList.items) {
        if ($null -eq $pod.metadata -or $pod.metadata.labels.app -cne 'paymentservice' -or
            !$pod.metadata.uid -or $pod.status.phase -cne 'Running' -or
            @($pod.status.containerStatuses | Where-Object { !$_.ready }).Count -gt 0) {
            throw 'Paymentservice identity or readiness is unexpected; refusing rollout.'
        }
        $state = $pod.metadata.labels.'quantumshield.io/network-state'
        if ($state -ceq 'active') { $active += $pod }
        elseif ($state -ceq 'quarantined') { $quarantined += $pod }
        else { throw 'Paymentservice Pod has an unknown network state; refusing rollout.' }
    }
    if ($active.Count -ne 1 -or $quarantined.Count -ne 1) {
        throw 'Expected exactly one Ready active and one Ready quarantined payment Pod; refusing rollout.'
    }
    return ,@($PodList.items)
}

function Assert-QsPaymentEndpointIsolation([object] $EndpointSliceList, [object] $PaymentPods) {
    if ($null -eq $EndpointSliceList -or $null -eq $EndpointSliceList.items -or
        $EndpointSliceList.items -isnot [System.Collections.IEnumerable]) {
        throw 'Kubernetes returned an invalid paymentservice EndpointSlice list; refusing rollout.'
    }
    $active = @($PaymentPods | Where-Object { $_.metadata.labels.'quantumshield.io/network-state' -ceq 'active' })
    $quarantinedUids = @($PaymentPods | Where-Object { $_.metadata.labels.'quantumshield.io/network-state' -ceq 'quarantined' } |
        ForEach-Object { $_.metadata.uid })
    $readyEndpoints = @($EndpointSliceList.items | ForEach-Object { $_.endpoints } |
        Where-Object { $_.conditions.ready -eq $true })
    if ($active.Count -ne 1 -or $readyEndpoints.Count -ne 1 -or
        $readyEndpoints[0].targetRef.kind -cne 'Pod' -or
        $readyEndpoints[0].targetRef.uid -cne $active[0].metadata.uid -or
        $readyEndpoints[0].targetRef.uid -in $quarantinedUids) {
        throw 'Paymentservice EndpointSlice must select only the exact Ready active sibling; refusing rollout.'
    }
}

function Get-QsPaymentState([string] $KubeconfigPath, [string] $SelectedContext) {
    $podJson = @(& kubectl "--kubeconfig=$KubeconfigPath" "--context=$SelectedContext" -n boutique get pods -l app=paymentservice -o json 2>&1)
    if ($LASTEXITCODE -ne 0 -or !$podJson) { throw 'Could not inspect paymentservice Pods; refusing rollout.' }
    try { $pods = ($podJson -join [Environment]::NewLine) | ConvertFrom-Json }
    catch { throw 'Could not parse paymentservice Pods; refusing rollout.' }
    $snapshot = Get-QsQuarantinedPaymentPods $pods

    $sliceJson = @(& kubectl "--kubeconfig=$KubeconfigPath" "--context=$SelectedContext" -n boutique get endpointslices -l kubernetes.io/service-name=paymentservice -o json 2>&1)
    if ($LASTEXITCODE -ne 0 -or !$sliceJson) { throw 'Could not inspect paymentservice EndpointSlices; refusing rollout.' }
    try { $slices = ($sliceJson -join [Environment]::NewLine) | ConvertFrom-Json }
    catch { throw 'Could not parse paymentservice EndpointSlices; refusing rollout.' }
    Assert-QsPaymentEndpointIsolation $slices $snapshot
    $facts = Get-QsReadyPodSnapshot @{ items = $snapshot } 'paymentservice'
    return [pscustomobject]@{ Pods = $snapshot; Facts = $facts }
}

function Get-QsTargetDeployment([string] $KubeconfigPath, [string] $SelectedContext, [string] $Name) {
    $deploymentJson = @(& kubectl "--kubeconfig=$KubeconfigPath" "--context=$SelectedContext" -n boutique get "deployment/$Name" -o json 2>&1)
    if ($LASTEXITCODE -ne 0 -or !$deploymentJson) { throw "Could not inspect Deployment '$Name'." }
    try { $result = ($deploymentJson -join [Environment]::NewLine) | ConvertFrom-Json }
    catch { throw "Could not parse Deployment '$Name'." }
    if ($result.kind -cne 'Deployment' -or $result.metadata.name -cne $Name -or
        $result.spec.replicas -ne 1 -or $result.status.readyReplicas -ne 1 -or
        $result.status.updatedReplicas -ne 1 -or $result.status.observedGeneration -lt $result.metadata.generation -or
        $result.spec.template.spec.containers.Count -ne 1 -or
        $result.spec.template.spec.containers[0].name -cne 'server' -or
        $result.spec.template.spec.containers[0].image -cne "quantumshield/$Name`:local-v1") {
        throw "Deployment '$Name' is not the expected single-replica local-v1 workload or is not fully Ready."
    }
    return $result
}

if ($SelfTest) {
    Assert-QsHealthProbeRolloutTarget 'kind-quantumshield' 'shippingservice'
    foreach ($unsafeTarget in @('paymentservice', 'redis-cart', 'ai-agent-orchestrator', 'k8s-mcp')) {
        try {
            Assert-QsHealthProbeRolloutTarget 'kind-quantumshield' $unsafeTarget
            throw "Unsafe deployment accepted: $unsafeTarget"
        } catch {
            if ($_.Exception.Message -eq "Unsafe deployment accepted: $unsafeTarget") { throw }
        }
    }
    foreach ($unsafeContext in @('gke_project_cluster', 'docker-desktop', 'kind-other')) {
        try {
            Assert-QsHealthProbeRolloutTarget $unsafeContext 'shippingservice'
            throw "Unsafe context accepted: $unsafeContext"
        } catch {
            if ($_.Exception.Message -eq "Unsafe context accepted: $unsafeContext") { throw }
        }
    }
    $pods = @{ items = @(
        @{ metadata = @{ name = 'shipping-1'; uid = 'uid-1'; labels = @{ app = 'shippingservice'; 'quantumshield.io/network-state' = 'active' } }; status = @{ phase = 'Running'; containerStatuses = @(@{ name = 'server'; image = 'shipping'; ready = $true; restartCount = 0 }) } }
    ) }
    if ((Get-QsReadyPodSnapshot $pods 'shippingservice') -notmatch 'shipping-1\|uid-1\|active\|server:shipping:0') {
        throw 'Ready Pod snapshot self-test failed.'
    }
    Write-Output 'Guarded health-probe rollout self-test passed.'
    exit 0
}

if (!$PSBoundParameters.ContainsKey('Context') -or !$PSBoundParameters.ContainsKey('Deployment')) {
    throw 'Specify both -Context kind-quantumshield and one allowlisted -Deployment.'
}
Assert-QsHealthProbeRolloutTarget $Context $Deployment

$kubeconfig = Join-Path $env:TEMP 'quantumshield-kind-kubeconfig'
if (!(Test-Path -LiteralPath $kubeconfig -PathType Leaf)) {
    throw 'The dedicated local kind kubeconfig is unavailable; refusing rollout.'
}
$env:KUBECONFIG = $kubeconfig
& (Join-Path $PSScriptRoot 'check-local-context.ps1') -Context $Context | Out-Null
$currentContext = @(& kubectl "--kubeconfig=$kubeconfig" config current-context 2>&1)
if ($LASTEXITCODE -ne 0 -or ($currentContext -join '').Trim() -cne $Context) {
    throw 'The dedicated kubeconfig does not select the requested local context; refusing rollout.'
}

$paymentBefore = Get-QsPaymentState $kubeconfig $Context
$deploymentBefore = Get-QsTargetDeployment $kubeconfig $Context $Deployment
$oldTargetPodsJson = @(& kubectl "--kubeconfig=$kubeconfig" "--context=$Context" -n boutique get pods -l "app=$Deployment" -o json 2>&1)
if ($LASTEXITCODE -ne 0 -or !$oldTargetPodsJson) { throw "Could not snapshot '$Deployment' Pods." }
try { $oldTargetPods = ($oldTargetPodsJson -join [Environment]::NewLine) | ConvertFrom-Json }
catch { throw "Could not parse '$Deployment' Pod snapshot." }
$oldTargetFacts = Get-QsReadyPodSnapshot $oldTargetPods $Deployment
$oldTargetUids = @($oldTargetPods.items | ForEach-Object { [string]$_.metadata.uid })

$probeContainer = $deploymentBefore.spec.template.spec.containers[0]
if ($null -eq $probeContainer.readinessProbe -or $null -eq $probeContainer.livenessProbe) {
    throw "Deployment '$Deployment' must already declare readiness and liveness probes."
}
$probeNeedsUpdate = ($probeContainer.readinessProbe.timeoutSeconds -ne 3 -or
    $probeContainer.livenessProbe.timeoutSeconds -ne 3 -or
    $probeContainer.livenessProbe.failureThreshold -ne 5)
$patch = @{
    spec = @{
        template = @{
            spec = @{
                containers = @(@{
                    name = 'server'
                    readinessProbe = @{ timeoutSeconds = 3 }
                    livenessProbe = @{ timeoutSeconds = 3; failureThreshold = 5 }
                })
            }
        }
    }
} | ConvertTo-Json -Depth 10 -Compress

if ($probeNeedsUpdate) {
    $patchFile = Join-Path ([IO.Path]::GetTempPath()) "qshield-health-probe-$([guid]::NewGuid().ToString('N')).json"
    try {
        [IO.File]::WriteAllText($patchFile, $patch, [Text.UTF8Encoding]::new($false))
        $patchOutput = @(& kubectl "--kubeconfig=$kubeconfig" "--context=$Context" -n boutique patch "deployment/$Deployment" --type=strategic --patch-file $patchFile 2>&1)
        if ($LASTEXITCODE -ne 0) { throw "Targeted probe patch failed for '$Deployment': $($patchOutput -join ' ')" }
    } finally {
        if (Test-Path -LiteralPath $patchFile) { Remove-Item -LiteralPath $patchFile -Force -ErrorAction Stop }
    }
    $rolloutOutput = @(& kubectl "--kubeconfig=$kubeconfig" "--context=$Context" -n boutique rollout status "deployment/$Deployment" --timeout=180s 2>&1)
    if ($LASTEXITCODE -ne 0) { throw "Targeted '$Deployment' rollout did not complete: $($rolloutOutput -join ' ')" }
}

$deploymentAfter = Get-QsTargetDeployment $kubeconfig $Context $Deployment
$containerAfter = $deploymentAfter.spec.template.spec.containers[0]
if ($containerAfter.image -cne $probeContainer.image -or
    $containerAfter.readinessProbe.timeoutSeconds -ne 3 -or
    $containerAfter.livenessProbe.timeoutSeconds -ne 3 -or
    $containerAfter.livenessProbe.failureThreshold -ne 5) {
    throw "Deployment '$Deployment' did not retain the exact image and requested probe settings."
}

$newTargetPods = $null
$replacementDeadline = [DateTimeOffset]::UtcNow.AddSeconds(60)
do {
    $newTargetPodsJson = @(& kubectl "--kubeconfig=$kubeconfig" "--context=$Context" -n boutique get pods -l "app=$Deployment" -o json 2>&1)
    if ($LASTEXITCODE -ne 0 -or !$newTargetPodsJson) { throw "Could not verify '$Deployment' replacement Pod." }
    try { $newTargetPods = ($newTargetPodsJson -join [Environment]::NewLine) | ConvertFrom-Json }
    catch { throw "Could not parse '$Deployment' replacement Pod." }
    if ($newTargetPods.items.Count -eq 1) { break }
    if (!$probeNeedsUpdate) { throw "Deployment '$Deployment' has multiple Pods despite its single-replica rollout being stable." }
    Start-Sleep -Seconds 2
} while ([DateTimeOffset]::UtcNow -lt $replacementDeadline)
if ($newTargetPods.items.Count -ne 1) { throw "Deployment '$Deployment' did not converge to exactly one Pod within 60 seconds." }
$newTargetFacts = Get-QsReadyPodSnapshot $newTargetPods $Deployment
if ($probeNeedsUpdate -and $newTargetPods.items[0].metadata.uid -in $oldTargetUids) {
    throw "Deployment '$Deployment' did not replace exactly its own single Pod."
}

$sliceJson = @(& kubectl "--kubeconfig=$kubeconfig" "--context=$Context" -n boutique get endpointslices -l "kubernetes.io/service-name=$Deployment" -o json 2>&1)
if ($LASTEXITCODE -ne 0 -or !$sliceJson) { throw "Could not inspect '$Deployment' EndpointSlices." }
try { $slices = ($sliceJson -join [Environment]::NewLine) | ConvertFrom-Json }
catch { throw "Could not parse '$Deployment' EndpointSlices." }
$readyServiceEndpoints = @($slices.items | ForEach-Object { $_.endpoints } | Where-Object { $_.conditions.ready -eq $true })
if ($readyServiceEndpoints.Count -ne 1 -or $readyServiceEndpoints[0].targetRef.uid -cne $newTargetPods.items[0].metadata.uid) {
    throw "Service '$Deployment' does not select only the new Ready Pod."
}

$stableDeadline = [DateTimeOffset]::UtcNow.AddSeconds($StableSeconds)
while ([DateTimeOffset]::UtcNow -lt $stableDeadline) {
    Start-Sleep -Seconds 10
    $currentTargetJson = @(& kubectl "--kubeconfig=$kubeconfig" "--context=$Context" -n boutique get pods -l "app=$Deployment" -o json 2>&1)
    if ($LASTEXITCODE -ne 0 -or !$currentTargetJson) { throw "Could not recheck '$Deployment' during its stability window." }
    try { $currentTarget = ($currentTargetJson -join [Environment]::NewLine) | ConvertFrom-Json }
    catch { throw "Could not parse '$Deployment' during its stability window." }
    $currentFacts = Get-QsReadyPodSnapshot $currentTarget $Deployment
    if ($currentFacts -cne $newTargetFacts) { throw "'$Deployment' Pod identity or restart count changed during the stability window." }

    $currentSliceJson = @(& kubectl "--kubeconfig=$kubeconfig" "--context=$Context" -n boutique get endpointslices -l "kubernetes.io/service-name=$Deployment" -o json 2>&1)
    if ($LASTEXITCODE -ne 0 -or !$currentSliceJson) { throw "Could not recheck '$Deployment' EndpointSlices during its stability window." }
    try { $currentSlices = ($currentSliceJson -join [Environment]::NewLine) | ConvertFrom-Json }
    catch { throw "Could not parse '$Deployment' EndpointSlices during its stability window." }
    $readyServiceEndpoints = @($currentSlices.items | ForEach-Object { $_.endpoints } | Where-Object { $_.conditions.ready -eq $true })
    if ($readyServiceEndpoints.Count -ne 1 -or $readyServiceEndpoints[0].targetRef.uid -cne $newTargetPods.items[0].metadata.uid) {
        throw "Service '$Deployment' stopped selecting only the stable Ready Pod during the stability window."
    }

    $paymentCurrent = Get-QsPaymentState $kubeconfig $Context
    if ($paymentCurrent.Facts -cne $paymentBefore.Facts) {
        throw 'Payment Pod UID, state, image or restart count changed; stop and preserve the current evidence.'
    }
}

Write-Output "PASS: '$Deployment' probe settings stable for $StableSeconds seconds; image unchanged; readiness timeout=3s; liveness timeout=3s/failureThreshold=5."
Write-Output 'PASS: paymentservice active/quarantined Pod identities, images, endpoint isolation and restart counts are unchanged.'
