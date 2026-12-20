[CmdletBinding(PositionalBinding = $false)]
param([Parameter(Mandatory)][string] $Context)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$contextJson = @(& kubectl "--context=$Context" config view --minify -o json 2>&1)
if ($LASTEXITCODE -ne 0) { throw "Could not inspect explicit kubeconfig context: $($contextJson -join ' ')" }
$selected = ($contextJson -join "`n") | ConvertFrom-Json
if (!$selected.clusters -or $selected.clusters.Count -ne 1) { throw 'The selected context has no unique kubeconfig cluster.' }
$cluster = $selected.clusters[0].cluster
$server = [Uri]::new([string]$cluster.server)
if ($cluster.'proxy-url' -or $cluster.'tls-server-name' -or $cluster.'insecure-skip-tls-verify' -or
    $server.Scheme -cne 'https' -or $server.Host -notmatch '\.eks\.amazonaws\.com$') {
    throw 'The selected context is not a direct HTTPS AWS EKS endpoint.'
}

function Invoke-QsAdmissionDryRun([string] $Fixture, [string] $Name) {
    $manifest = [IO.File]::ReadAllText((Join-Path $root $Fixture)).Replace(
        'qshield-admission-probe-placeholder', $Name
    )
    $oldErrorPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = @($manifest | & kubectl "--context=$Context" create --dry-run=server -f - 2>&1)
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $oldErrorPreference
    }
    return @{ ExitCode = $exitCode; Output = ($output -join "`n") }
}

$suffix = [guid]::NewGuid().ToString('N')
$tagOnly = Invoke-QsAdmissionDryRun 'kustomize/security/kyverno/acceptance/tag-only-pod.yaml' "qshield-tag-$suffix"
if ($tagOnly.ExitCode -eq 0 -or $tagOnly.Output -notmatch '(?i)require-image-digest|Pin each regular') {
    throw 'The tag-only image was not rejected by require-image-digest.'
}

$digestPinned = Invoke-QsAdmissionDryRun 'kustomize/security/kyverno/acceptance/digest-pinned-pod.yaml' "qshield-digest-$suffix"
if ($digestPinned.ExitCode -ne 0) {
    throw "The digest-pinned non-root Pod was rejected: $($digestPinned.Output)"
}

$ContainmentIdentity = 'system:serviceaccount:security-ops:containment-mcp'
$impersonation = @(& kubectl "--context=$Context" auth can-i impersonate serviceaccounts `
    --resource-name=containment-mcp -n security-ops 2>&1)
if ($LASTEXITCODE -ne 0 -or ($impersonation -join '').Trim() -cne 'yes') {
    throw "The current identity cannot impersonate containment-mcp for admission verification: $($impersonation -join ' ')"
}

function Get-QsReadyPod([string] $Selector) {
    $output = @(& kubectl "--context=$Context" get pods -n boutique -l $Selector -o json 2>&1)
    if ($LASTEXITCODE -ne 0) { throw "Could not find admission-probe Pod: $($output -join ' ')" }
    $list = ($output -join "`n") | ConvertFrom-Json
    foreach ($pod in $list.items) {
        $ready = @($pod.status.conditions | Where-Object { $_.type -eq 'Ready' -and $_.status -eq 'True' }).Count -eq 1
        if ($pod.status.phase -eq 'Running' -and $ready) { return $pod }
    }
    throw "No Ready Pod matches $Selector in boutique."
}

function Invoke-QsContainmentDryRun($Pod, [bool] $ExpectSuccess, [bool] $ChangeImage) {
    $patch = @(
        [ordered]@{ op = 'test'; path = '/metadata/uid'; value = $Pod.metadata.uid },
        [ordered]@{ op = 'test'; path = '/metadata/resourceVersion'; value = $Pod.metadata.resourceVersion },
        [ordered]@{ op = 'test'; path = '/metadata/labels/quantumshield.io~1network-state'; value = 'active' },
        [ordered]@{ op = 'replace'; path = '/metadata/labels/quantumshield.io~1network-state'; value = 'quarantined' }
    )
    if ($ChangeImage) {
        $image = [string]$Pod.spec.containers[0].image
        if ($image -notmatch '@sha256:[0-9a-f]{64}$') { throw 'The selected Pod does not have a digest-pinned image.' }
        $last = if ($image.EndsWith('0')) { '1' } else { '0' }
        $patch += [ordered]@{
            op = 'replace'; path = '/spec/containers/0/image'
            value = $image.Substring(0, $image.Length - 1) + $last
        }
    }
    $patchJson = ConvertTo-Json -InputObject $patch -Compress -Depth 8
    $output = @(& kubectl "--context=$Context" patch "pod/$($Pod.metadata.name)" -n boutique `
        --type=json --patch $patchJson --dry-run=server "--as=$ContainmentIdentity" 2>&1)
    $exitCode = $LASTEXITCODE
    $text = $output -join "`n"
    if ($ExpectSuccess -and $exitCode -ne 0) { throw "Approved paymentservice state patch was rejected: $text" }
    if (!$ExpectSuccess -and ($exitCode -eq 0 -or $text -notmatch 'protect-network-state')) {
        throw "Kyverno did not reject the forbidden containment patch: $text"
    }
}

$payment = Get-QsReadyPod 'app=paymentservice,quantumshield.io/network-state=active'
$frontend = Get-QsReadyPod 'app=frontend,quantumshield.io/network-state=active'
Invoke-QsContainmentDryRun $payment $true $false
Invoke-QsContainmentDryRun $payment $false $true
Invoke-QsContainmentDryRun $frontend $false $false

Write-Output 'PASS: Kyverno blocked tag-only images, admitted digest-pinned Pods and an exact paymentservice state patch, and rejected Pod-spec and non-paymentservice mutations. All checks used server-side dry-run.'
