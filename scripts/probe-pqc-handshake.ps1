[CmdletBinding(PositionalBinding = $false)]
param(
    [string] $Server = '127.0.0.1',
    [int] $Port = 8443,
    [string] $CaFile,
    [string] $DockerImage,
    [switch] $SelfTest,
    [switch] $ReturnEvidence,
    [switch] $AllowEphemeralLoopbackPort
)

$ErrorActionPreference = 'Stop'

function Assert-LoopbackEndpoint([string] $Address, [int] $EndpointPort, [bool] $AllowEphemeral = $false) {
    $portAllowed = $EndpointPort -eq 8443 -or ($AllowEphemeral -and $EndpointPort -ge 49152 -and $EndpointPort -le 65535)
    if ($Address -cnotin @('localhost', '127.0.0.1', '[::1]') -or !$portAllowed) {
        throw 'PQC handshake probe only connects to loopback port 8443 or an explicitly allowed ephemeral loopback port.'
    }
}

function Assert-HybridHandshake([int] $ExitCode, [string] $Output) {
    if ($ExitCode -ne 0 -or $Output -notmatch '(?im)^Verification: OK\s*$' -or
        $Output -match '(?i)Verification error' -or
        $Output -notmatch 'Negotiated TLS1\.3 group:\s*X25519MLKEM768') {
        throw 'Hybrid TLS handshake did not verify the certificate and negotiate X25519MLKEM768.'
    }
}

function Assert-ClassicalRejected([int] $ExitCode, [string] $Output) {
    if ($ExitCode -eq 0 -or $Output -match 'Negotiated TLS1\.3 group:' -or
        $Output -notmatch '(?i)(alert handshake failure|tlsv1 alert.*handshake failure|no suitable key share)') {
        throw 'Classical-only TLS handshake unexpectedly succeeded.'
    }
}

function Test-HybridGroupAvailable([string] $Groups) {
    return $Groups -match '(?m)(?:^|:)X25519MLKEM768(?:$|:)'
}

if ($SelfTest) {
    Assert-LoopbackEndpoint 'localhost' 8443
    Assert-LoopbackEndpoint '127.0.0.1' 53123 $true
    $remoteRejected = $false
    try { Assert-LoopbackEndpoint 'example.com' 8443 } catch { $remoteRejected = $true }
    if (!$remoteRejected) { throw 'Self-test allowed a remote target.' }
    $unexpectedPortRejected = $false
    try { Assert-LoopbackEndpoint '127.0.0.1' 53123 } catch { $unexpectedPortRejected = $true }
    if (!$unexpectedPortRejected) { throw 'Self-test allowed an ephemeral port without the explicit switch.' }
    $outOfRangePortRejected = $false
    try { Assert-LoopbackEndpoint '127.0.0.1' 49151 $true } catch { $outOfRangePortRejected = $true }
    if (!$outOfRangePortRejected) { throw 'Self-test allowed an out-of-range ephemeral port.' }
    Assert-HybridHandshake 0 "Verification: OK`nNegotiated TLS1.3 group: X25519MLKEM768"
    $hybridRejected = $false
    try { Assert-HybridHandshake 0 "Verification: OK`nNegotiated TLS1.3 group: X25519" } catch { $hybridRejected = $true }
    if (!$hybridRejected) { throw 'Self-test accepted the wrong hybrid group.' }
    $unverifiedAccepted = $false
    try { Assert-HybridHandshake 0 "Negotiated TLS1.3 group: X25519MLKEM768" } catch { $unverifiedAccepted = $true }
    if (!$unverifiedAccepted) { throw 'Self-test accepted hybrid negotiation without certificate verification.' }
    Assert-ClassicalRejected 1 'tlsv1 alert handshake failure'
    $classicalAccepted = $false
    try { Assert-ClassicalRejected 0 'Negotiated TLS1.3 group: X25519' } catch { $classicalAccepted = $true }
    if (!$classicalAccepted) { throw 'Self-test accepted a classical-only handshake.' }
    $unreachableRejected = $false
    try { Assert-ClassicalRejected 1 'Connection refused' } catch { $unreachableRejected = $true }
    if (!$unreachableRejected) { throw 'Self-test counted a connection failure as a successful classical refusal.' }
    if (!(Test-HybridGroupAvailable 'secp256r1:x25519:X25519MLKEM768:MLKEM768') -or
        (Test-HybridGroupAvailable 'X25519MLKEM768-FAKE')) {
        throw 'Self-test did not match OpenSSL TLS group-list formats exactly.'
    }
    Write-Output 'PQC handshake probe fixture tests passed.'
    return
}

Assert-LoopbackEndpoint $Server $Port ([bool]$AllowEphemeralLoopbackPort)
if ([string]::IsNullOrWhiteSpace($CaFile) -or !(Test-Path -LiteralPath $CaFile -PathType Leaf)) {
    throw 'A local CA certificate file is required to verify the PQC endpoint certificate.'
}
$CaFile = (Resolve-Path -LiteralPath $CaFile).Path
$openssl = Get-Command openssl -ErrorAction SilentlyContinue
$script:ClientImageId = $null
$script:OpenSsl = $openssl
$script:Docker = $null
if (!$openssl) {
    $script:Docker = Get-Command docker -ErrorAction SilentlyContinue
    if (!$script:Docker -or [string]::IsNullOrWhiteSpace($DockerImage)) {
        throw 'OpenSSL 3.5+ is unavailable; provide a cached DockerImage and Docker CLI for the isolated client fallback.'
    }
    if ($DockerImage -cnotmatch '^(quantumshield/pqc-nginx:local-v1|sha256:[0-9a-f]{64})$') {
        throw 'DockerImage must be the local QuantumShield PQC image tag or an immutable SHA-256 image ID.'
    }
    $oldPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $inspectOutput = @(& $script:Docker.Source image inspect $DockerImage --format '{{.Id}}' 2>&1)
        $inspectExitCode = $LASTEXITCODE
    } finally { $ErrorActionPreference = $oldPreference }
    if ($inspectExitCode -ne 0) { throw 'The explicit PQC client image is not cached; no pull or build was attempted.' }
    $script:ClientImageId = ([string]$inspectOutput[-1]).Trim()
    if ($script:ClientImageId -notmatch '^sha256:[0-9a-f]{64}$') { throw 'Docker did not return an immutable PQC client image ID.' }
}

function Invoke-QsOpenSsl([string[]] $Arguments) {
    $oldPreference = $ErrorActionPreference
    try {
        # Windows PowerShell 5.1 turns native stderr into a terminating
        # NativeCommandError when the caller uses $ErrorActionPreference=Stop.
        # OpenSSL writes normal connection diagnostics to stderr, including for
        # successful handshakes, so capture both streams and inspect its exit code.
        $ErrorActionPreference = 'Continue'
        if ($script:ClientImageId) {
            $caPath = '/run/qshield-ca.crt'
            $mount = "type=bind,source=$CaFile,target=$caPath,readonly"
            $dockerArguments = @(
                'run', '--rm', '--network', 'bridge', '--add-host', 'host.docker.internal:host-gateway',
                '--read-only', '--pids-limit', '64', '--cpus', '1', '--memory', '128m',
                '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
                '--tmpfs', '/tmp:rw,nosuid,nodev,uid=101,gid=101,mode=0700,size=16m',
                '--mount', $mount, '--user', '101:101', $script:ClientImageId, 'openssl'
            )
            $mappedArguments = @($Arguments | ForEach-Object {
                if ($_ -ceq ('127.0.0.1:' + $Port)) { 'host.docker.internal:' + $Port }
                elseif ($_ -ceq $CaFile) { $caPath }
                else { $_ }
            })
            $allArguments = $dockerArguments + $mappedArguments
            $output = @(& $script:Docker.Source @allArguments 2>&1)
        } else {
            $output = @(& $script:OpenSsl.Source @Arguments 2>&1)
        }
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $oldPreference
    }
    return [pscustomobject]@{ ExitCode = $exitCode; Output = ($output -join "`n") }
}

$groupResult = Invoke-QsOpenSsl @('list', '-tls1_3', '-tls-groups')
$groups = $groupResult.Output
if ($groupResult.ExitCode -ne 0 -or !(Test-HybridGroupAvailable $groups)) {
    throw 'The local OpenSSL client does not support X25519MLKEM768.'
}

function Invoke-Handshake([string] $Group) {
    $connectHost = if ($script:ClientImageId) { 'host.docker.internal' } else { $Server }
    return Invoke-QsOpenSsl @('s_client', '-connect', "$connectHost`:$Port", '-tls1_3', '-brief', '-no-interactive',
        '-servername', 'localhost', '-verify', '3', '-verify_return_error', '-verify_hostname', 'localhost',
        '-CAfile', $CaFile, '-groups', $Group)
}

$hybrid = Invoke-Handshake 'X25519MLKEM768'
Assert-HybridHandshake $hybrid.ExitCode $hybrid.Output
$classical = Invoke-Handshake 'X25519'
Assert-ClassicalRejected $classical.ExitCode $classical.Output
if ($ReturnEvidence) {
    function Get-QsTextSha256([string] $Value) {
        $bytes = [Text.UTF8Encoding]::new($false).GetBytes($Value)
        $sha = [Security.Cryptography.SHA256]::Create()
        try { return [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant() }
        finally { $sha.Dispose() }
    }
    return [pscustomobject]@{
        schema = 'quantumshield.pqc-handshake-evidence.v2'
        scope = 'loopback_handshake_unbound'
        status = 'PASS'
        protocol = 'TLSv1.3'
        hostname = 'localhost'
        certificate_chain_verified = $true
        certificate_sha256 = (Get-FileHash -LiteralPath $CaFile -Algorithm SHA256).Hash.ToLowerInvariant()
        hybrid_group = 'X25519MLKEM768'
        hybrid_output_sha256 = Get-QsTextSha256 $hybrid.Output
        classical_group = 'X25519'
        classical_only_rejected = $true
        classical_output_sha256 = Get-QsTextSha256 $classical.Output
        client_image_id = $script:ClientImageId
        observed_at_utc = [DateTimeOffset]::UtcNow.ToString('o')
    }
}
Write-Output 'PASS: TLS 1.3 negotiated X25519MLKEM768; classical-only X25519 was rejected.'
