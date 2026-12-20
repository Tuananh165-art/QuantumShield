$ErrorActionPreference = 'Stop'
$output = & (Join-Path $PSScriptRoot 'probe-pqc-handshake.ps1') -SelfTest
if (($output | Out-String) -notmatch 'PQC handshake probe fixture tests passed\.') {
    throw 'PQC handshake probe self-tests failed.'
}
$guide = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\docs\guides\02-onprem-setup-guide.md') -Raw
$handshakeSource = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'probe-pqc-handshake.ps1') -Raw
$deploymentSource = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'probe-pqc-deployment.ps1') -Raw
$issuerSource = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'issue_readiness_report.py') -Raw
if ($guide.Contains("openssl list -tls1_3 -tls-groups | Select-String '^X25519MLKEM768$'") -or
    !$guide.Contains("-notmatch '(?:^|:)X25519MLKEM768(?:$|:)'") -or
    !$guide.Contains('$LASTEXITCODE -ne 0')) {
    throw 'The operator guide must detect X25519MLKEM768 in OpenSSL colon-delimited output and check the command exit code.'
}
foreach ($required in @('DockerImage', 'image inspect', 'quantumshield/pqc-nginx:local-v1', 'sha256:[0-9a-f]{64}',
        'host.docker.internal', '--network', 'bridge', '--read-only', '--cap-drop', 'no-new-privileges', 'client_image_id')) {
    if (!$handshakeSource.Contains($required)) { throw "Handshake probe omitted containerized OpenSSL boundary: $required" }
}
if ($handshakeSource -match '(?im)docker\s+(pull|build)\b' -or
    !$deploymentSource.Contains('-DockerImage') -or
    !$deploymentSource.Contains('quantumshield.pqc-deployment-evidence.v2') -or
    !$deploymentSource.Contains('tls_client_image_id') -or
    !$issuerSource.Contains('quantumshield.pqc-deployment-evidence.v2') -or
    !$issuerSource.Contains('tls_client_image_id')) {
    throw 'Containerized handshake provenance must be image-pinned, recorded, and required by the readiness issuer without pulling/building.'
}
Write-Output 'PQC handshake probe fixture tests passed.'
