$ErrorActionPreference = 'Stop'
$publisher = Join-Path $PSScriptRoot 'publish-aws-ecr-images.ps1'
$output = & $publisher -SelfTest
if (($output | Out-String) -notmatch 'AWS ECR scan gate self-tests passed\.') {
    throw 'AWS ECR publisher self-tests failed.'
}
$publisherSource = Get-Content -LiteralPath $publisher -Raw
if (!$publisherSource.Contains('DOCKER_CONFIG') -or
    !$publisherSource.Contains('HELM_REGISTRY_CONFIG') -or
    !$publisherSource.Contains('[IO.Path]::GetTempPath()') -or
    !$publisherSource.Contains('[IO.File]::SetUnixFileMode($authConfigRoot, $ownerOnly)') -or
    !$publisherSource.Contains('$authDirectoryAcl.SetAccessRuleProtection($true, $false)') -or
    !$publisherSource.Contains('[Security.Principal.WindowsIdentity]::GetCurrent().User') -or
    !$publisherSource.Contains("@('auths', 'credsStore', 'credHelpers')") -or
    !$publisherSource.Contains("@('contexts', 'buildx')") -or
    !$publisherSource.Contains('Remove-Item -LiteralPath $resolvedAuthConfigRoot -Recurse -Force') -or
    !$publisherSource.Contains('[IO.Path]::GetDirectoryName($resolvedAuthConfigRoot)') -or
    !$publisherSource.Contains('[IO.FileAttributes]::ReparsePoint') -or
    !$publisherSource.Contains('docker buildx imagetools create --prefer-index=false') -or
    !$publisherSource.Contains('docker buildx imagetools inspect --raw $argocdSourceDigestImage') -or
    !$publisherSource.Contains('docker buildx version')) {
    throw 'ECR publisher must keep Docker and Helm registry login state in a removed temporary configuration root.'
}
$chartTemplate = $publisherSource.IndexOf('helm template kyverno $chartPackage --namespace kyverno --include-crds')
$chartScan = $publisherSource.IndexOf('trivy config --skip-check-update --severity HIGH,CRITICAL --exit-code 1 --format table $chartRenderedManifest')
$chartPush = $publisherSource.IndexOf('helm push $chartPackage')
if (!$publisherSource.Contains("`$trivyVersion = '0.61.1'") -or
    !$publisherSource.Contains("`$requiredCommands = @('terraform', 'aws', 'docker', 'cosign', 'helm', 'trivy')") -or
    !$publisherSource.Contains("if (`$Publish) { `$requiredCommands += @('skaffold', 'git') }") -or
    !$publisherSource.Contains("`$trivyVersionOutput = & trivy --version 2>&1") -or
    !$publisherSource.Contains('(?m)^Version:\s*$([regex]::Escape($trivyVersion))\s*$') -or
    $chartTemplate -lt 0 -or $chartScan -lt $chartTemplate -or $chartPush -lt $chartScan) {
    throw 'The pinned Kyverno Helm chart must render and pass the pinned Trivy HIGH/CRITICAL config scan before ECR push.'
}
$temporaryConfigSetup = $publisherSource.IndexOf('New-Item -ItemType Directory -Path $authConfigRoot')
$temporaryConfigTry = $publisherSource.LastIndexOf('try {', $temporaryConfigSetup)
$helmLogin = $publisherSource.IndexOf('helm registry login')
$dockerLogin = $publisherSource.IndexOf('docker login')
$authCleanup = $publisherSource.LastIndexOf('} finally {')
$cleanupPathGuard = $publisherSource.IndexOf('[string]::Equals([IO.Path]::GetDirectoryName($resolvedAuthConfigRoot), $temporaryDirectory')
$cleanupDelete = $publisherSource.IndexOf('Remove-Item -LiteralPath $resolvedAuthConfigRoot -Recurse -Force')
if ($temporaryConfigSetup -lt 0 -or $temporaryConfigTry -lt 0 -or $temporaryConfigTry -ge $temporaryConfigSetup -or
    $helmLogin -lt $temporaryConfigSetup -or
    $dockerLogin -lt $temporaryConfigSetup -or $authCleanup -lt $dockerLogin -or
    $cleanupPathGuard -lt $authCleanup -or $cleanupDelete -lt $cleanupPathGuard) {
    throw 'ECR publisher must scope both registry logins to the temporary config and guard cleanup in the enclosing finally block.'
}
Write-Output 'AWS ECR publisher fixture tests passed.'
