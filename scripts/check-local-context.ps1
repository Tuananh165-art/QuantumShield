[CmdletBinding(PositionalBinding = $false)]
param([string] $Context)

$ErrorActionPreference = 'Stop'
$localContexts = 'docker-desktop', 'kind-quantumshield', 'k3d-quantumshield', 'k3s-local', 'minikube'
if (!$PSBoundParameters.ContainsKey('Context') -or $Context -cnotin $localContexts) {
    throw "Specify -Context explicitly. Allowed local contexts: $($localContexts -join ', ')."
}

# Inspect only the selected endpoint and credential mechanism; this does not contact the API or execute a credential plugin.
$entry = & kubectl config view "--context=$Context" --minify -o 'jsonpath={.clusters[0]}'
if ($LASTEXITCODE -ne 0 -or !$entry) { throw 'Could not inspect the selected kubeconfig context.' }
$execCredential = & kubectl config view "--context=$Context" --minify -o 'jsonpath={.users[0].user.exec.command}'
if ($LASTEXITCODE -ne 0) { throw 'Could not inspect the selected kubeconfig credential mechanism.' }
$authProvider = & kubectl config view "--context=$Context" --minify -o "jsonpath={.users[0].user['auth-provider'].name}"
if ($LASTEXITCODE -ne 0) { throw 'Could not inspect the selected kubeconfig credential mechanism.' }
$staticCredentialQuery = "jsonpath={.users[?(@.user.token!='')].name}{.users[?(@.user.tokenFile!='')].name}{.users[?(@.user.username!='')].name}{.users[?(@.user.password!='')].name}"
$staticCredential = & kubectl config view "--context=$Context" --minify -o $staticCredentialQuery
if ($LASTEXITCODE -ne 0) { throw 'Could not inspect the selected kubeconfig credential mechanism.' }
if (![string]::IsNullOrWhiteSpace([string]$execCredential) -or
    ![string]::IsNullOrWhiteSpace([string]$authProvider) -or
    ![string]::IsNullOrWhiteSpace([string]$staticCredential)) {
    throw 'The selected local context must not use an exec plugin, external auth provider, token or basic auth.'
}
$selected = $entry | ConvertFrom-Json
$localClusterConfig = $selected.cluster
$server = $null
$localHosts = 'localhost', '127.0.0.1', '[::1]'
if ($Context -ceq 'docker-desktop') { $localHosts += 'kubernetes.docker.internal' }
$hostPattern = ($localHosts | ForEach-Object { [regex]::Escape($_) }) -join '|'
if (!$selected.name -or $selected.name -match '(?i)(gke_|eks[:_-]|amazonaws\.|arn:aws:)' -or
    $localClusterConfig.'proxy-url' -or $localClusterConfig.'tls-server-name' -or $localClusterConfig.'insecure-skip-tls-verify' -or
    $localClusterConfig.server -notmatch "\Ahttps://($hostPattern)(:[1-9][0-9]{0,4})?/?\z" -or
    ![Uri]::TryCreate([string]$localClusterConfig.server, [UriKind]::Absolute, [ref]$server)) {
    throw "The selected cluster is not an allowed local HTTPS Kubernetes endpoint (context '$($selected.name)', server '$($localClusterConfig.server)')."
}

Write-Output "Local context $Context uses $($server.AbsoluteUri)"
