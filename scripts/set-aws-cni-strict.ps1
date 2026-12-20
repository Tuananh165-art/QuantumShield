[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory)] [string] $ClusterName,
    [Parameter(Mandatory)] [string] $Context,
    [Parameter(Mandatory)] [string] $Region,
    [Parameter(Mandatory)] [string] $ExpectedAccountId
)

$ErrorActionPreference = 'Stop'

$verifier = Join-Path $PSScriptRoot 'check-aws-cni-strict.ps1'
& $verifier -ClusterName $ClusterName -Context $Context -Region $Region -ExpectedAccountId $ExpectedAccountId -PreflightOnly

$kubectl = Get-Command kubectl -CommandType Application -ErrorAction SilentlyContinue
if (!$kubectl) { throw 'kubectl is required to enable strict NetworkPolicy enforcement.' }

& $kubectl.Source "--context=$Context" -n kube-system set env daemonset/aws-node --containers=aws-node NETWORK_POLICY_ENFORCING_MODE=strict *> $null
if ($LASTEXITCODE -ne 0) { throw 'kubectl could not set strict mode on the requested aws-node DaemonSet.' }

& $kubectl.Source "--context=$Context" -n kube-system rollout status daemonset/aws-node --timeout=5m *> $null
if ($LASTEXITCODE -ne 0) { throw 'aws-node did not complete its strict-mode rollout within five minutes.' }

& $verifier -ClusterName $ClusterName -Context $Context -Region $Region -ExpectedAccountId $ExpectedAccountId
if ($LASTEXITCODE -ne 0) { throw 'The post-rollout AWS CNI strict-mode verification failed.' }
