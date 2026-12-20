[CmdletBinding()]
param([switch] $SelfTest)

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$terraformRoot = Join-Path $repoRoot 'terraform/aws/02-ephemeral-eks'
$policyPath = Join-Path $repoRoot 'kustomize/overlays/aws/forensics-s3-egress.yaml'
$ebsPolicyPath = Join-Path $repoRoot 'kustomize/overlays/aws/ebs-csi-egress.yaml'

function Test-PrivateIpv4([string] $Address) {
    $parsed = $null
    if (![System.Net.IPAddress]::TryParse($Address, [ref]$parsed) -or
        $parsed.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { return $false }
    $bytes = $parsed.GetAddressBytes()
    return ($bytes[0] -eq 10) -or
        ($bytes[0] -eq 172 -and $bytes[1] -ge 16 -and $bytes[1] -le 31) -or
        ($bytes[0] -eq 192 -and $bytes[1] -eq 168)
}

function Assert-QsEndpointNetworkInterface([object] $Interface, [string] $EndpointId, [string] $VpcId, [string[]] $SubnetIds) {
    if ($Interface.InterfaceType -cne 'vpc_endpoint' -or
        $Interface.RequesterManaged -ne $true -or
        $Interface.Description -cne "VPC Endpoint Interface $EndpointId" -or
        $Interface.VpcId -cne $VpcId -or
        $Interface.SubnetId -cnotin $SubnetIds -or
        !(Test-PrivateIpv4 ([string]$Interface.PrivateIpAddress))) {
        throw "Network interface $($Interface.NetworkInterfaceId) does not belong to the expected private VPC endpoint."
    }
}

function Assert-QsEndpointInterfaceCoverage([string[]] $ExpectedSubnetIds, [object[]] $Interfaces) {
    $interfaceIds = @($Interfaces | ForEach-Object { $_.NetworkInterfaceId } | Sort-Object -Unique)
    $subnetIds = @($Interfaces | ForEach-Object { $_.SubnetId } | Sort-Object -Unique)
    if ($Interfaces.Count -ne $ExpectedSubnetIds.Count -or
        $interfaceIds.Count -ne $ExpectedSubnetIds.Count -or
        (Compare-Object @($ExpectedSubnetIds | Sort-Object -Unique) $subnetIds)) {
        throw 'Each selected worker subnet must have exactly one verified VPC endpoint interface.'
    }
}

function New-ForensicsEgressPolicy([string[]] $S3PrivateIps, [string[]] $StsPrivateIps, [string] $Region) {
    if ($Region -notmatch '\A[a-z0-9-]{3,32}\z') { throw 'AWS region is invalid.' }
    foreach ($entry in @(@{ Name = 'S3'; Addresses = $S3PrivateIps }, @{ Name = 'STS'; Addresses = $StsPrivateIps })) {
        $addresses = @($entry.Addresses | Sort-Object -Unique)
        if (!$addresses.Count -or $addresses.Count -gt 8) { throw "$($entry.Name) endpoint IP count is empty or exceeds the safe bound." }
        foreach ($address in $addresses) {
            if (!(Test-PrivateIpv4 $address)) { throw "$($entry.Name) endpoint address is not a private IPv4 address: $address" }
        }
    }
    $allIps = @($S3PrivateIps + $StsPrivateIps | Sort-Object -Unique)
    if ($allIps.Count -ne (@($S3PrivateIps | Sort-Object -Unique).Count + @($StsPrivateIps | Sort-Object -Unique).Count)) {
        throw 'S3 and STS endpoint IP sets overlap.'
    }

    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add('apiVersion: networking.k8s.io/v1')
    $lines.Add('kind: NetworkPolicy')
    $lines.Add('metadata:')
    $lines.Add('  name: forensics-s3-egress')
    $lines.Add('  namespace: security-ops')
    $lines.Add('  annotations:')
    $lines.Add("    quantumshield.io/aws-region: `"$Region`"")
    $lines.Add('spec:')
    $lines.Add('  podSelector:')
    $lines.Add('    matchLabels: {app: forensics-mcp, quantumshield.io/network-state: active}')
    $lines.Add('  policyTypes: [Egress]')
    $lines.Add('  egress:')
    $lines.Add('  - to:')
    $lines.Add('    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: kube-system}}')
    $lines.Add('      podSelector: {matchLabels: {k8s-app: kube-dns}}')
    $lines.Add('    ports: [{protocol: UDP, port: 53}, {protocol: TCP, port: 53}]')
    $lines.Add('  - to:')
    foreach ($ip in $allIps) { $lines.Add("    - ipBlock: {cidr: $ip/32}") }
    $lines.Add('    ports: [{protocol: TCP, port: 443}]')
    return ($lines -join "`n") + "`n"
}

function New-EbsCsiEgressPolicy([string[]] $Ec2PrivateIps, [string[]] $StsPrivateIps, [string] $Region) {
    if ($Region -notmatch '\A[a-z0-9-]{3,32}\z') { throw 'AWS region is invalid.' }
    foreach ($entry in @(@{ Name = 'EC2'; Addresses = $Ec2PrivateIps }, @{ Name = 'STS'; Addresses = $StsPrivateIps })) {
        $addresses = @($entry.Addresses | Sort-Object -Unique)
        if (!$addresses.Count -or $addresses.Count -gt 8) { throw "$($entry.Name) endpoint IP count is empty or exceeds the safe bound." }
        foreach ($address in $addresses) {
            if (!(Test-PrivateIpv4 $address)) { throw "$($entry.Name) endpoint address is not a private IPv4 address: $address" }
        }
    }
    $allIps = @($Ec2PrivateIps + $StsPrivateIps | Sort-Object -Unique)
    if ($allIps.Count -ne (@($Ec2PrivateIps | Sort-Object -Unique).Count + @($StsPrivateIps | Sort-Object -Unique).Count)) {
        throw 'EC2 and STS endpoint IP sets overlap.'
    }

    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add('apiVersion: networking.k8s.io/v1')
    $lines.Add('kind: NetworkPolicy')
    $lines.Add('metadata:')
    $lines.Add('  name: ebs-csi-egress')
    $lines.Add('  namespace: kube-system')
    $lines.Add('  annotations:')
    $lines.Add("    quantumshield.io/aws-region: `"$Region`"")
    $lines.Add('spec:')
    $lines.Add('  podSelector:')
    $lines.Add('    matchLabels: {app: ebs-csi-controller, app.kubernetes.io/name: aws-ebs-csi-driver}')
    $lines.Add('  policyTypes: [Egress]')
    $lines.Add('  egress:')
    $lines.Add('  - to:')
    $lines.Add('    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: kube-system}}')
    $lines.Add('      podSelector: {matchLabels: {k8s-app: kube-dns}}')
    $lines.Add('    ports: [{protocol: UDP, port: 53}, {protocol: TCP, port: 53}]')
    $lines.Add('  - to:')
    $lines.Add('    - ipBlock: {cidr: 10.96.0.1/32}')
    $lines.Add('    ports: [{protocol: TCP, port: 443}]')
    $lines.Add('  - to:')
    foreach ($ip in $allIps) { $lines.Add("    - ipBlock: {cidr: $ip/32}") }
    $lines.Add('    ports: [{protocol: TCP, port: 443}]')
    return ($lines -join "`n") + "`n"
}

if ($SelfTest) {
    $endpointInterface = [pscustomobject]@{
        NetworkInterfaceId = 'eni-0123456789abcdef0'; InterfaceType = 'vpc_endpoint'; RequesterManaged = $true
        Description = 'VPC Endpoint Interface vpce-0123456789abcdef0'; VpcId = 'vpc-0123456789abcdef0'
        SubnetId = 'subnet-0123456789abcdef0'; PrivateIpAddress = '10.42.1.10'
    }
    Assert-QsEndpointNetworkInterface $endpointInterface 'vpce-0123456789abcdef0' 'vpc-0123456789abcdef0' @('subnet-0123456789abcdef0')
    $secondEndpointInterface = $endpointInterface.PSObject.Copy()
    $secondEndpointInterface.NetworkInterfaceId = 'eni-1123456789abcdef0'
    $secondEndpointInterface.SubnetId = 'subnet-1123456789abcdef0'
    Assert-QsEndpointInterfaceCoverage @('subnet-0123456789abcdef0', 'subnet-1123456789abcdef0') @($endpointInterface, $secondEndpointInterface)
    foreach ($coverageCase in @('missing-subnet', 'duplicate-subnet')) {
        $invalidCoverage = @($endpointInterface)
        if ($coverageCase -eq 'duplicate-subnet') { $invalidCoverage = @($endpointInterface, $endpointInterface.PSObject.Copy()) }
        $rejected = $false
        try { Assert-QsEndpointInterfaceCoverage @('subnet-0123456789abcdef0', 'subnet-1123456789abcdef0') $invalidCoverage } catch { $rejected = $true }
        if (!$rejected) { throw 'AWS endpoint renderer accepted incomplete or duplicated subnet coverage.' }
    }
    foreach ($property in @('InterfaceType', 'RequesterManaged', 'Description', 'VpcId', 'SubnetId', 'PrivateIpAddress')) {
        $invalid = $endpointInterface.PSObject.Copy()
        switch ($property) {
            'InterfaceType' { $invalid.InterfaceType = 'interface' }
            'RequesterManaged' { $invalid.RequesterManaged = $false }
            'Description' { $invalid.Description = 'VPC Endpoint Interface vpce-fffffffffffffffff' }
            'VpcId' { $invalid.VpcId = 'vpc-fffffffffffffffff' }
            'SubnetId' { $invalid.SubnetId = 'subnet-fffffffffffffffff' }
            'PrivateIpAddress' { $invalid.PrivateIpAddress = '54.1.2.3' }
        }
        $rejected = $false
        try { Assert-QsEndpointNetworkInterface $invalid 'vpce-0123456789abcdef0' 'vpc-0123456789abcdef0' @('subnet-0123456789abcdef0') } catch { $rejected = $true }
        if (!$rejected) { throw "AWS endpoint renderer accepted an ENI with invalid $property binding." }
    }
    $policy = New-ForensicsEgressPolicy @('10.42.1.10', '10.42.2.10') @('10.42.1.11', '10.42.2.11') 'ap-southeast-1'
    if ($policy -notmatch 'cidr: 10[.]42[.]1[.]10/32' -or $policy -notmatch 'cidr: 10[.]42[.]2[.]11/32' -or
        ([regex]::Matches($policy, 'cidr: [0-9.]+/32')).Count -ne 4 -or $policy -match '0[.]0[.]0[.]0/0') {
        throw 'AWS forensics endpoint egress renderer output self-test failed.'
    }
    foreach ($invalid in @(
        @{ S3 = @('54.1.2.3'); Sts = @('10.42.1.11') },
        @{ S3 = @('10.42.1.10/32'); Sts = @('10.42.1.11') },
        @{ S3 = @('10.42.1.10'); Sts = @('10.42.1.10') }
    )) {
        $rejected = $false
        try { $null = New-ForensicsEgressPolicy $invalid.S3 $invalid.Sts 'ap-southeast-1' } catch { $rejected = $true }
        if (!$rejected) { throw 'AWS forensics egress renderer accepted an invalid endpoint address set.' }
    }
    $ebsPolicy = New-EbsCsiEgressPolicy @('10.42.1.12', '10.42.2.12') @('10.42.1.11', '10.42.2.11') 'ap-southeast-1'
    if ($ebsPolicy -notmatch 'app: ebs-csi-controller, app[.]kubernetes[.]io/name: aws-ebs-csi-driver' -or
        $ebsPolicy -notmatch 'cidr: 10[.]96[.]0[.]1/32' -or
        $ebsPolicy -notmatch 'cidr: 10[.]42[.]2[.]12/32' -or
        ([regex]::Matches($ebsPolicy, 'cidr: [0-9.]+/32')).Count -ne 5 -or $ebsPolicy -match '0[.]0[.]0[.]0/0') {
        throw 'AWS EBS CSI endpoint egress renderer output self-test failed.'
    }
    $rejected = $false
    try { $null = New-EbsCsiEgressPolicy @('10.42.1.12') @('54.1.2.3') 'ap-southeast-1' } catch { $rejected = $true }
    if (!$rejected) { throw 'AWS EBS CSI egress renderer accepted a public endpoint address.' }
    Write-Output 'AWS forensics and EBS CSI endpoint egress renderer self-tests passed.'
    return
}

$raw = & terraform "-chdir=$terraformRoot" output -json forensics_endpoint_interfaces 2>&1
if ($LASTEXITCODE -ne 0) { throw "Could not read forensics_endpoint_interfaces from Terraform state: $($raw -join ' ')" }
$endpoints = ($raw -join "`n") | ConvertFrom-Json
if ([string]$endpoints.region -notmatch '\A[a-z0-9-]{3,32}\z' -or
    [string]$endpoints.vpc_id -notmatch '\Avpc-[a-f0-9]{8,17}\z') { throw 'Terraform endpoint region or VPC is invalid.' }
$expectedSubnetIds = @($endpoints.subnet_ids | Sort-Object -Unique)
if (@($endpoints.subnet_ids).Count -ne 2 -or $expectedSubnetIds.Count -ne 2 -or
    @($expectedSubnetIds | Where-Object { $_ -notmatch '\Asubnet-[a-f0-9]{8,17}\z' }).Count) {
    throw 'Terraform endpoint output must include the two selected VPC subnet IDs.'
}
foreach ($service in @('s3', 'sts', 'ec2')) {
    $endpoint = $endpoints.endpoints.PSObject.Properties[$service].Value
    if (!$endpoint -or $endpoint.endpoint_id -notmatch '\Avpce-[a-f0-9]{8,17}\z' -or
        $endpoint.service_name -cne "com.amazonaws.$($endpoints.region).$service" -or
        $endpoint.vpc_id -cne $endpoints.vpc_id -or
        @($endpoint.subnet_ids).Count -ne $expectedSubnetIds.Count -or
        @($endpoint.subnet_ids | Sort-Object -Unique).Count -ne $expectedSubnetIds.Count -or
        (Compare-Object $expectedSubnetIds @($endpoint.subnet_ids | Sort-Object -Unique))) {
        throw "Terraform output for $service does not bind to the expected region, VPC and worker subnets."
    }
    $endpoint.network_interface_ids = @($endpoint.network_interface_ids)
    if ($endpoint.network_interface_ids.Count -ne $expectedSubnetIds.Count -or
        @($endpoint.network_interface_ids | Sort-Object -Unique).Count -ne $endpoint.network_interface_ids.Count -or
        @($endpoint.network_interface_ids | Where-Object { $_ -notmatch '\Aeni-[a-f0-9]{8,17}\z' }).Count) {
        throw "Terraform output for $service has invalid VPC endpoint interface IDs."
    }
}
if ($endpoints.endpoints.s3.network_interface_ids.Count -lt 1 -or
    $endpoints.endpoints.sts.network_interface_ids.Count -lt 1 -or
    $endpoints.endpoints.ec2.network_interface_ids.Count -lt 1) {
    throw 'Terraform output must include S3, STS, and EC2 endpoint interfaces.'
}
$interfaceIds = @($endpoints.endpoints.s3.network_interface_ids) + @($endpoints.endpoints.sts.network_interface_ids) + @($endpoints.endpoints.ec2.network_interface_ids)
if ($interfaceIds.Count -ne 6 -or @($interfaceIds | Sort-Object -Unique).Count -ne $interfaceIds.Count -or
    @($interfaceIds | Where-Object { $_ -notmatch '\Aeni-[a-f0-9]+\z' }).Count) {
    throw 'Terraform endpoint interface IDs are invalid or exceed the safe bound.'
}

$aws = Get-Command aws -ErrorAction SilentlyContinue
if (!$aws) { throw 'AWS CLI is required to resolve the private endpoint interface addresses.' }
$awsArgs = @('ec2', 'describe-network-interfaces', '--network-interface-ids') + $interfaceIds + @('--region', [string]$endpoints.region, '--output', 'json', '--no-cli-pager')
$description = & $aws.Source @awsArgs 2>&1
if ($LASTEXITCODE -ne 0) { throw "Could not resolve endpoint interface addresses: $($description -join ' ')" }
$interfaces = (($description -join "`n") | ConvertFrom-Json).NetworkInterfaces
$returnedIds = @($interfaces | ForEach-Object { $_.NetworkInterfaceId } | Sort-Object -Unique)
if (Compare-Object @($interfaceIds | Sort-Object -Unique) $returnedIds) { throw 'AWS CLI returned a different set of network interfaces than Terraform state.' }
$privateIpById = @{}
foreach ($interface in $interfaces) {
    $endpointService = @(
        foreach ($service in @('s3', 'sts', 'ec2')) {
            $serviceEndpoint = $endpoints.endpoints.PSObject.Properties[$service].Value
            if ($serviceEndpoint.network_interface_ids -contains $interface.NetworkInterfaceId) { $service }
        }
    )
    if ($endpointService.Count -ne 1) { throw 'AWS returned an interface with ambiguous endpoint ownership.' }
    $endpoint = $endpoints.endpoints.PSObject.Properties[$endpointService[0]].Value
    Assert-QsEndpointNetworkInterface $interface $endpoint.endpoint_id $endpoints.vpc_id @($endpoint.subnet_ids)
    $privateIpById[$interface.NetworkInterfaceId] = $interface.PrivateIpAddress
}
foreach ($service in @('s3', 'sts', 'ec2')) {
    $endpoint = $endpoints.endpoints.PSObject.Properties[$service].Value
    $endpointInterfaces = @($interfaces | Where-Object { $endpoint.network_interface_ids -contains $_.NetworkInterfaceId })
    Assert-QsEndpointInterfaceCoverage @($endpoint.subnet_ids) $endpointInterfaces
}
$s3Ips = @($endpoints.endpoints.s3.network_interface_ids | ForEach-Object { $privateIpById[$_] })
$stsIps = @($endpoints.endpoints.sts.network_interface_ids | ForEach-Object { $privateIpById[$_] })
$ec2Ips = @($endpoints.endpoints.ec2.network_interface_ids | ForEach-Object { $privateIpById[$_] })
$policy = New-ForensicsEgressPolicy $s3Ips $stsIps ([string]$endpoints.region)
$ebsPolicy = New-EbsCsiEgressPolicy $ec2Ips $stsIps ([string]$endpoints.region)
[System.IO.File]::WriteAllText($policyPath, $policy, [System.Text.UTF8Encoding]::new($false))
[System.IO.File]::WriteAllText($ebsPolicyPath, $ebsPolicy, [System.Text.UTF8Encoding]::new($false))
Write-Output "Wrote private S3/STS forensics and EC2/STS EBS CSI /32 egress policies in $($endpoints.region)."
