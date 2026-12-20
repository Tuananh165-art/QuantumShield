$ErrorActionPreference = 'Stop'
$renderer = Join-Path $PSScriptRoot 'render-aws-forensics-egress.ps1'
$output = & $renderer -SelfTest
if (($output | Out-String) -notmatch 'AWS forensics and EBS CSI endpoint egress renderer self-tests passed\.') {
    throw 'AWS forensics egress renderer tests failed.'
}
$policy = & {
    . $renderer -SelfTest | Out-Null
    New-ForensicsEgressPolicy @('10.42.1.10', '10.42.2.10') @('10.42.1.11', '10.42.2.11') 'ap-southeast-1'
}
$tempPath = Join-Path ([System.IO.Path]::GetTempPath()) ("qshield-egress-$([guid]::NewGuid().ToString('N')).yaml")
try {
    [System.IO.File]::WriteAllText($tempPath, $policy, [System.Text.UTF8Encoding]::new($false))
    $pythonCheck = "import sys, yaml; p = yaml.safe_load(open(sys.argv[1], encoding='utf-8')); assert p['kind'] == 'NetworkPolicy'; assert [x['ipBlock']['cidr'] for x in p['spec']['egress'][1]['to']] == ['10.42.1.10/32', '10.42.1.11/32', '10.42.2.10/32', '10.42.2.11/32']"
    $null = & python -c $pythonCheck $tempPath
    if ($LASTEXITCODE -ne 0) { throw 'Generated AWS forensics NetworkPolicy is not valid YAML.' }
} finally {
    Remove-Item -LiteralPath $tempPath -ErrorAction SilentlyContinue
}
Write-Output 'AWS endpoint egress renderer fixture tests passed.'
