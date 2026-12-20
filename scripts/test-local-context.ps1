$ErrorActionPreference = 'Stop'
$guard = Join-Path $PSScriptRoot 'check-local-context.ps1'
$fixture = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid()))
$oldPath = $env:PATH
$oldFixture = $env:QS_TEST_KUBECTL
try {
    $env:QS_TEST_KUBECTL = $fixture.FullName
    $env:PATH = $fixture.FullName + [IO.Path]::PathSeparator + $oldPath
    if ($env:OS -eq 'Windows_NT') {
        $fake = Join-Path $fixture 'kubectl.cmd'
        Set-Content -Encoding Ascii $fake @'
@echo off
set calls=0
set /p calls=<"%QS_TEST_KUBECTL%\calls"
set /a calls+=1
>"%QS_TEST_KUBECTL%\calls" echo %calls%
echo "%*">>"%QS_TEST_KUBECTL%\args"
if "%calls%"=="2" (
  type "%QS_TEST_KUBECTL%\exec-auth"
  exit /b 0
)
if "%calls%"=="3" (
  type "%QS_TEST_KUBECTL%\provider-auth"
  exit /b 0
)
if "%calls%"=="4" (
  type "%QS_TEST_KUBECTL%\static-auth"
  exit /b 0
)
if not exist "%QS_TEST_KUBECTL%\entry" exit /b 1
type "%QS_TEST_KUBECTL%\entry"
'@
    } else {
        $fake = Join-Path $fixture 'kubectl'
        [IO.File]::WriteAllText($fake, @'
#!/bin/sh
echo "$*" >> "$QS_TEST_KUBECTL/args"
case "$*" in
  *".users[0].user.exec.command"*) cat "$QS_TEST_KUBECTL/exec-auth" ;;
  *auth-provider*) cat "$QS_TEST_KUBECTL/provider-auth" ;;
  *user.token*) cat "$QS_TEST_KUBECTL/static-auth" ;;
  *) cat "$QS_TEST_KUBECTL/entry" ;;
esac
'@)
        & chmod +x $fake
    }
    if ((Get-Command kubectl).Source -ne $fake) { throw 'Could not isolate the kubectl executable.' }
    $argsFile = Join-Path $fixture 'args'
    $callsFile = Join-Path $fixture 'calls'
    $entryFile = Join-Path $fixture 'entry'
    $execAuthFile = Join-Path $fixture 'exec-auth'
    $providerAuthFile = Join-Path $fixture 'provider-auth'
    $staticAuthFile = Join-Path $fixture 'static-auth'
    [IO.File]::WriteAllText($execAuthFile, '')
    [IO.File]::WriteAllText($providerAuthFile, '')
    [IO.File]::WriteAllText($staticAuthFile, '')
    function Test-Guard([hashtable] $Arguments, [bool] $Allowed, [bool] $Inspect) {
        [IO.File]::WriteAllText($argsFile, '')
        [IO.File]::WriteAllText($callsFile, '0')
        $accepted = $true
        try { $result = & $guard @Arguments } catch { $accepted = $false; $reason = $_.Exception.Message }
        if ($accepted -ne $Allowed) { throw "Unexpected guard result for $($Arguments.Context) ($accepted): $reason" }
        $calls = [IO.File]::ReadAllText($argsFile).Trim()
        $expected = if ($Inspect) {
            $expectedCalls = @("config view --context=$($Arguments.Context) --minify -o jsonpath={.clusters[0]}")
            if (Test-Path -LiteralPath $entryFile) {
                $expectedCalls += 'config view --context=' + $Arguments.Context + ' --minify -o jsonpath={.users[0].user.exec.command}'
                $expectedCalls += "config view --context=$($Arguments.Context) --minify -o jsonpath={.users[0].user['auth-provider'].name}"
                $expectedCalls += "config view --context=$($Arguments.Context) --minify -o jsonpath={.users[?(@.user.token!='')].name}{.users[?(@.user.tokenFile!='')].name}{.users[?(@.user.username!='')].name}{.users[?(@.user.password!='')].name}"
            }
            if ($env:OS -eq 'Windows_NT') { $expectedCalls = @($expectedCalls | ForEach-Object { '"' + $_ + '"' }) }
            $expectedCalls -join [Environment]::NewLine
        } else { '' }
        if ($calls -cne $expected) { throw "Unexpected kubectl arguments: $calls" }
        if ($accepted -and $result -notlike "*$($Arguments.Context)*https://*") { throw 'Missing context/server output.' }
    }
    $local = @{Context = 'kind-quantumshield'}
    Test-Guard @{} $false $false
    Test-Guard @{Context = 'gke_production'} $false $false
    Test-Guard @{Context = 'arn:aws:eks:production'} $false $false
    Test-Guard $local $false $true
    foreach ($case in @(
        @('https://127.0.0.1:54321', $true), @('https://[::1]:6443', $true),
        @('http://localhost', $false), @('https://name.eks.amazonaws.com', $false),
        @('https://gke.example.test', $false), @('https://localhost.evil.test', $false),
        @('https://192.168.1.12', $false), @('https://localhost/path', $false),
        @('https://remote@localhost', $false), @('https://0177.0.0.1', $false),
        @('https://localhost:65536', $false)
    )) {
        @{name = 'local'; cluster = @{server = $case[0]}} | ConvertTo-Json | Set-Content $entryFile
        Test-Guard $local $case[1] $true
    }
    foreach ($key in 'proxy-url', 'tls-server-name', 'insecure-skip-tls-verify') {
        $cluster = @{server = 'https://localhost'}
        $cluster[$key] = 'untrusted'
        @{name = 'local'; cluster = $cluster} | ConvertTo-Json | Set-Content $entryFile
        Test-Guard $local $false $true
    }
    @{name = 'arn:aws:eks:cluster'; cluster = @{server = 'https://localhost'}} | ConvertTo-Json | Set-Content $entryFile
    Test-Guard $local $false $true
    [IO.File]::WriteAllText($execAuthFile, 'aws')
    @{name = 'local'; cluster = @{server = 'https://localhost'}} | ConvertTo-Json | Set-Content $entryFile
    Test-Guard $local $false $true
    [IO.File]::WriteAllText($execAuthFile, '')
    [IO.File]::WriteAllText($providerAuthFile, 'gcp')
    @{name = 'local'; cluster = @{server = 'https://localhost'}} | ConvertTo-Json | Set-Content $entryFile
    Test-Guard $local $false $true
    [IO.File]::WriteAllText($providerAuthFile, '')
    [IO.File]::WriteAllText($staticAuthFile, 'aws-token-user')
    @{name = 'local'; cluster = @{server = 'https://localhost'}} | ConvertTo-Json | Set-Content $entryFile
    Test-Guard $local $false $true
    [IO.File]::WriteAllText($staticAuthFile, '')
    @{name = 'docker-desktop'; cluster = @{server = 'https://kubernetes.docker.internal:6443'}} | ConvertTo-Json | Set-Content $entryFile
    Test-Guard @{Context = 'docker-desktop'} $true $true
    Test-Guard $local $false $true
    Write-Output 'Local context guard fixture tests passed.'
} finally {
    $env:PATH = $oldPath
    $env:QS_TEST_KUBECTL = $oldFixture
    foreach ($file in $fixture.GetFiles()) { $file.Delete() }
    $fixture.Delete()
}
