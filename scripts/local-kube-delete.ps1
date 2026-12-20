function New-QsLocalDeleteOptions([string] $Uid, [string] $ResourceVersion) {
    if ($Uid -notmatch '\A[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\z' -or !$ResourceVersion) {
        throw 'UID-scoped deletion requires an exact UID and resourceVersion.'
    }
    return @{
        apiVersion = 'v1'; kind = 'DeleteOptions'; propagationPolicy = 'Background'
        preconditions = @{ uid = $Uid; resourceVersion = $ResourceVersion }
    }
}

function Invoke-QsLocalUidDelete {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Context,
        [Parameter(Mandatory)][string] $Namespace,
        [Parameter(Mandatory)][ValidateSet('Pod', 'ConfigMap')][string] $Kind,
        [Parameter(Mandatory)][string] $Name,
        [Parameter(Mandatory)][string] $Uid,
        [Parameter(Mandatory)][string] $ResourceVersion
    )

    $allowedResource = ($Namespace -eq 'security-ops' -and $Kind -eq 'Pod' -and $Name -match '\Aqss-[a-f0-9]{32}\z') -or
        ($Namespace -eq 'boutique' -and $Kind -eq 'Pod' -and $Name -eq 'quantumshield-canary') -or
        ($Namespace -eq 'boutique' -and $Kind -eq 'ConfigMap' -and $Name -eq 'quantumshield-canary-marker')
    if (!$allowedResource -or $Namespace -notmatch '\A[a-z0-9]([-a-z0-9]*[a-z0-9])?\z' -or
        $Name -notmatch '\A[a-z0-9]([-a-z0-9.]*[a-z0-9])?\z' -or
        $Uid -notmatch '\A[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\z' -or
        !$ResourceVersion) {
        throw 'UID-scoped cleanup requires bounded resource identity and resourceVersion values.'
    }
    & (Join-Path $PSScriptRoot 'check-local-context.ps1') -Context $Context | Out-Null

    $plural = if ($Kind -eq 'Pod') { 'pods' } else { 'configmaps' }
    $resourcePath = "/api/v1/namespaces/$Namespace/$plural/$Name"
    $acceptPath = '^' + [regex]::Escape($resourcePath) + '$'
    $stdoutPath = [IO.Path]::GetTempFileName()
    $stderrPath = [IO.Path]::GetTempFileName()
    $proxyProcess = $null
    try {
        $kubectlPath = (Get-Command kubectl -ErrorAction Stop).Source
        $startOptions = @{
            FilePath = $kubectlPath
            ArgumentList = @("--context=$Context", 'proxy', '--address=127.0.0.1', '--port=0', "--accept-paths=$acceptPath")
            PassThru = $true
            RedirectStandardOutput = $stdoutPath
            RedirectStandardError = $stderrPath
        }
        if ($env:OS -eq 'Windows_NT') { $startOptions.WindowStyle = 'Hidden' }
        $proxyProcess = Start-Process @startOptions
        $deadline = [DateTime]::UtcNow.AddSeconds(10)
        $proxyUri = $null
        do {
            if ($proxyProcess.HasExited) { throw 'kubectl proxy exited before UID-scoped cleanup.' }
            $proxyOutput = Get-Content -LiteralPath $stdoutPath -Raw
            if ($null -eq $proxyOutput) { $proxyOutput = '' }
            $match = [regex]::Match($proxyOutput, 'Starting to serve on 127\.0\.0\.1:(\d+)')
            if ($match.Success) { $proxyUri = "http://127.0.0.1:$($match.Groups[1].Value)" }
            else { Start-Sleep -Milliseconds 100 }
        } while (!$proxyUri -and [DateTime]::UtcNow -lt $deadline)
        if (!$proxyUri) { throw 'kubectl proxy did not report its loopback port.' }

        $options = New-QsLocalDeleteOptions $Uid $ResourceVersion | ConvertTo-Json -Compress
        $null = Invoke-RestMethod -Method Delete -Uri "$proxyUri$resourcePath" `
            -ContentType 'application/json' -Body $options -TimeoutSec 10 -MaximumRedirection 0

        $deadline = [DateTime]::UtcNow.AddSeconds(60)
        do {
            try {
                $current = Invoke-RestMethod -Method Get -Uri "$proxyUri$resourcePath" -TimeoutSec 10 -MaximumRedirection 0
                if ($current.metadata.uid -ne $Uid) {
                    throw "A replacement $Kind/$Name exists; it was preserved."
                }
                Start-Sleep -Seconds 1
            } catch {
                $statusCode = if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { 0 }
                if ($statusCode -eq 404) { return }
                throw
            }
        } while ([DateTime]::UtcNow -lt $deadline)
        throw "Timed out waiting for owned $Kind/$Name UID $Uid to be deleted."
    } finally {
        if ($proxyProcess -and !$proxyProcess.HasExited) {
            Stop-Process -Id $proxyProcess.Id -Force
            $proxyProcess.WaitForExit()
        }
        Remove-Item -LiteralPath $stdoutPath, $stderrPath -Force -ErrorAction SilentlyContinue
    }
}
