[CmdletBinding()]
param([switch] $SelfTest)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$results = [System.Collections.Generic.List[object]]::new()
$allowed = @('PASS', 'FAIL', 'SKIP', 'BLOCKED')

function Add-Result([string] $Name, [string] $Status, [string] $Details) {
    if ($Status -notin $allowed) { throw "Unsupported validation status: $Status" }
    $results.Add([pscustomobject]@{ Name = $Name; Status = $Status; Details = $Details })
}

function Get-QsCheckFailureStatus([string] $Output) {
    if ($Output -match 'No module named|ModuleNotFoundError|Module not installed|module has not been installed|lookup disabled by GOPROXY|provider cache.*missing|Failed to query available provider packages|was not found in any of the search locations|does not have a package available for your current platform|network access is disabled|not found in cache|offline mode|files[.]pythonhosted[.]org|toolchain@|checksum database disabled|(database|db).{0,40}(missing|does not exist|not found)|checks bundle.{0,40}(missing|does not exist|not found)|failed to download.{0,40}(checks|bundle)|Failed to initialize plugins|plugin not found|Cached image is unavailable|Cached local pytest dependency is missing|requires local Python with pytest cached|requires Docker CLI|E_ACCESSDENIED|Access is denied|Access to the path .* is denied|permission denied|spawn EPERM|couldn.t create signal pipe') {
        return 'BLOCKED'
    }
    return 'FAIL'
}

function Invoke-LocalCheck([string] $Name, [string] $Executable, [string[]] $Arguments,
                           [string] $WorkingDirectory = $root, [string] $MissingStatus = 'BLOCKED') {
    $tool = Get-Command $Executable -ErrorAction SilentlyContinue
    if (!$tool) {
        Add-Result $Name $MissingStatus "$Executable is not installed."
        return
    }
    Push-Location $WorkingDirectory
    try {
        $oldErrorPreference = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $output = @(& $tool.Source @Arguments 2>&1)
            $exitCode = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $oldErrorPreference
        }
        $outputText = ($output -join [Environment]::NewLine).Replace([string][char]0, '')
        if ($exitCode -eq 0) {
            $tail = (($output | Select-Object -Last 2) -join ' ').Replace([string][char]0, '')
            Add-Result $Name 'PASS' ($tail.Trim())
        } else {
            $tail = (($output | Select-Object -Last 4) -join ' ').Replace([string][char]0, '')
            $status = Get-QsCheckFailureStatus $outputText
            Add-Result $Name $status "exit=$exitCode $($tail.Trim())"
        }
    } catch {
        $errorText = ($_ | Out-String).Trim()
        $status = Get-QsCheckFailureStatus $errorText
        Add-Result $Name $status $errorText
    } finally {
        Pop-Location
    }
}

function Get-QsGitBashExecutable {
    $candidates = [System.Collections.Generic.List[string]]::new()
    $git = Get-Command git -ErrorAction SilentlyContinue
    if ($git -and $git.Source) {
        $gitDirectory = Split-Path -Parent $git.Source
        if ((Split-Path -Leaf $gitDirectory) -in @('cmd', 'bin')) {
            $gitRoot = Split-Path -Parent $gitDirectory
            $candidates.Add((Join-Path $gitRoot 'bin/bash.exe'))
        }
    }
    foreach ($programFiles in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if ($programFiles) { $candidates.Add((Join-Path $programFiles 'Git/bin/bash.exe')) }
    }
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
    }
    return $null
}

function Invoke-QsPinnedTrivyCheck([string] $Name, [string[]] $Arguments) {
    $trivy = Get-Command trivy -ErrorAction SilentlyContinue
    if (!$trivy) {
        Add-Result $Name 'BLOCKED' 'Trivy 0.61.1 is not installed.'
        return
    }
    try {
        $versionOutput = @(& $trivy.Source --version 2>&1) -join ' '
        $versionExitCode = $LASTEXITCODE
    } catch {
        Add-Result $Name 'BLOCKED' 'Could not determine the installed Trivy version; scan was not attempted.'
        return
    }
    if ($versionExitCode -ne 0 -or $versionOutput -notmatch '(?<![0-9.])0\.61\.1(?![0-9.])') {
        Add-Result $Name 'BLOCKED' 'This gate requires Trivy 0.61.1 to match CI; scan was not attempted.'
        return
    }
    Invoke-LocalCheck $Name 'trivy' $Arguments
}

function Invoke-QsTerraformCachedChecks([string] $RootName, [string] $TfRoot) {
    $providerMirror = Join-Path $TfRoot '.terraform/providers'
    $lockPath = Join-Path $TfRoot '.terraform.lock.hcl'
    $versionMatch = if (Test-Path -LiteralPath $lockPath) {
        [regex]::Match((Get-Content -LiteralPath $lockPath -Raw), 'provider "registry\.terraform\.io/hashicorp/aws"\s*\{\s*version\s*=\s*"(?<version>[^"]+)"')
    } else { $null }
    $providerPath = if ($versionMatch -and $versionMatch.Success) {
        Join-Path $providerMirror "registry.terraform.io/hashicorp/aws/$($versionMatch.Groups['version'].Value)"
    } else { $null }
    if (!$providerPath -or !(Test-Path -LiteralPath $providerPath -PathType Container)) {
        foreach ($check in @('Terraform validate', 'Terraform contract tests')) {
            Add-Result "$check $RootName" 'BLOCKED' 'The exact locked AWS provider is absent from the root-local cache; no init/download was attempted.'
        }
        return
    }

    $cliConfigPath = [IO.Path]::GetTempFileName()
    $previousCliConfig = $env:TF_CLI_CONFIG_FILE
    $previousCheckpoint = $env:CHECKPOINT_DISABLE
    try {
        $mirrorPathJson = ConvertTo-Json ((Resolve-Path -LiteralPath $providerMirror).Path.Replace('\', '/')) -Compress
        $cliConfig = "provider_installation {`n  filesystem_mirror {`n    path = $mirrorPathJson`n  }`n}`n"
        [IO.File]::WriteAllText($cliConfigPath, $cliConfig, [Text.UTF8Encoding]::new($false))
        $env:TF_CLI_CONFIG_FILE = $cliConfigPath
        $env:CHECKPOINT_DISABLE = '1'
        Invoke-LocalCheck "Terraform init $RootName" 'terraform' @('init','-backend=false','-get=false','-input=false','-lockfile=readonly') $TfRoot
        if ($results[$results.Count - 1].Status -eq 'PASS') {
            Invoke-LocalCheck "Terraform validate $RootName" 'terraform' @('validate','-no-color') $TfRoot
            if ($results[$results.Count - 1].Status -eq 'PASS') {
                Invoke-LocalCheck "Terraform contract tests $RootName" 'terraform' @('test','-no-color') $TfRoot
            } else {
                Add-Result "Terraform contract tests $RootName" 'BLOCKED' 'Terraform validation did not pass; contract tests were not attempted.'
            }
        } else {
            Add-Result "Terraform validate $RootName" 'BLOCKED' 'Terraform initialization did not pass; validation/test was not attempted.'
            Add-Result "Terraform contract tests $RootName" 'BLOCKED' 'Terraform initialization did not pass; validation/test was not attempted.'
        }
    } finally {
        if ($null -eq $previousCliConfig) { Remove-Item Env:TF_CLI_CONFIG_FILE -ErrorAction SilentlyContinue }
        else { $env:TF_CLI_CONFIG_FILE = $previousCliConfig }
        if ($null -eq $previousCheckpoint) { Remove-Item Env:CHECKPOINT_DISABLE -ErrorAction SilentlyContinue }
        else { $env:CHECKPOINT_DISABLE = $previousCheckpoint }
        Remove-Item -LiteralPath $cliConfigPath -Force -ErrorAction SilentlyContinue
    }
}

function Resolve-QsGoExecutable([string] $ModulePath, [string] $PathExecutable) {
    $goModPath = Join-Path $ModulePath 'go.mod'
    $toolchainLine = Get-Content -LiteralPath $goModPath | Where-Object { $_ -match '^toolchain\s+go([0-9]+\.[0-9]+\.[0-9]+)' } | Select-Object -First 1
    $required = if ($toolchainLine -match '^toolchain\s+go([0-9]+\.[0-9]+\.[0-9]+)') { [version]$Matches[1] } else { [version]'0.0.0' }
    $candidates = [System.Collections.Generic.List[string]]::new()
    if ($PathExecutable) { $candidates.Add($PathExecutable) }
    if ($required -gt [version]'0.0.0' -and $env:USERPROFILE) {
        $cachedGo = Join-Path $env:USERPROFILE "go/pkg/mod/golang.org/toolchain@v0.0.1-go$required.windows-amd64/bin/go.exe"
        if (Test-Path -LiteralPath $cachedGo -PathType Leaf) { $candidates.Add($cachedGo) }
    }
    foreach ($candidate in $candidates) {
        try {
            $versionOutput = @(& $candidate version 2>&1) -join ' '
            $versionExitCode = $LASTEXITCODE
        } catch {
            continue
        }
        $installedMatch = [regex]::Match($versionOutput, 'go version go([0-9]+\.[0-9]+(?:\.[0-9]+)?)')
        if ($versionExitCode -eq 0 -and $installedMatch.Success -and
            [version]$installedMatch.Groups[1].Value -ge $required) {
            return $candidate
        }
    }
    return $null
}

function Invoke-QsGoModuleChecks([string] $ModuleName, [string] $ModulePath, [string] $GoExecutable) {
    if (!$GoExecutable) {
        foreach ($check in @('Go tests', 'Go vet')) {
            Add-Result "${ModuleName} $check (offline only)" 'BLOCKED' 'No compatible Go toolchain is installed or present in the local module cache. No toolchain download was attempted.'
        }
        return
    }
    Invoke-LocalCheck "${ModuleName} Go tests (offline only)" $GoExecutable @('test','-mod=readonly','./...') $ModulePath
    Invoke-LocalCheck "${ModuleName} Go vet (offline only)" $GoExecutable @('vet','-mod=readonly','./...') $ModulePath
}

function Invoke-QsKustomizeContractTests {
    $tests = @(
        [pscustomobject]@{ Name = 'QuantumShield aggregate render'; Path = 'kustomize/test_quantumshield_render.py' },
        [pscustomobject]@{ Name = 'Monitoring manifests'; Path = 'kustomize/security/monitoring/test_monitoring.py' },
        [pscustomobject]@{ Name = 'PQC NGINX component'; Path = 'kustomize/components/test_pqc_nginx.py' },
        [pscustomobject]@{ Name = 'MinIO WORM component'; Path = 'kustomize/components/test_minio_worm.py' },
        [pscustomobject]@{ Name = 'AWS overlay'; Path = 'kustomize/components/test_aws_overlay.py' },
        [pscustomobject]@{ Name = 'Ambient PQC component'; Path = 'kustomize/components/test_ambient_pqc.py' },
        [pscustomobject]@{ Name = 'On-prem Cloudflare overlay'; Path = 'kustomize/overlays/onprem-cloudflare/test_cloudflared.py' },
        [pscustomobject]@{ Name = 'On-prem image builder overlay'; Path = 'kustomize/overlays/onprem/test_overlay.py' },
        [pscustomobject]@{ Name = 'On-prem security-ops overlay'; Path = 'kustomize/overlays/onprem/test_security_ops.py' },
        [pscustomobject]@{ Name = 'AWS Cloudflare overlay'; Path = 'kustomize/overlays/aws-cloudflare/test_aws_cloudflare_overlay.py' }
    )
    $python = Get-Command python -ErrorAction SilentlyContinue
    $kubectl = Get-Command kubectl -ErrorAction SilentlyContinue
    foreach ($test in $tests) {
        if (!$python) {
            Add-Result "Kustomize contract $($test.Name)" 'BLOCKED' 'Python is not installed; contract test was not attempted.'
        } elseif (!$kubectl) {
            Add-Result "Kustomize contract $($test.Name)" 'BLOCKED' 'kubectl is not installed; contract test was not attempted.'
        } else {
            Invoke-LocalCheck "Kustomize contract $($test.Name)" 'python' @($test.Path)
        }
    }
}

function Invoke-QsRenderedKustomizeConfigScans {
    $overlays = @(
        [pscustomobject]@{ Name = 'onprem'; Path = 'kustomize/overlays/onprem' },
        [pscustomobject]@{ Name = 'pqc-nginx'; Path = 'kustomize/overlays/pqc-nginx' },
        [pscustomobject]@{ Name = 'ambient-pqc-nginx'; Path = 'kustomize/overlays/ambient-pqc-nginx' },
        [pscustomobject]@{ Name = 'onprem-cloudflare'; Path = 'kustomize/overlays/onprem-cloudflare' },
        [pscustomobject]@{ Name = 'onprem-minio'; Path = 'kustomize/overlays/onprem-minio' },
        [pscustomobject]@{ Name = 'local-aggregate'; Path = 'kustomize' },
        [pscustomobject]@{ Name = 'aws'; Path = 'kustomize/overlays/aws' },
        [pscustomobject]@{ Name = 'aws-cloudflare'; Path = 'kustomize/overlays/aws-cloudflare' },
        [pscustomobject]@{ Name = 'security-ops'; Path = 'kustomize/overlays/security-ops' }
    )
    $kubectl = Get-Command kubectl -ErrorAction SilentlyContinue
    if (!$kubectl) {
        foreach ($overlay in $overlays) {
            Add-Result "Trivy rendered Kustomize $($overlay.Name)" 'BLOCKED' 'kubectl is not installed; no render or scan was attempted.'
        }
        return
    }

    $renderRoot = Join-Path ([IO.Path]::GetTempPath()) ("quantumshield-trivy-render-$([guid]::NewGuid().ToString('N'))")
    $resolvedRenderRoot = [IO.Path]::GetFullPath($renderRoot)
    $resolvedTempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    if (!$resolvedRenderRoot.StartsWith($resolvedTempRoot, [StringComparison]::OrdinalIgnoreCase) -or
        [IO.Path]::GetFileName($resolvedRenderRoot) -notmatch '^quantumshield-trivy-render-[0-9a-f]{32}$') {
        throw 'Refusing to create or clean an unexpected rendered-manifest path.'
    }
    New-Item -ItemType Directory -Path $renderRoot | Out-Null
    try {
        foreach ($overlay in $overlays) {
            $renderPath = Join-Path $renderRoot "$($overlay.Name).yaml"
            $stderrPath = Join-Path $renderRoot "$($overlay.Name).stderr.txt"
            try {
                $rendered = @(& $kubectl.Source kustomize $overlay.Path 2> $stderrPath)
                $renderExitCode = $LASTEXITCODE
            } catch {
                $renderExitCode = 1
                $rendered = @()
            }
            $renderText = $rendered -join [Environment]::NewLine
            if ($renderExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($renderText)) {
                Add-Result "Trivy rendered Kustomize $($overlay.Name)" 'BLOCKED' 'Kustomize render failed or was empty; scan was not attempted.'
                continue
            }
            [IO.File]::WriteAllText($renderPath, $renderText + [Environment]::NewLine, [Text.UTF8Encoding]::new($false))
            Invoke-QsPinnedTrivyCheck "Trivy rendered Kustomize $($overlay.Name) (cached checks only)" @(
                'config','--skip-check-update','--severity','HIGH,CRITICAL','--exit-code','1',$renderPath
            )
        }
    } finally {
        try {
            Remove-Item -LiteralPath $renderRoot -Recurse -Force -ErrorAction Stop
            Add-Result 'Trivy rendered Kustomize temporary files cleanup' 'PASS' 'Temporary rendered manifests were removed.'
        } catch {
            Add-Result 'Trivy rendered Kustomize temporary files cleanup' 'FAIL' 'Temporary rendered manifests could not be removed.'
        }
    }
}

if ($SelfTest) {
    if ((Get-QsCheckFailureStatus "ModuleNotFoundError: No module named 'yaml'`nadditional output") -ne 'BLOCKED' -or
        (Get-QsCheckFailureStatus 'Error: Module not installed') -ne 'BLOCKED' -or
        (Get-QsCheckFailureStatus 'Trivy DB does not exist; skip update is enabled') -ne 'BLOCKED' -or
        (Get-QsCheckFailureStatus 'Trivy checks bundle not found; skip update enabled') -ne 'BLOCKED' -or
        (Get-QsCheckFailureStatus 'provider registry.terraform.io/hashicorp/aws does not have a package available for your current platform') -ne 'BLOCKED' -or
        (Get-QsCheckFailureStatus 'https://files.pythonhosted.org/packages/botocore.whl') -ne 'BLOCKED' -or
        (Get-QsCheckFailureStatus 'Bash/Service/CreateInstance/E_ACCESSDENIED') -ne 'BLOCKED' -or
        (Get-QsCheckFailureStatus 'open C:\Users\hoang\go\pkg\mod\cache\download\golang.org\x\net\@v\v0.59.0.lock: Access is denied.') -ne 'BLOCKED' -or
        (Get-QsCheckFailureStatus "Move-Item: Access to the path 'F:\temp\stage' is denied.") -ne 'BLOCKED' -or
        (Get-QsCheckFailureStatus "fatal error - couldn't create signal pipe") -ne 'BLOCKED' -or
        (Get-QsCheckFailureStatus 'AssertionError: expected 1, got 2') -ne 'FAIL') {
        throw 'Validation failure classification self-test failed.'
    }
    Add-Result 'self-test pass' 'PASS' 'fixture'
    Add-Result 'self-test skip' 'SKIP' 'fixture'
    Add-Result 'self-test blocked' 'BLOCKED' 'fixture'
    if ($results.Count -ne 3 -or @($results | Where-Object Status -eq 'PASS').Count -ne 1 -or
        @($results | Where-Object Status -eq 'SKIP').Count -ne 1 -or
        @($results | Where-Object Status -eq 'BLOCKED').Count -ne 1) {
        throw 'Validation result self-test failed.'
    }
    Write-Output 'Validator result self-tests passed.'
    return
}

Push-Location $root
$priorEnvironment = @{
    PYTHONPATH = $env:PYTHONPATH
    GOPROXY = $env:GOPROXY
    GOSUMDB = $env:GOSUMDB
    GOTOOLCHAIN = $env:GOTOOLCHAIN
    GOCACHE = $env:GOCACHE
    UV_CACHE_DIR = $env:UV_CACHE_DIR
}
try {
    if (Get-Command python -ErrorAction SilentlyContinue) {
        $env:PYTHONPATH = Join-Path $root 'src/ai-agent-orchestrator'
    }
    $orchestratorDir = Join-Path $root 'src/ai-agent-orchestrator'
    if (!(Get-Command uv -ErrorAction SilentlyContinue)) {
        Add-Result 'Orchestrator tests' 'BLOCKED' 'uv is not installed; host Python is not used as a substitute.'
    } elseif (!(Test-Path (Join-Path $orchestratorDir 'uv.lock'))) {
        Add-Result 'Orchestrator tests' 'BLOCKED' 'uv.lock is missing; generate and commit the project lock before claiming a reproducible local test result.'
    } else {
        $env:UV_CACHE_DIR = Join-Path $orchestratorDir '.uv-cache'
        Invoke-LocalCheck 'Orchestrator tests' 'uv' @('run','--offline','--locked','--extra','dev','pytest','-q','-p','no:cacheprovider') $orchestratorDir
    }
    Invoke-LocalCheck 'Cached-image orchestrator harness contract' 'powershell.exe' @(
        '-NoProfile','-File',(Join-Path $root 'scripts/test-cached-image-orchestrator-harness.ps1')
    )
    Invoke-LocalCheck 'Cached-image orchestrator tests (supplemental)' 'powershell.exe' @(
        '-NoProfile','-File',(Join-Path $root 'scripts/test-orchestrator-cached-image.ps1')
    )
    Invoke-LocalCheck 'Security contract tests' 'python' @('-m','unittest','discover','-s','security/tests')
    Invoke-LocalCheck 'Secret scan (redacted)' 'gitleaks' @('dir','--redact','.')
    $semgrepFixtureDir = Join-Path $env:TEMP ('qshield-semgrep-fixture-' + [guid]::NewGuid().ToString('N'))
    $semgrepFixtureReport = Join-Path $semgrepFixtureDir 'report.json'
    try {
        New-Item -ItemType Directory -Path $semgrepFixtureDir -Force | Out-Null
        Copy-Item -LiteralPath (Join-Path $root 'security/semgrep/tests/weak-crypto.go') `
            -Destination (Join-Path $semgrepFixtureDir 'weak-crypto.go')
        Invoke-LocalCheck 'Semgrep crypto fixture scan' 'semgrep' @(
            'scan','--metrics=off','--json','--config','security/semgrep/weak-crypto.yaml',
            '--output',$semgrepFixtureReport,(Join-Path $semgrepFixtureDir 'weak-crypto.go')
        )
        if (Test-Path -LiteralPath $semgrepFixtureReport) {
            Invoke-LocalCheck 'Semgrep crypto fixture assertions' 'python' @(
                (Join-Path $root 'security/semgrep/verify_fixture_results.py'),$semgrepFixtureReport
            )
        } else {
            Add-Result 'Semgrep crypto fixture assertions' 'BLOCKED' 'Semgrep did not create its JSON fixture report.'
        }
    } finally {
        Remove-Item -LiteralPath $semgrepFixtureDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    Invoke-LocalCheck 'Falco rule validation' 'falco' @('--validate','kustomize/security/falco/rules.yaml')
    Invoke-LocalCheck 'Semgrep crypto source scan' 'semgrep' @(
        'scan','--metrics=off','--error','--strict','--config','security/semgrep/weak-crypto.yaml','src'
    )
    Invoke-QsPinnedTrivyCheck 'Trivy source dependency scan (cached database only)' @(
        'fs','--offline-scan','--skip-db-update','--skip-java-db-update','--scanners','vuln','--severity','HIGH,CRITICAL','--exit-code','1','src'
    )
    Invoke-QsPinnedTrivyCheck 'Trivy Terraform config scan (cached checks only)' @(
        'config','--skip-check-update','--severity','HIGH,CRITICAL','--exit-code','1','terraform/aws'
    )
    Invoke-LocalCheck 'QuantumShield Dockerfile lint' 'hadolint' @(
        'src/frontend/Dockerfile',
        'src/checkoutservice/Dockerfile',
        'src/productcatalogservice/Dockerfile',
        'src/shippingservice/Dockerfile',
        'src/ai-agent-orchestrator/Dockerfile',
        'kustomize/components/pqc-nginx/Dockerfile'
    )
    Invoke-LocalCheck 'Orchestrator syntax' 'python' @('-m','compileall','-q','src/ai-agent-orchestrator/qshield')
    Invoke-LocalCheck 'Boutique network-policy assertions' 'python' @('kustomize/overlays/onprem/test_overlay.py')
    Invoke-QsKustomizeContractTests
    Invoke-LocalCheck 'Kyverno admission policy tests' 'kyverno' @('test','kustomize/security/kyverno/tests')
    Invoke-LocalCheck 'Deployment YAML lint' 'yamllint' @('-c','.yamllint','.github/workflows','argocd','helm-chart','istio-manifests','kubernetes-manifests','kustomize','release','terraform/aws','skaffold.yaml','cloudbuild.yaml','.pre-commit-config.yaml')
    Invoke-LocalCheck 'Online Boutique Helm chart render' 'helm' @('template','quantumshield','helm-chart','--namespace','boutique','--set','networkPolicies.create=true')
    Invoke-LocalCheck 'Kustomize render' 'kubectl' @('kustomize','kustomize')
    Invoke-LocalCheck 'On-prem Kustomize render' 'kubectl' @('kustomize','kustomize/overlays/onprem')
    Invoke-LocalCheck 'PQC NGINX Kustomize render' 'kubectl' @('kustomize','kustomize/overlays/pqc-nginx')
    Invoke-LocalCheck 'Ambient PQC Kustomize render' 'kubectl' @('kustomize','kustomize/overlays/ambient-pqc-nginx')
    Invoke-LocalCheck 'On-prem Cloudflare Kustomize render' 'kubectl' @('kustomize','kustomize/overlays/onprem-cloudflare')
    Invoke-LocalCheck 'AWS Kustomize render' 'kubectl' @('kustomize','kustomize/overlays/aws')
    Invoke-LocalCheck 'AWS Cloudflare Kustomize render' 'kubectl' @('kustomize','kustomize/overlays/aws-cloudflare')
    Invoke-LocalCheck 'Security-ops Kustomize render' 'kubectl' @('kustomize','kustomize/overlays/security-ops')
    Invoke-LocalCheck 'On-prem MinIO Kustomize render' 'kubectl' @('kustomize','kustomize/overlays/onprem-minio')
    Invoke-LocalCheck 'Terraform formatting' 'terraform' @('fmt','-check','-recursive','terraform/aws')
    Invoke-QsRenderedKustomizeConfigScans
    $gitBash = Get-QsGitBashExecutable
    if ($gitBash) {
        Invoke-LocalCheck 'AWS FinOps shell syntax' $gitBash @('-n','scripts/lib/aws-finops.sh','scripts/aws-start.sh','scripts/aws-stop.sh')
    } else {
        Add-Result 'AWS FinOps shell syntax' 'BLOCKED' 'Git Bash is not installed; no WSL or WindowsApps bash shim was used.'
    }
    Invoke-LocalCheck 'AWS FinOps ShellCheck' 'shellcheck' @('scripts/lib/aws-finops.sh','scripts/aws-start.sh','scripts/aws-stop.sh')
    Invoke-LocalCheck 'Local context guard fixtures' 'powershell.exe' @('-NoProfile','-File',(Join-Path $root 'scripts/test-local-context.ps1'))
    Invoke-LocalCheck 'Local image builder fixtures' 'powershell.exe' @('-NoProfile','-File',(Join-Path $root 'scripts/test-build-local-images.ps1'))
    Invoke-LocalCheck 'PVC state-volume quarantine guard fixtures' 'powershell.exe' @('-NoProfile','-File',(Join-Path $root 'scripts/test-state-volume-guard.ps1'))
    Invoke-LocalCheck 'Guarded on-prem apply fixtures' 'powershell.exe' @('-NoProfile','-File',(Join-Path $root 'scripts/test-apply-onprem.ps1'))
    Invoke-LocalCheck 'Guarded per-service health-probe rollout fixtures' 'powershell.exe' @('-NoProfile','-File',(Join-Path $root 'scripts/test-apply-onprem-health-probes.ps1'))
    Invoke-LocalCheck 'Guarded Ambient PQC installer fixtures' 'powershell.exe' @('-NoProfile','-File',(Join-Path $root 'scripts/test-install-ambient-pqc.ps1'))
    Invoke-LocalCheck 'Local kind/Cilium bootstrap fixtures' 'powershell.exe' @('-NoProfile','-File',(Join-Path $root 'scripts/test-local-cluster-bootstrap.ps1'))
    Invoke-LocalCheck 'CNI probe address and EndpointSlice fixtures' 'powershell.exe' @('-NoProfile','-File',(Join-Path $root 'scripts/test-local-cni-enforcement.ps1'),'-SelfTest')
    Invoke-LocalCheck 'Quarantine probe fixtures' 'powershell.exe' @('-NoProfile','-File',(Join-Path $root 'scripts/test-probe-quarantine.ps1'))
    Invoke-LocalCheck 'Authenticated MCP runtime probe fixtures' 'powershell.exe' @('-NoProfile','-File',(Join-Path $root 'scripts/test-probe-mcp-runtime.ps1'))
    Invoke-LocalCheck 'Authenticated forensic receipt verification fixtures' 'powershell.exe' @('-NoProfile','-File',(Join-Path $root 'scripts/test-probe-mcp-evidence-verification.ps1'))
    Invoke-LocalCheck 'Cloudflare strict-PQ runtime probe fixtures' 'powershell.exe' @('-NoProfile','-File',(Join-Path $root 'scripts/test-probe-cloudflare-pqc.ps1'))
    Invoke-LocalCheck 'Disposable authenticated forensics MCP capture fixtures' 'powershell.exe' @('-NoProfile','-File',(Join-Path $root 'scripts/test-probe-mcp-forensics-capture.ps1'))
    Invoke-LocalCheck 'Disposable authenticated containment MCP guard fixtures' 'powershell.exe' @('-NoProfile','-File',(Join-Path $root 'scripts/test-probe-mcp-containment-guard.ps1'))
    Invoke-LocalCheck 'Safe demo replay/reset fixtures' 'powershell.exe' @('-NoProfile','-File',(Join-Path $root 'scripts/test-demo-replay.ps1'))
    Invoke-LocalCheck 'PQC handshake probe fixtures' 'powershell.exe' @('-NoProfile','-File',(Join-Path $root 'scripts/test-probe-pqc-handshake.ps1'))
    Invoke-LocalCheck 'AWS endpoint egress renderer fixtures' 'powershell.exe' @('-NoProfile','-File',(Join-Path $root 'scripts/test-render-aws-forensics-egress.ps1'))
    Invoke-LocalCheck 'AWS deployment renderer fixtures' 'powershell.exe' @('-NoProfile','-File',(Join-Path $root 'scripts/test-render-aws-deployment.ps1'))
    Invoke-LocalCheck 'AWS CNI strict verifier fixtures' 'powershell.exe' @('-NoProfile','-File',(Join-Path $root 'scripts/check-aws-cni-strict.ps1'),'-SelfTest')
    Invoke-LocalCheck 'AWS CNI strict setup source contract' 'powershell.exe' @('-NoProfile','-File',(Join-Path $root 'scripts/test-aws-cni-strict.ps1'))
    Invoke-LocalCheck 'AWS ECR scan gate fixtures' 'powershell.exe' @('-NoProfile','-File',(Join-Path $root 'scripts/test-publish-aws-ecr-images.ps1'))
    Invoke-LocalCheck 'Local secret material self-test' 'powershell.exe' @('-NoProfile','-File',(Join-Path $root 'scripts/new-qshield-local-secrets.ps1'),'-SelfTest')

    $go = Get-Command go -ErrorAction SilentlyContinue
    $pathGoExecutable = if ($go) { $go.Source } else { $null }
    $env:GOTOOLCHAIN = 'local'
    $env:GOPROXY = 'off'
    $env:GOSUMDB = 'off'
    $env:GOCACHE = Join-Path ([System.IO.Path]::GetTempPath()) 'quantumshield-go-cache'
    foreach ($module in @(
        @{ Name = 'Frontend'; Path = 'src/frontend' },
        @{ Name = 'Checkout service'; Path = 'src/checkoutservice' },
        @{ Name = 'Product catalog service'; Path = 'src/productcatalogservice' },
        @{ Name = 'Shipping service'; Path = 'src/shippingservice' }
    )) {
        $modulePath = Join-Path $root $module.Path
        $moduleGoExecutable = Resolve-QsGoExecutable $modulePath $pathGoExecutable
        Invoke-QsGoModuleChecks $module.Name $modulePath $moduleGoExecutable
    }

    if (Get-Command actionlint -ErrorAction SilentlyContinue) {
        Invoke-LocalCheck 'GitHub workflow lint' 'actionlint' @(
            '.github/workflows/ci-pr.yaml',
            '.github/workflows/ci-main.yaml',
            '.github/workflows/helm-chart-ci.yaml',
            '.github/workflows/kubevious-manifests-ci.yaml',
            '.github/workflows/kustomize-build-ci.yaml',
            '.github/workflows/quantumshield-ci.yaml',
            '.github/workflows/quantumshield-aws-foundation-audit.yaml',
            '.github/workflows/quantumshield-cni-ci.yaml',
            '.github/workflows/dast-pqc-verify.yaml',
            '.github/workflows/terraform-validate-ci.yaml'
        )
    } else {
        Add-Result 'GitHub workflow lint' 'BLOCKED' 'actionlint is not installed.'
    }

    foreach ($rootName in @('01-persistent','02-ephemeral-eks')) {
        $tfRoot = Join-Path $root "terraform/aws/$rootName"
        Invoke-LocalCheck "Terraform TFLint $rootName" 'tflint' @('--chdir',$tfRoot,'--config',(Join-Path $root 'terraform/aws/.tflint.hcl'))
        Invoke-QsTerraformCachedChecks $rootName $tfRoot
    }

    if (Get-Command docker -ErrorAction SilentlyContinue) {
        $daemonAvailable = $false
        $dockerOutput = @()
        try {
            $dockerOutput = @(& docker info --format '{{.ServerVersion}}' 2>&1)
            $daemonAvailable = $LASTEXITCODE -eq 0
        } catch {
            $daemonAvailable = $false
            $dockerOutput = @($_ | Out-String)
        }
        if ($daemonAvailable) {
            Add-Result 'Docker image build' 'BLOCKED' 'Daemon is available, but image build is not run by this offline validator.'
        } elseif (($dockerOutput -join ' ') -match '(?i)access is denied|permission denied|E_ACCESSDENIED') {
            Add-Result 'Docker image build' 'BLOCKED' 'Docker Engine denied access to this process; image build was not attempted.'
        } else {
            Add-Result 'Docker image build' 'BLOCKED' 'Docker daemon is unavailable; image build was not attempted.'
        }
    } else {
        Add-Result 'Docker image build' 'BLOCKED' 'docker is not installed.'
    }
    Add-Result 'Local cluster/CNI packet acceptance' 'BLOCKED' 'No kubectl apply or live packet probe is run by this offline validator.'
    Add-Result 'Local orchestrator PVC restart persistence' 'BLOCKED' 'Requires a deployed kind-quantumshield cluster; run scripts/test-local-state-volume.ps1 manually before the demo.'
    Add-Result 'PQC TLS hybrid/classical handshake' 'BLOCKED' 'Requires the built PQC image, local Secret and a live local port-forward; only safe fixtures are run here.'
    Add-Result 'Ambient HBONE PQC acceptance' 'BLOCKED' 'Optional Istio charts were not installed; no live HBONE group or SPIFFE policy proof was run.'
    Add-Result 'AWS Terraform plan/apply' 'SKIP' 'Cloud operations are outside this validator and remain manual.'
} finally {
    Pop-Location
    foreach ($name in $priorEnvironment.Keys) {
        if ($null -eq $priorEnvironment[$name]) { Remove-Item "Env:$name" -ErrorAction SilentlyContinue }
        else { Set-Item "Env:$name" $priorEnvironment[$name] }
    }
}

$results | Format-Table -Wrap -AutoSize
$failed = @($results | Where-Object Status -eq 'FAIL').Count
Write-Output ("PASS={0} FAIL={1} SKIP={2} BLOCKED={3}" -f
    @($results | Where-Object Status -eq 'PASS').Count,
    $failed,
    @($results | Where-Object Status -eq 'SKIP').Count,
    @($results | Where-Object Status -eq 'BLOCKED').Count)
if ($failed) { exit 1 }
