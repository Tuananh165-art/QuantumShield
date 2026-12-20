[CmdletBinding()]
param(
    [string] $Directory,
    [securestring] $AlertWebhookUrl,
    [switch] $SelfTest
)

$ErrorActionPreference = 'Stop'

function ConvertTo-SecretHex([byte[]] $Bytes) {
    return [BitConverter]::ToString($Bytes).Replace('-', '').ToLowerInvariant()
}

function ConvertTo-SecretFileContent([string] $Name, [byte[]] $Bytes) {
    if ($Name -in @('approval-hmac', 'evidence-seed', 'readiness-seed')) { return ,$Bytes }
    return ,([Text.Encoding]::ASCII.GetBytes((ConvertTo-SecretHex $Bytes)))
}

function New-SecretMaterial {
    $names = @(
        'operator-token', 'falco-webhook-secret', 'falco-forwarder-token',
        'k8s-mcp', 'forensics-mcp', 'github-mcp', 'containment-mcp', 'trivy-mcp',
        'evidence-seed', 'readiness-seed', 'approval-hmac', 'grafana-admin-password'
    )
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $materials = @{}
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    try {
        foreach ($name in $names) {
            do {
                $bytes = [byte[]]::new(32)
                $rng.GetBytes($bytes)
                $fingerprint = ConvertTo-SecretHex $bytes
            } while (!$seen.Add($fingerprint))
            $materials[$name] = $bytes
        }
    } finally {
        $rng.Dispose()
    }
    return $materials
}

function Test-SecretMaterial {
    $materials = New-SecretMaterial
    $expectedNames = @(
        'operator-token', 'falco-webhook-secret', 'falco-forwarder-token',
        'k8s-mcp', 'forensics-mcp', 'github-mcp', 'containment-mcp', 'trivy-mcp',
        'evidence-seed', 'readiness-seed', 'approval-hmac', 'grafana-admin-password'
    )
    if ($materials.Count -ne $expectedNames.Count -or @($materials.Keys | Where-Object { $_ -notin $expectedNames }).Count) {
        throw 'Unexpected local secret file set.'
    }
    $fingerprints = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($name in $materials.Keys) {
        $bytes = [byte[]]$materials[$name]
        if ($bytes.Length -ne 32 -or !$fingerprints.Add((ConvertTo-SecretHex $bytes))) {
            throw "Invalid or duplicate secret material for $name."
        }
        if ($name -notin @('approval-hmac', 'evidence-seed', 'readiness-seed')) {
            $text = ConvertTo-SecretHex $bytes
            if ($text -notmatch '^[0-9a-f]{64}$' -or $text.Contains("`n") -or $text.Contains("`r")) {
                throw "Invalid text credential format for $name."
            }
        }
        $fixture = [byte[]](0..31)
        $actual = ConvertTo-SecretFileContent $name $fixture
        [byte[]]$expected = if ($name -in @('approval-hmac', 'evidence-seed', 'readiness-seed')) {
            $fixture
        } else {
            [Text.Encoding]::ASCII.GetBytes('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f')
        }
        if ([Convert]::ToBase64String($actual) -cne [Convert]::ToBase64String($expected)) {
            throw "Invalid file encoding for $name."
        }
    }
    Write-Output 'QuantumShield local secret generator self-test passed.'
}

function Assert-ApprovalWebhookUrl([string] $Url) {
    if ($Url -cnotmatch '^https://(hooks\.slack\.com/services/[A-Z0-9]+/[A-Z0-9]+/[A-Za-z0-9]+|discord\.com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9._-]+)$') {
        throw 'Approval webhook URL must be an exact Slack or Discord HTTPS incoming-webhook URL.'
    }
}

function Assert-SecureApprovalWebhookUrl([securestring] $Url) {
    if (!$Url -or $Url.Length -eq 0) { throw 'Approval webhook URL cannot be empty.' }
    $pointer = [IntPtr]::Zero
    try {
        $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Url)
        Assert-ApprovalWebhookUrl ([Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer))
    } finally {
        if ($pointer -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) }
    }
}

function Assert-SecretDirectoryAcl([string] $Path, [string] $OwnerSid, [string[]] $AllowedSids) {
    $actual = Get-Acl -LiteralPath $Path
    if (!$actual.AreAccessRulesProtected -or
        $actual.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne $OwnerSid -or
        $actual.Access.Count -ne $AllowedSids.Count) {
        throw "Could not verify the protected ACL on secret directory: $Path"
    }
    foreach ($rule in $actual.Access) {
        $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
        if ($sid -notin $AllowedSids -or
            $rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow -or
            $rule.FileSystemRights -ne [System.Security.AccessControl.FileSystemRights]::FullControl -or
            $rule.IsInherited) {
            throw "Secret directory has an unexpected ACL: $Path"
        }
    }
}

if ($SelfTest) {
    if ($PSBoundParameters.ContainsKey('Directory') -or $PSBoundParameters.ContainsKey('AlertWebhookUrl')) {
        throw '-Directory and -AlertWebhookUrl cannot be combined with -SelfTest.'
    }
    Test-SecretMaterial
    Assert-ApprovalWebhookUrl 'https://hooks.slack.com/services/T00000000/B00000000/secret'
    Assert-ApprovalWebhookUrl 'https://discord.com/api/webhooks/123456789012345678/token'
    foreach ($invalidUrl in @('http://hooks.slack.com/services/T/B/token', 'https://hooks.slack.com.evil/services/T/B/token')) {
        try { Assert-ApprovalWebhookUrl $invalidUrl }
        catch { continue }
        throw 'Approval webhook URL self-test accepted an unsupported URL.'
    }
    Assert-SecureApprovalWebhookUrl (ConvertTo-SecureString 'https://hooks.slack.com/services/T/B/token' -AsPlainText -Force)
    $rejectedSecureUrl = $false
    try { Assert-SecureApprovalWebhookUrl (ConvertTo-SecureString 'https://hooks.slack.com.evil/services/T/B/token' -AsPlainText -Force) }
    catch {
        if ($_.Exception.Message -ne 'Approval webhook URL must be an exact Slack or Discord HTTPS incoming-webhook URL.') { throw }
        $rejectedSecureUrl = $true
    }
    if (!$rejectedSecureUrl) { throw 'Secure approval webhook URL self-test accepted an unsupported URL.' }
    return
}

if ($env:OS -ne 'Windows_NT') { throw 'Local secret files require Windows ACL support.' }
if ([string]::IsNullOrWhiteSpace($Directory)) { throw 'Pass a new, private directory with -Directory.' }
if ($PSBoundParameters.ContainsKey('AlertWebhookUrl')) { Assert-SecureApprovalWebhookUrl $AlertWebhookUrl }

if (-not ('QShieldPathIdentity' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

public static class QShieldPathIdentity
{
    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Length;
        public IntPtr SecurityDescriptor;
        public int InheritHandle;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandle(SafeFileHandle handle, StringBuilder path, uint length, uint flags);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "CreateDirectoryW", SetLastError = true)]
    private static extern bool CreateDirectoryNative(string path, ref SecurityAttributes security);

    public static void CreateExclusive(string path, byte[] securityDescriptor)
    {
        var descriptor = Marshal.AllocHGlobal(securityDescriptor.Length);
        try
        {
            Marshal.Copy(securityDescriptor, 0, descriptor, securityDescriptor.Length);
            var security = new SecurityAttributes
            {
                Length = Marshal.SizeOf(typeof(SecurityAttributes)),
                SecurityDescriptor = descriptor,
                InheritHandle = 0
            };
            if (!CreateDirectoryNative(path, ref security)) throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        finally { Marshal.FreeHGlobal(descriptor); }
    }

    public static string Resolve(string path)
    {
        using (var handle = CreateFile(path, 0, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero))
        {
            if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            var buffer = new StringBuilder(32768);
            var length = GetFinalPathNameByHandle(handle, buffer, (uint)buffer.Capacity, 0);
            if (length == 0 || length >= buffer.Capacity) throw new Win32Exception(Marshal.GetLastWin32Error());
            return buffer.ToString();
        }
    }
}
'@
}

$target = [IO.Path]::GetFullPath($Directory)
$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..')).TrimEnd([IO.Path]::DirectorySeparatorChar)
$localRoot = [IO.Path]::GetFullPath($env:LOCALAPPDATA).TrimEnd([IO.Path]::DirectorySeparatorChar)
$profileHome = [IO.Path]::GetFullPath($env:USERPROFILE).TrimEnd([IO.Path]::DirectorySeparatorChar)
$ancestor = $target
while ($ancestor -and !(Test-Path -LiteralPath $ancestor)) {
    $parent = [IO.Directory]::GetParent($ancestor)
    if (!$parent) { break }
    $ancestor = $parent.FullName
}
$nearestExistingAncestor = $ancestor
$existingAncestors = @()
while ($ancestor) {
    $item = Get-Item -LiteralPath $ancestor -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Secret path cannot pass through a junction or symbolic link: $ancestor"
    }
    $existingAncestors += $item.FullName
    $parent = [IO.Directory]::GetParent($ancestor)
    if (!$parent) { break }
    $ancestor = $parent.FullName
}
if (Test-Path -LiteralPath $target) { throw 'The target directory already exists; refusing to overwrite it.' }
$targetFinal = [QShieldPathIdentity]::Resolve($nearestExistingAncestor)
$relativeTarget = $target.Substring($nearestExistingAncestor.Length).TrimStart([char[]]@([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar))
if ($relativeTarget) { $targetFinal = $targetFinal.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar + $relativeTarget }
$repoFinal = [QShieldPathIdentity]::Resolve($repo)
$localRootFinal = [QShieldPathIdentity]::Resolve($localRoot)
$profileHomeFinal = [QShieldPathIdentity]::Resolve($profileHome)
$profileSecretRootFinal = [IO.Path]::Combine($profileHomeFinal, '.qshield-local-secrets')
$uncPrefix = '\\?\UNC\'
if ($repoFinal.StartsWith($uncPrefix, [StringComparison]::OrdinalIgnoreCase) -or
    $localRootFinal.StartsWith($uncPrefix, [StringComparison]::OrdinalIgnoreCase) -or
    $profileHomeFinal.StartsWith($uncPrefix, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'UNC repository or user data paths are not supported for local secret generation.'
}
$localPrefix = $localRootFinal.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
$profileSecretPrefix = $profileSecretRootFinal.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
$repoPrefix = $repoFinal.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
if (!$targetFinal.StartsWith($localPrefix, [StringComparison]::OrdinalIgnoreCase) -and
    !$targetFinal.StartsWith($profileSecretPrefix, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Secret files must be stored below LocalAppData or the private .qshield-local-secrets profile directory.'
}
if ($targetFinal.Equals($repoFinal, [StringComparison]::OrdinalIgnoreCase) -or
    $targetFinal.StartsWith($repoPrefix, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Secret files must be stored outside the repository.'
}

$currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$systemSid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$administratorsSid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$trustedInstallerSid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
$trustedSids = @($currentSid, $systemSid, $administratorsSid)
$trustedSidValues = @($trustedSids | ForEach-Object { $_.Value })
$trustedParentSidValues = @($trustedSidValues) + $trustedInstallerSid.Value
$unsafeAncestorRights = [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
    [System.Security.AccessControl.FileSystemRights]::Delete -bor
    [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
    [System.Security.AccessControl.FileSystemRights]::TakeOwnership
foreach ($parentPath in $existingAncestors) {
    $parentAcl = Get-Acl -LiteralPath $parentPath
    if ($parentAcl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -notin $trustedParentSidValues) {
        throw "A parent directory is not owned by the current user or a trusted Windows administrator: $parentPath"
    }
    $unsafeParentRights = $unsafeAncestorRights
    if ($parentPath.Equals($nearestExistingAncestor, [StringComparison]::OrdinalIgnoreCase)) {
        $unsafeParentRights = $unsafeParentRights -bor [System.Security.AccessControl.FileSystemRights]::CreateDirectories
    }
    foreach ($rule in $parentAcl.Access) {
        $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
        if ($rule.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow -and
            ($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0 -and
            $sid -notin $trustedParentSidValues -and ($rule.FileSystemRights -band $unsafeParentRights) -ne 0) {
            throw "A parent directory grants another identity permission to create or replace secret files: $parentPath"
        }
    }
}

$acl = [System.Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true, $false)
$acl.SetOwner($currentSid)
$inheritance = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
    [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
foreach ($sid in @(
    $currentSid,
    $systemSid,
    $administratorsSid
)) {
    $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
        $sid,
        [System.Security.AccessControl.FileSystemRights]::FullControl,
        $inheritance,
        [System.Security.AccessControl.PropagationFlags]::None,
        [System.Security.AccessControl.AccessControlType]::Allow
    )
    [void]$acl.AddAccessRule($rule)
}

$targetParent = [IO.Directory]::GetParent($target).FullName
if ($PSVersionTable.PSEdition -eq 'Desktop') {
    [void][IO.Directory]::CreateDirectory($targetParent, $acl)
} else {
    [System.IO.FileSystemAclExtensions]::CreateDirectory($acl, $targetParent) | Out-Null
}
Assert-SecretDirectoryAcl $targetParent $currentSid.Value $trustedSidValues
$securityDescriptor = $acl.GetSecurityDescriptorBinaryForm()
[QShieldPathIdentity]::CreateExclusive($target, $securityDescriptor)
Assert-SecretDirectoryAcl $target $currentSid.Value $trustedSidValues
$materials = New-SecretMaterial
foreach ($name in $materials.Keys) {
    $contents = ConvertTo-SecretFileContent $name ([byte[]]$materials[$name])
    $path = Join-Path $target $name
    $stream = [IO.FileStream]::new($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $stream.Write($contents, 0, $contents.Length)
        $stream.Flush($true)
    } finally {
        $stream.Dispose()
    }
    Write-Output $path
}
if ($PSBoundParameters.ContainsKey('AlertWebhookUrl')) {
    $secretPointer = [IntPtr]::Zero
    $webhookBytes = $null
    try {
        $secretPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($AlertWebhookUrl)
        $webhookUrl = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($secretPointer)
        $webhookBytes = [Text.Encoding]::ASCII.GetBytes($webhookUrl)
        $webhookPath = Join-Path $target 'alert-webhook-url'
        $stream = [IO.FileStream]::new($webhookPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try {
            $stream.Write($webhookBytes, 0, $webhookBytes.Length)
            $stream.Flush($true)
        } finally { $stream.Dispose() }
        Write-Output $webhookPath
    } finally {
        if ($secretPointer -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($secretPointer) }
        if ($webhookBytes) { [Array]::Clear($webhookBytes, 0, $webhookBytes.Length) }
        $webhookUrl = $null
    }
}
