param([string]$ScriptPath = (Join-Path $PSScriptRoot '../windows/legacy2003/PreLogon.cmd'))
$ErrorActionPreference = 'Stop'
$ScriptPath = (Resolve-Path -LiteralPath $ScriptPath).Path
if (-not [Environment]::Is64BitProcess) { throw 'Use native 64-bit PowerShell for this isolated Windows test' }
if ($env:WINDIR -ine 'C:\WINDOWS') { throw 'The production wrapper requires C:\WINDOWS' }
$path = 'SOFTWARE\Microsoft\Windows\CurrentVersion\R2Setup'
$root = 'C:\Moxpack'
$private = Join-Path $root 'private'
$native = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
$wow = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry32')
$created = $false
$directoryCreated = $false
$aclKey = $null
$originalAcl = $null
$completionRoot = $null
$oldErrorLevel = [Environment]::GetEnvironmentVariable('ERRORLEVEL', 'Process')

function Read-Capture([string]$Name) {
    $file = Join-Path $private $Name
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing capture: $Name" }
    return [IO.File]::ReadAllText($file).Trim()
}

function Invoke-PreLogon {
    # Match the exact fixed native CMDLINES invocation.
    & 'C:\WINDOWS\System32\cmd.exe' /d /c C:\Moxpack\PreLogon.cmd
    return $LASTEXITCODE
}

function Assert-CapturedExit([string]$Name, [string]$Value) {
    $file = Join-Path $private $Name
    $expected = $Value + "`r`n"
    if ([IO.File]::ReadAllBytes($file).Length -ne $expected.Length -or
        [IO.File]::ReadAllText($file) -cne $expected) { throw "Exact native exit capture differs: $Name" }
}

function Invoke-CompletionCheck([string]$Label, [bool]$ExpectedPass) {
    $stdout = Join-Path $completionRoot ($Label + '.stdout')
    $stderr = Join-Path $completionRoot ($Label + '.stderr')
    $test = (Resolve-Path (Join-Path $PSScriptRoot 'test_nt5_guest.vbs')).Path
    $arguments = '//B //NoLogo "' + $test + '" "' + $completionRoot + '" prelogon-completion'
    $process = Start-Process 'C:\WINDOWS\System32\cscript.exe' -ArgumentList $arguments -PassThru -Wait -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    if ($ExpectedPass) {
        if ($process.ExitCode -ne 0 -or [IO.File]::ReadAllText($stderr) -ne '') { throw 'Actual native completion captures were rejected' }
        $proof = [IO.File]::ReadAllText($stdout) | ConvertFrom-Json
        if ($proof.passed -ne $true) { throw 'Native completion gate omitted success evidence' }
    } elseif ($process.ExitCode -ne 1 -or [IO.File]::ReadAllText($stderr) -notmatch 'Moxpack NT5:') {
        throw "Invalid native completion captures were not rejected: $Label"
    }
}

function Assert-NativeMarker {
    $key = $native.OpenSubKey($path)
    if ($null -eq $key) { throw 'Native marker was not created' }
    try {
        if ($key.GetValueKind('cd2chain') -ne 'DWord' -or $key.GetValue('cd2chain') -ne 0) { throw 'Native marker type/value differs' }
        if (@($key.GetValueNames()).Count -ne 1 -or @($key.GetSubKeyNames()).Count -ne 0) { throw 'Pre-logon wrote unrelated values or subkeys' }
    } finally { $key.Dispose() }
    $unexpected = $wow.OpenSubKey($path)
    if ($null -ne $unexpected) {
        $unexpected.Dispose()
        throw 'Native pre-logon wrote the WOW64 registry view'
    }
}

function Restore-OwnedAcl {
    $restore = New-Object System.Security.AccessControl.RegistrySecurity
    $restore.SetSecurityDescriptorBinaryForm($originalAcl, [System.Security.AccessControl.AccessControlSections]::Access)
    $aclKey.SetAccessControl($restore)
}

try {
    foreach ($base in @($native, $wow)) {
        $existing = $base.OpenSubKey($path)
        if ($null -ne $existing) {
            $existing.Dispose()
            throw 'Pre-logon native test requires absent R2Setup keys in both views'
        }
    }
    if (Test-Path -LiteralPath $root) { throw 'Pre-logon native test requires an absent C:\Moxpack directory' }
    New-Item -ItemType Directory -Path $private | Out-Null
    $directoryCreated = $true
    Copy-Item -LiteralPath $ScriptPath -Destination (Join-Path $root 'PreLogon.cmd')
    if ((Get-FileHash -LiteralPath $ScriptPath).Hash -cne (Get-FileHash -LiteralPath (Join-Path $root 'PreLogon.cmd')).Hash) { throw 'Production wrapper copy differs' }

    # A shadowing inherited variable must not mask the actual reg exit code.
    [Environment]::SetEnvironmentVariable('ERRORLEVEL', '73', 'Process')
    $created = $true
    if ((Invoke-PreLogon) -ne 0) { throw 'Native pre-logon failed' }
    Assert-NativeMarker
    foreach ($name in @('prelogon-add.exit-code.txt', 'prelogon-query.exit-code.txt', 'prelogon.exit-code.txt')) {
        Assert-CapturedExit $name '0'
    }
    if ((Read-Capture 'prelogon-query.stdout.log') -notmatch 'cd2chain\s+REG_DWORD\s+0x0') { throw 'Native query did not capture exact marker readback' }
    foreach ($name in @('prelogon-add.stderr.log', 'prelogon-query.stderr.log')) {
        if ((Read-Capture $name) -cne '') { throw "Unexpected success stderr: $name" }
    }

    # Exercise Bootstrap's actual completion gate in a separate WSH process.
    # This fixture only reads private captures and does not touch the registry.
    $completionRoot = Join-Path ([IO.Path]::GetTempPath()) ('nt5 prelogon completion ' + [guid]::NewGuid().ToString('N'))
    $completionPrivate = Join-Path $completionRoot 'private'
    New-Item -ItemType Directory -Path $completionPrivate | Out-Null
    foreach ($name in @('Bootstrap.vbs', 'WindowsUpdate.vbs')) {
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot ('../windows/legacy2003/' + $name)) -Destination (Join-Path $completionRoot $name)
    }
    $captureNames = @('prelogon-add.exit-code.txt', 'prelogon-query.exit-code.txt', 'prelogon.exit-code.txt')
    foreach ($name in $captureNames) { Copy-Item -LiteralPath (Join-Path $private $name) -Destination (Join-Path $completionPrivate $name) }
    Invoke-CompletionCheck 'actual-success' $true
    $cases = @(
        @{ Label='absent'; Content=$null },
        @{ Label='incomplete'; Content="not-complete`r`n" },
        @{ Label='nonzero'; Content="1`r`n" },
        @{ Label='malformed'; Content="0 `r`n" }
    )
    foreach ($name in $captureNames) {
        foreach ($case in $cases) {
            foreach ($reset in $captureNames) { [IO.File]::WriteAllText((Join-Path $completionPrivate $reset), "0`r`n", [Text.Encoding]::ASCII) }
            $target = Join-Path $completionPrivate $name
            if ($null -eq $case.Content) { Remove-Item -LiteralPath $target } else { [IO.File]::WriteAllText($target, $case.Content, [Text.Encoding]::ASCII) }
            Invoke-CompletionCheck ($name + '-' + $case.Label) $false
        }
    }

    # Deny a real reg.exe write only on this test-owned key. Retain an open
    # permission handle to restore the original DACL even after denial.
    $aclKey = $native.OpenSubKey($path, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
        [System.Security.AccessControl.RegistryRights]::ReadPermissions -bor [System.Security.AccessControl.RegistryRights]::ChangePermissions)
    $originalAcl = $aclKey.GetAccessControl([System.Security.AccessControl.AccessControlSections]::Access).GetSecurityDescriptorBinaryForm()
    try {
        $acl = New-Object System.Security.AccessControl.RegistrySecurity
        $acl.SetSecurityDescriptorBinaryForm($originalAcl, [System.Security.AccessControl.AccessControlSections]::Access)
        $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        $rule = New-Object System.Security.AccessControl.RegistryAccessRule($sid, 'SetValue', 'Deny')
        $acl.AddAccessRule($rule)
        $aclKey.SetAccessControl($acl)
        if ((Invoke-PreLogon) -ne 1) { throw 'Actual native reg ADD failure was not propagated' }
        Assert-CapturedExit 'prelogon-add.exit-code.txt' '1'
        Assert-CapturedExit 'prelogon.exit-code.txt' '1'
        Assert-CapturedExit 'prelogon-query.exit-code.txt' 'not-run'
        if ((Read-Capture 'prelogon-query.stdout.log') -cne '' -or (Read-Capture 'prelogon-query.stderr.log') -cne '') { throw 'Failed ADD retained stale query output' }
        if ((Read-Capture 'prelogon-add.stderr.log') -eq '') { throw 'ADD failure diagnostic was lost' }
    } finally { Restore-OwnedAcl }
    Assert-NativeMarker
    Write-Output 'NT5 pre-logon native registry, failure propagation, exact captures, and 12 invalid completion checks passed'
} finally {
    [Environment]::SetEnvironmentVariable('ERRORLEVEL', $oldErrorLevel, 'Process')
    try {
        if ($null -ne $aclKey) {
            if ($null -ne $originalAcl) { Restore-OwnedAcl }
            $aclKey.Dispose()
        }
        if ($created) {
            $owned = $native.OpenSubKey($path)
            if ($null -ne $owned) {
                try {
                    if (@($owned.GetSubKeyNames()).Count -ne 0 -or
                        @($owned.GetValueNames()).Count -ne 1 -or
                        $owned.GetValueNames()[0] -cne 'cd2chain' -or
                        $owned.GetValueKind('cd2chain') -ne 'DWord' -or
                        $owned.GetValue('cd2chain') -ne 0) {
                        throw 'Unexpected R2Setup changes retained for diagnosis'
                    }
                } finally { $owned.Dispose() }
                $native.DeleteSubKey($path, $true)
            }
        }
        if ($directoryCreated) { Remove-Item -LiteralPath $root -Recurse -Force }
        if ($null -ne $completionRoot -and (Test-Path -LiteralPath $completionRoot)) { Remove-Item -LiteralPath $completionRoot -Recurse -Force }
    } finally { $native.Dispose(); $wow.Dispose() }
}
