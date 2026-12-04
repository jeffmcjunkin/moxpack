param([string]$ScriptPath = (Join-Path $PSScriptRoot '../windows/legacy2003/PreLogon.vbs'))
$ErrorActionPreference = 'Stop'
$ScriptPath = (Resolve-Path -LiteralPath $ScriptPath).Path
if (-not [Environment]::Is64BitProcess) { throw 'Use native 64-bit PowerShell for this isolated Windows test' }
$path = 'SOFTWARE\Microsoft\Windows\CurrentVersion\R2Setup'
$native = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
$wow = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry32')
$created = $false
try {
    foreach ($base in @($native, $wow)) {
        $existing = $base.OpenSubKey($path)
        if ($null -ne $existing) {
            $existing.Dispose()
            throw 'Pre-logon native test requires absent R2Setup keys in both views'
        }
    }
    & (Join-Path $env:WINDIR 'SysWOW64/cscript.exe') //B //NoLogo $ScriptPath 2>$null
    if ($LASTEXITCODE -ne 1) { throw 'WOW64 host was not rejected' }
    foreach ($base in @($native, $wow)) {
        $unexpected = $base.OpenSubKey($path)
        if ($null -ne $unexpected) {
            $unexpected.Dispose()
            throw 'WOW64 rejection changed the registry'
        }
    }
    $created = $true
    & (Join-Path $env:WINDIR 'System32/cscript.exe') //B //NoLogo $ScriptPath
    if ($LASTEXITCODE -ne 0) { throw 'Native pre-logon failed' }
    $key = $native.OpenSubKey($path)
    if ($null -eq $key) { throw 'Native marker was not created' }
    try {
        if ($key.GetValueKind('cd2chain') -ne 'DWord' -or $key.GetValue('cd2chain') -ne 0) { throw 'Native marker type/value differs' }
        if (@($key.GetValueNames()).Count -ne 1) { throw 'Pre-logon wrote unrelated values' }
    } finally { $key.Dispose() }
    $unexpected = $wow.OpenSubKey($path)
    if ($null -ne $unexpected) {
        $unexpected.Dispose()
        throw 'Native pre-logon wrote the WOW64 registry view'
    }
    Write-Output 'NT5 pre-logon native registry checks passed'
} finally {
    try {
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
    } finally { $native.Dispose(); $wow.Dispose() }
}
