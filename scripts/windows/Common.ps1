# Shared Windows PowerShell 4.0-compatible helpers. Dot-source this file.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$MoxpackRoot = 'C:\ProgramData\Moxpack'
New-Item -ItemType Directory -Path $MoxpackRoot -Force | Out-Null

function Get-MoxpackBuild {
    $version = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $revision = 0
    if ($null -ne $version.UBR) { $revision = [int]$version.UBR }
    return ('{0}.{1}' -f $version.CurrentBuildNumber, $revision)
}

function Test-MoxpackMinimumBuild([string]$Minimum) {
    if (-not $Minimum) { return $false }
    $actual = (Get-MoxpackBuild).Split('.')
    $expected = $Minimum.Split('.')
    if ($expected.Count -ne 2) { throw ('Invalid minimum build: ' + $Minimum) }
    # A new Windows generation is not interchangeable with a patched old one.
    return ([int]$actual[0] -eq [int]$expected[0] -and [int]$actual[1] -ge [int]$expected[1])
}

function Get-MoxpackMachineSid {
    # RID 500 identifies the built-in Administrator even if it has been renamed.
    # CIM works on Server 2012 R2, where Get-LocalUser is unavailable.
    $accounts = @(Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True" | Where-Object { $_.SID -match '^S-1-5-21-\d+-\d+-\d+-500$' })
    if ($accounts.Count -ne 1) { throw 'Cannot identify the local machine SID' }
    return ($accounts[0].SID -replace '-500$','')
}

function Get-MoxpackPendingReboot {
    $reasons = @()
    foreach ($path in @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootInProgress',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    )) {
        if (Test-Path $path) { $reasons += $path }
    }
    $rename = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
    if ($rename -and $rename.PendingFileRenameOperations) { $reasons += 'PendingFileRenameOperations' }
    $systemInfo = New-Object -ComObject Microsoft.Update.SystemInfo
    if ($systemInfo.RebootRequired) { $reasons += 'WindowsUpdate.RebootRequired' }
    return $reasons
}

function Get-MoxpackInstalledKbs {
    $items = @{}
    foreach ($hotfix in @(Get-HotFix)) { $items[$hotfix.HotFixID.ToUpperInvariant()] = $true }
    foreach ($package in @(Get-WindowsPackage -Online)) {
        if ($package.PackageState -in @('Installed', 'Superseded') -and $package.PackageName -match 'KB\d+') {
            $items[$Matches[0].ToUpperInvariant()] = $true
        }
    }
    return @($items.Keys | Sort-Object)
}

function Write-MoxpackJson($Value, [string]$Path) {
    $temporary = $Path + '.tmp'
    $Value | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $temporary -Encoding UTF8
    Move-Item -LiteralPath $temporary -Destination $Path -Force
}

function Read-MoxpackManifest([string]$Path) {
    $manifest = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    if ($manifest.schema_version -ne 1) { throw 'Unsupported patch manifest schema' }
    return $manifest
}
