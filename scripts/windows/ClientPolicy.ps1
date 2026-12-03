# Insider template defaults. These preserve BitLocker itself and an
# administrator's ability to deliberately configure encryption later.
. (Join-Path $PSScriptRoot 'Prepare-OsEncryption.ps1')

function Get-MoxpackClientPolicy {
    $tpm = Get-Tpm -ErrorAction Stop
    $secureBoot = Confirm-SecureBootUEFI -ErrorAction Stop
    $automaticEncryption = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\BitLocker' -Name PreventDeviceEncryption -ErrorAction SilentlyContinue
    $prevent = $null
    if ($null -ne $automaticEncryption) { $prevent = $automaticEncryption.PreventDeviceEncryption }
    $os = @(Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop)
    if ($os.Count -ne 1 -or [string]$os[0].SystemDrive -notmatch '^[A-Za-z]:$' -or
        [string]$os[0].SystemDrive -ne $env:SystemDrive) { throw 'Cannot establish the Windows system-volume identity' }
    return @{
        schema_version=1; tpm_present=$tpm.TpmPresent; secure_boot_enabled=$secureBoot;
        prevent_device_encryption=$prevent; os_volume=(Get-MoxpackOsEncryptionState -MountPoint $os[0].SystemDrive)
    }
}

function Assert-MoxpackClientPolicy {
    param([Parameter(Mandatory=$true)]$Policy, [switch]$RequireDecrypted)
    if ($Policy.schema_version -ne 1 -or $Policy.tpm_present -isnot [bool] -or $Policy.tpm_present -ne $false) {
        throw 'Insider template must have no virtual TPM'
    }
    if ($Policy.secure_boot_enabled -isnot [bool] -or $Policy.secure_boot_enabled -ne $true) { throw 'Insider Secure Boot must remain enabled' }
    if ($Policy.prevent_device_encryption -isnot [int] -or $Policy.prevent_device_encryption -ne 1) { throw 'Insider automatic device encryption must be disabled with DWORD PreventDeviceEncryption=1' }
    if (-not $Policy.os_volume -or $Policy.os_volume.volume_type -ne 'OperatingSystem' -or $Policy.os_volume.lock_status -ne 'Unlocked') {
        throw 'Insider Windows volume evidence is invalid'
    }
    if ($RequireDecrypted -and -not (Test-MoxpackOsEncryptionReady $Policy.os_volume)) { throw 'Insider clone OS volume must remain fully decrypted with protection off' }
}

function Set-MoxpackClientPolicy {
    param([Parameter(Mandatory=$true)][ValidateSet('windows11-insider')][string]$ProfileId)
    $path = 'HKLM:\SYSTEM\CurrentControlSet\Control\BitLocker'
    if (-not (Test-Path -LiteralPath $path)) { New-Item -Path $path -ErrorAction Stop | Out-Null }
    New-ItemProperty -LiteralPath $path -Name PreventDeviceEncryption -Value 1 -PropertyType DWord -Force -ErrorAction Stop | Out-Null
    $policy = Get-MoxpackClientPolicy
    Assert-MoxpackClientPolicy -Policy $policy
    return $policy
}
