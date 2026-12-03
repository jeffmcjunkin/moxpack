# Template preparation only: decrypt the Windows volume before Sysprep without
# changing automatic-device-encryption policy for deployed clones.
function Get-MoxpackEncryptionClock {
    return [Diagnostics.Stopwatch]::GetTimestamp() / [double][Diagnostics.Stopwatch]::Frequency
}

function Get-MoxpackOsEncryptionState {
    param([Parameter(Mandatory=$true)][string]$MountPoint)
    $volumes = @(Get-BitLockerVolume -MountPoint $MountPoint -ErrorAction Stop)
    if ($volumes.Count -ne 1) { throw 'Expected exactly one BitLocker operating-system volume' }
    $volume = $volumes[0]
    if ([string]$volume.MountPoint -ne $MountPoint -or [string]$volume.VolumeType -ne 'OperatingSystem' -or
        [string]$volume.LockStatus -ne 'Unlocked') { throw 'BitLocker volume does not match the unlocked Windows volume' }
    if ([string]$volume.VolumeStatus -notin @('FullyDecrypted','FullyEncrypted','EncryptionInProgress','DecryptionInProgress','EncryptionPaused','DecryptionPaused') -or
        [string]$volume.ProtectionStatus -notin @('On','Off') -or
        $null -eq $volume.EncryptionPercentage -or $volume.EncryptionPercentage -is [bool] -or
        [string]$volume.EncryptionPercentage -notmatch '^\d{1,3}$' -or [int]$volume.EncryptionPercentage -gt 100) {
        throw 'BitLocker returned an unknown or invalid encryption state'
    }
    # Never serialize protectors or recovery material into a build receipt.
    return @{
        mount_point=[string]$volume.MountPoint; volume_type=[string]$volume.VolumeType;
        volume_status=[string]$volume.VolumeStatus; encryption_percentage=[int]$volume.EncryptionPercentage;
        protection_status=[string]$volume.ProtectionStatus; lock_status=[string]$volume.LockStatus;
        encryption_method=[string]$volume.EncryptionMethod
    }
}

function Test-MoxpackOsEncryptionReady {
    param($State)
    return ($State.volume_status -eq 'FullyDecrypted' -and $State.encryption_percentage -eq 0 -and $State.protection_status -eq 'Off')
}

function Invoke-MoxpackPrepareOsEncryption {
    param(
        [Parameter(Mandatory=$true)][ValidateSet('windows11-insider')][string]$ProfileId,
        [Parameter(Mandatory=$true)][string]$ReceiptPath,
        [ValidateRange(1,1800)][int]$TimeoutSeconds = 1800,
        [ValidateRange(1,30)][int]$PollSeconds = 5
    )
    $receipt = @{schema_version=1; profile_id=$ProfileId; purpose='sysprep_os_volume_decryption';
        started_at=[DateTime]::UtcNow.ToString('o'); passed=$false; decryption_requested=$false; policy_changes=$false}
    try {
        $os = @(Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop)
        if ($os.Count -ne 1 -or [string]$os[0].SystemDrive -notmatch '^[A-Za-z]:$' -or
            [string]$os[0].SystemDrive -ne $env:SystemDrive) { throw 'Cannot establish the Windows system-volume identity' }
        $mount = [string]$os[0].SystemDrive
        $receipt.mount_point = $mount
        $receipt.before = Get-MoxpackOsEncryptionState -MountPoint $mount
        $receipt.after = $receipt.before
        Write-MoxpackJson $receipt $ReceiptPath
        if (-not (Test-MoxpackOsEncryptionReady $receipt.before)) {
            if ($receipt.before.volume_status -eq 'FullyDecrypted') { throw 'Decrypted Windows volume has inconsistent percentage or protection state' }
            if ($receipt.before.volume_status -ne 'DecryptionInProgress') {
                # Supported operation on this one OS volume only. A failure
                # (including stored auto-unlock keys) stops preparation; do not
                # clear unrelated keys, alter policy, or touch data volumes.
                $receipt.decryption_requested = $true
                Write-MoxpackJson $receipt $ReceiptPath
                Disable-BitLocker -MountPoint $mount -Confirm:$false -ErrorAction Stop | Out-Null
            }
            $started = Get-MoxpackEncryptionClock
            do {
                $receipt.after = Get-MoxpackOsEncryptionState -MountPoint $mount
                $elapsed = (Get-MoxpackEncryptionClock) - $started
                $receipt.elapsed_seconds = [Math]::Round($elapsed, 2)
                Write-MoxpackJson $receipt $ReceiptPath
                if (Test-MoxpackOsEncryptionReady $receipt.after) { break }
                if ($receipt.after.volume_status -eq 'FullyDecrypted') { throw 'Decrypted Windows volume has inconsistent percentage or protection state' }
                if ($elapsed -ge $TimeoutSeconds) { throw ('Windows volume did not fully decrypt within ' + $TimeoutSeconds + ' seconds') }
                Start-Sleep -Seconds ([Math]::Min($PollSeconds, [Math]::Ceiling($TimeoutSeconds - $elapsed)))
            } while ($true)
        }
        if (-not (Test-MoxpackOsEncryptionReady $receipt.after)) { throw 'Windows volume is not ready for Sysprep' }
        $receipt.passed = $true
        $receipt.completed_at = [DateTime]::UtcNow.ToString('o')
        Write-MoxpackJson $receipt $ReceiptPath
        return $receipt
    } catch {
        $receipt.error = $_.Exception.Message
        Write-MoxpackJson $receipt $ReceiptPath
        throw
    }
}
