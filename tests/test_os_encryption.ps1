$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'scripts/windows/Prepare-OsEncryption.ps1')

function New-State([string]$Status='FullyEncrypted', [int]$Percent=100, [string]$Protection='Off') {
    return [pscustomobject]@{MountPoint='C:';VolumeType='OperatingSystem';LockStatus='Unlocked';
        VolumeStatus=$Status;EncryptionPercentage=$Percent;ProtectionStatus=$Protection;EncryptionMethod='XtsAes128';KeyProtector='MUST_NOT_BE_RECORDED'}
}
function Reset-Fixture([object[]]$States) {
    $script:states=$States; $script:reads=0; $script:disableCalls=0; $script:clock=0
    $script:drive='C:'; $script:disableError=$false
    $script:receipts=New-Object 'System.Collections.Generic.List[object]'
}
function Get-CimInstance { param($ClassName,$ErrorAction)
    if ($ClassName -ne 'Win32_OperatingSystem') { throw 'Unexpected CIM query' }
    return [pscustomobject]@{SystemDrive=$script:drive}
}
function Get-BitLockerVolume { param($MountPoint,$ErrorAction)
    if ($MountPoint -ne 'C:') { throw 'Queried a volume outside the OS scope' }
    $index=[Math]::Min($script:reads,$script:states.Count-1); $script:reads++
    return $script:states[$index]
}
function Disable-BitLocker { param($MountPoint,[switch]$Confirm,$ErrorAction)
    if ($MountPoint -ne 'C:' -or $Confirm) { throw 'Unsafe decryption target or interactive prompt' }
    if (-not $script:receipts.Count -or -not $script:receipts[$script:receipts.Count-1].decryption_requested) { throw 'Mutation intent was not recorded first' }
    $script:disableCalls++
    if ($script:disableError) { throw 'Fixture decryption refusal' }
}
function Get-MoxpackEncryptionClock { return $script:clock }
function Start-Sleep { param($Seconds) $script:clock+=$Seconds }
function Write-MoxpackJson { param($Value,$Path)
    if ($Path -ne 'fixture.json') { throw 'Unexpected evidence path' }
    $json=$Value|ConvertTo-Json -Depth 8
    if ($json.Contains('MUST_NOT_BE_RECORDED')) { throw 'Protector material leaked into receipt' }
    $script:receipts.Add(($json|ConvertFrom-Json))
}
function Invoke-Fixture { return Invoke-MoxpackPrepareOsEncryption -ProfileId windows11-insider -ReceiptPath fixture.json -TimeoutSeconds 10 -PollSeconds 2 }
function Assert-Rejected([string]$Name,[scriptblock]$Action,[int]$ExpectedDisableCalls=0) {
    $rejected=$false
    try { & $Action | Out-Null } catch { $rejected=$true }
    if (-not $rejected -or $script:disableCalls -ne $ExpectedDisableCalls) { throw ('Unsafe encryption preparation accepted: '+$Name) }
}
$saved=$env:SystemDrive; $env:SystemDrive='C:'
try {
    Reset-Fixture @((New-State FullyDecrypted 0 Off))
    $r=Invoke-Fixture
    if (-not $r.passed -or $r.decryption_requested -or $script:disableCalls -or $script:reads -ne 1) { throw 'Decrypted OS volume was mutated' }
    Reset-Fixture @((New-State),(New-State DecryptionInProgress 50),(New-State FullyDecrypted 0))
    $r=Invoke-Fixture
    if (-not $r.passed -or -not $r.decryption_requested -or $script:disableCalls -ne 1 -or $r.before.encryption_percentage -ne 100 -or $r.after.encryption_percentage -ne 0 -or $r.policy_changes -ne $false) { throw 'Encrypted but unprotected OS volume did not decrypt with complete evidence' }
    Reset-Fixture @((New-State DecryptionInProgress 30),(New-State FullyDecrypted 0))
    $r=Invoke-Fixture
    if (-not $r.passed -or $script:disableCalls) { throw 'Existing decryption was restarted' }
    Reset-Fixture @((New-State DecryptionPaused 30),(New-State FullyDecrypted 0))
    $r=Invoke-Fixture
    if (-not $r.passed -or $script:disableCalls -ne 1) { throw 'Paused conversion was not resumed through supported decryption' }
    foreach ($case in @('wrong_mount','data_volume','locked','unknown_state','unknown_protection','invalid_percentage','inconsistent_decrypted_percentage','inconsistent_decrypted_protection')) {
        $s=New-State
        switch($case) {
            wrong_mount {$s.MountPoint='D:'}
            data_volume {$s.VolumeType='Data'}
            locked {$s.LockStatus='Locked'}
            unknown_state {$s.VolumeStatus='Unknown'}
            unknown_protection {$s.ProtectionStatus='Unknown'}
            invalid_percentage {$s.EncryptionPercentage=101}
            inconsistent_decrypted_percentage {$s.VolumeStatus='FullyDecrypted';$s.EncryptionPercentage=1}
            inconsistent_decrypted_protection {$s.VolumeStatus='FullyDecrypted';$s.EncryptionPercentage=0;$s.ProtectionStatus='On'}
        }
        Reset-Fixture @($s); Assert-Rejected $case {Invoke-Fixture}
    }
    Reset-Fixture @((New-State)); $script:drive='D:'
    Assert-Rejected wrong_system_drive {Invoke-Fixture}
    Reset-Fixture @((New-State))
    Assert-Rejected wrong_profile {Invoke-MoxpackPrepareOsEncryption -ProfileId server2025 -ReceiptPath fixture.json}
    Reset-Fixture @((New-State)); $script:disableError=$true
    Assert-Rejected decryption_api_error {Invoke-Fixture} 1
    if ($script:receipts[$script:receipts.Count-1].error -ne 'Fixture decryption refusal') { throw 'Decryption failure evidence was lost' }
    Reset-Fixture @((New-State),(New-State DecryptionInProgress 50))
    Assert-Rejected timeout {Invoke-Fixture} 1
    $r=$script:receipts[$script:receipts.Count-1]
    if ($r.passed -or $r.elapsed_seconds -ne 10 -or $r.after.encryption_percentage -ne 50 -or $r.error -notlike '*within 10 seconds') { throw 'Deadline did not fail closed with last observed state' }
    Reset-Fixture @((New-State),([pscustomobject]@{MountPoint='D:';VolumeType='Data';LockStatus='Unlocked'}))
    Assert-Rejected changed_volume_identity {Invoke-Fixture} 1
} finally { $env:SystemDrive=$saved }
Write-Output 'Passed 17 OS-encryption readiness, scope, evidence, and bounded-wait cases.'
