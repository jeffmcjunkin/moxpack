$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'scripts/windows/ClientPolicy.ps1')
$expectedPath='HKLM:\SYSTEM\CurrentControlSet\Control\BitLocker'
function Reset-Fixture {
    $script:tpm=$false;$script:secureBoot=$true;$script:prevent=[int]1;$script:keyExists=$true
    $script:volumeStatus='FullyDecrypted';$script:percentage=0;$script:protection='Off'
    $script:writes=New-Object 'System.Collections.Generic.List[string]'
}
function Get-Tpm { param($ErrorAction) return [pscustomobject]@{TpmPresent=$script:tpm} }
function Confirm-SecureBootUEFI { param($ErrorAction) return $script:secureBoot }
function Get-ItemProperty { param($LiteralPath,$Name,$ErrorAction)
    if ($LiteralPath -ne $expectedPath -or $Name -ne 'PreventDeviceEncryption') { throw 'Unexpected registry read' }
    if ($null -eq $script:prevent) { return $null }
    return [pscustomobject]@{PreventDeviceEncryption=$script:prevent}
}
function Get-CimInstance { param($ClassName,$ErrorAction)
    if ($ClassName -ne 'Win32_OperatingSystem') { throw 'Unexpected CIM query' }
    return [pscustomobject]@{SystemDrive='C:'}
}
function Get-BitLockerVolume { param($MountPoint,$ErrorAction)
    if ($MountPoint -ne 'C:') { throw 'Unexpected data-volume inspection' }
    return [pscustomobject]@{MountPoint='C:';VolumeType='OperatingSystem';LockStatus='Unlocked';VolumeStatus=$script:volumeStatus;EncryptionPercentage=$script:percentage;ProtectionStatus=$script:protection;EncryptionMethod='None';KeyProtector='DO_NOT_RECORD'}
}
function Test-Path { param($LiteralPath) if($LiteralPath -ne $expectedPath){throw 'Unexpected registry path'};return $script:keyExists }
function New-Item { param($Path,$ErrorAction)
    if($Path -ne $expectedPath -or $script:keyExists){throw 'Existing or unrelated registry key was recreated'}
    $script:keyExists=$true;$script:writes.Add('create_key')
}
function New-ItemProperty { param($LiteralPath,$Name,$Value,$PropertyType,[switch]$Force,$ErrorAction)
    if($LiteralPath -ne $expectedPath -or $Name -ne 'PreventDeviceEncryption' -or $Value -ne 1 -or $PropertyType -ne 'DWord' -or -not $Force){throw 'Unexpected policy mutation'}
    $script:prevent=[int]$Value;$script:writes.Add('prevent_auto_encryption')
}
$saved=$env:SystemDrive;$env:SystemDrive='C:'
try {
    Reset-Fixture
    $p=Get-MoxpackClientPolicy;Assert-MoxpackClientPolicy -Policy $p -RequireDecrypted
    if($script:writes.Count -or ($p|ConvertTo-Json -Depth 5).Contains('DO_NOT_RECORD')){throw 'Read-only policy check mutated state or exposed protector material'}
    foreach($case in @('tpm_present','tpm_unknown','tpm_string','secure_boot_off','secure_boot_unknown','policy_absent','policy_zero','policy_string','policy_qword','encrypted','protection_on')){
        Reset-Fixture
        switch($case){
            tpm_present{$script:tpm=$true}
            tpm_unknown{$script:tpm=$null}
            tpm_string{$script:tpm='False'}
            secure_boot_off{$script:secureBoot=$false}
            secure_boot_unknown{$script:secureBoot=$null}
            policy_absent{$script:prevent=$null}
            policy_zero{$script:prevent=[int]0}
            policy_string{$script:prevent='1'}
            policy_qword{$script:prevent=[long]1}
            encrypted{$script:volumeStatus='FullyEncrypted';$script:percentage=100}
            protection_on{$script:protection='On'}
        }
        $rejected=$false
        try{Assert-MoxpackClientPolicy -Policy (Get-MoxpackClientPolicy) -RequireDecrypted}catch{$rejected=$true}
        if(-not $rejected -or $script:writes.Count){throw ('Invalid client policy accepted: '+$case)}
    }
    Reset-Fixture;$script:volumeStatus='FullyEncrypted';$script:percentage=100
    Assert-MoxpackClientPolicy -Policy (Get-MoxpackClientPolicy)
    Reset-Fixture;$script:prevent=$null;$script:keyExists=$false
    $p=Set-MoxpackClientPolicy -ProfileId windows11-insider
    if(($script:writes -join ',') -ne 'create_key,prevent_auto_encryption' -or $p.prevent_device_encryption -ne 1){throw 'Missing-key policy setup was not narrowly scoped'}
    Reset-Fixture;$script:prevent=0
    $p=Set-MoxpackClientPolicy -ProfileId windows11-insider
    if(($script:writes -join ',') -ne 'prevent_auto_encryption'){throw 'Existing BitLocker key was recreated or another policy was changed'}
    Reset-Fixture;$rejected=$false
    try{Set-MoxpackClientPolicy -ProfileId server2025|Out-Null}catch{$rejected=$true}
    if(-not $rejected -or $script:writes.Count){throw 'Client policy applied to a server profile'}
}finally{$env:SystemDrive=$saved}
Write-Output 'Passed 16 client TPM, Secure Boot, Auto-DE, encryption-evidence, and scoped-write cases.'
