#Requires -RunAsAdministrator
param([Parameter(Mandatory=$true)][string]$UnattendPath, [switch]$Schedule)
. (Join-Path $PSScriptRoot 'Common.ps1')
$auditPath = Join-Path $MoxpackRoot 'audit.json'
$audit = Get-Content -LiteralPath $auditPath -Raw | ConvertFrom-Json
if (-not $audit.passed) { throw 'Refusing to seal an image that failed verification' }
if ($audit.os.build -ne (Get-MoxpackBuild)) { throw 'Windows changed after verification; run Test-WindowsImage again' }
if (@(Get-MoxpackPendingReboot).Count -ne 0) { throw 'Cannot seal while Windows requires a reboot' }
if (-not (Test-Path -LiteralPath $UnattendPath)) { throw 'Final unattended answer file is missing' }
[xml]$answer = Get-Content -LiteralPath $UnattendPath -Raw
if ($answer.SelectSingleNode("//*[local-name()='AutoLogon']/*[local-name()='Enabled' and translate(text(),'TRUE','true')='true']")) { throw 'Final unattended file must not enable automatic logon' }
if ($Schedule) {
    if ($UnattendPath.Contains('"')) { throw 'Invalid unattended answer path' }
    $argument = '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $PSCommandPath + '" -UnattendPath "' + $UnattendPath + '"'
    if ($audit.profile_id -eq 'server2008r2') {
        Register-MoxpackLegacySystemTask -Name 'Moxpack-Seal' -Arguments $argument
        Write-Output 'Verified image sealing is scheduled.'
        exit 0
    }
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $argument
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddSeconds(15)
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 45) -StartWhenAvailable
    Register-ScheduledTask -TaskName 'Moxpack-Seal' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    Write-Output 'Verified image sealing is scheduled.'
    exit 0
}
if ($audit.profile_id -eq 'server2008r2') { Unregister-MoxpackLegacySystemTask -Name 'Moxpack-Seal' }
else { Unregister-ScheduledTask -TaskName 'Moxpack-Seal' -Confirm:$false -ErrorAction SilentlyContinue }
$winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Set-ItemProperty $winlogon -Name AutoAdminLogon -Value '0'
foreach ($name in @('DefaultPassword','AutoLogonCount','DefaultUserName','DefaultDomainName')) {
    Remove-ItemProperty $winlogon -Name $name -ErrorAction SilentlyContinue
}
# Remove bootstrap answers containing credentials; retain only the intended
# final specialize/OOBE answer. Packer has switched to waiting on the host API.
foreach ($path in @('C:\Windows\Panther\unattend.xml','C:\Windows\Panther\Unattend\unattend.xml')) {
    if ([IO.Path]::GetFullPath($path) -ne [IO.Path]::GetFullPath($UnattendPath)) { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
}
$sealPath = Join-Path $MoxpackRoot 'seal.json'
$seal = @{schema_version=1; profile_id=$audit.profile_id; passed=$false; started_at=[DateTime]::UtcNow.ToString('o'); audited_build=$audit.os.build; preseal_machine_sid=(Get-MoxpackMachineSid); audit_sha256=(Get-FileHash $auditPath -Algorithm SHA256).Hash.ToLowerInvariant()}
Write-MoxpackJson $seal $sealPath
try {
    if ($audit.profile_id -eq 'server2008r2') {
        $seal.legacy_sysprep_preparation = Initialize-MoxpackServer2008R2Sysprep -ProfileId $audit.profile_id
        Write-MoxpackJson $seal $sealPath
    }
    if ($audit.profile_id -eq 'windows11-insider') {
        . (Join-Path $PSScriptRoot 'Prepare-OsEncryption.ps1')
        $seal.encryption_preparation = Invoke-MoxpackPrepareOsEncryption -ProfileId $audit.profile_id -ReceiptPath (Join-Path $MoxpackRoot 'encryption-preparation.json')
        Write-MoxpackJson $seal $sealPath
    }
    . (Join-Path $PSScriptRoot 'BuildManagement.ps1')
    $seal.build_management = Remove-MoxpackBuildWinRM -BootstrapPath (Join-Path $MoxpackRoot 'bootstrap-result.json') -ProfileId $audit.profile_id
    Write-MoxpackJson $seal $sealPath
    # This runs on each clone's first boot without requiring an interactive logon.
    # The task waits for OOBE completion before deleting cached answer-file secrets.
    $firstBoot = Join-Path $PSScriptRoot 'Complete-FirstBoot.ps1'
    if (-not (Test-Path -LiteralPath $firstBoot)) { throw 'First-boot cleanup script is missing' }
    $firstBootArguments = '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $firstBoot + '"'
    if ($audit.profile_id -eq 'server2008r2') {
        Register-MoxpackLegacySystemTask -Name 'Moxpack-CompleteFirstBoot' -Arguments $firstBootArguments -AtStartup
    } else {
        $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $firstBootArguments
        $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 45) -StartWhenAvailable
        Register-ScheduledTask -TaskName 'Moxpack-CompleteFirstBoot' -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -Principal $principal -Settings $settings -Force | Out-Null
    }

    # /quit lets us require Sysprep's successful completion before shutting down.
    # A stopped VM alone is not proof that generalization succeeded.
    if ($audit.profile_id -eq 'windows11-insider') {
        $seal.encryption_preparation.before_sysprep = Get-MoxpackOsEncryptionState -MountPoint $seal.encryption_preparation.mount_point
        if (-not (Test-MoxpackOsEncryptionReady $seal.encryption_preparation.before_sysprep)) { throw 'Windows volume encryption changed before Sysprep' }
        Write-MoxpackJson $seal $sealPath
    }
    $process = Start-Process -FilePath "$env:SystemRoot\System32\Sysprep\Sysprep.exe" -ArgumentList @('/generalize','/oobe','/quiet','/quit',('/unattend:"' + $UnattendPath + '"')) -PassThru -Wait
    $seal.sysprep_exit_code = $process.ExitCode
    if ($process.ExitCode -ne 0) { throw ('Sysprep failed: ' + $process.ExitCode) }
    $state = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Setup\State').ImageState
    $seal.image_state = $state
    if ($state -ne 'IMAGE_STATE_GENERALIZE_RESEAL_TO_OOBE') { throw ('Sysprep did not generalize the image for OOBE: ' + $state) }
    $seal.passed = $true
    $seal.completed_at = [DateTime]::UtcNow.ToString('o')
    Write-MoxpackJson $seal $sealPath
    # Sysprep caches its answer in Panther; the original copy is no longer needed.
    Remove-Item -LiteralPath $UnattendPath -Force
    & shutdown.exe /s /t 0
    if ($LASTEXITCODE -ne 0) { throw ('Shutdown failed: ' + $LASTEXITCODE) }
} catch {
    $seal.passed = $false
    $seal.error = $_.Exception.Message
    Write-MoxpackJson $seal $sealPath
    throw
}
