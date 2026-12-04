#Requires -RunAsAdministrator
# Runs as SYSTEM on the first boot of a generalized clone, before any login.
. (Join-Path $PSScriptRoot 'Common.ps1')
$resultPath = Join-Path $MoxpackRoot 'first-boot.json'
$result = @{schema_version=1; passed=$false; started_at=[DateTime]::UtcNow.ToString('o')}
try {
    $seal = Get-Content -LiteralPath (Join-Path $MoxpackRoot 'seal.json') -Raw | ConvertFrom-Json
    if (-not $seal.passed) { throw 'The source image did not complete Sysprep successfully' }
    $deadline = (Get-Date).AddMinutes(40)
    do {
        $setup = Get-ItemProperty 'HKLM:\SYSTEM\Setup'
        $state = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Setup\State').ImageState
        if ($state -eq 'IMAGE_STATE_COMPLETE' -and -not $setup.SystemSetupInProgress -and -not $setup.OOBEInProgress) { break }
        Start-Sleep -Seconds 5
    } while ((Get-Date) -lt $deadline)
    if ($state -ne 'IMAGE_STATE_COMPLETE' -or $setup.SystemSetupInProgress -or $setup.OOBEInProgress) { throw 'First-boot specialize/OOBE did not finish within 40 minutes' }
    $result.machine_sid = Get-MoxpackMachineSid
    if ($result.machine_sid -eq $seal.preseal_machine_sid) { throw 'The clone retained the source machine SID' }
    # OOBE can disable the built-in Administrator on Windows clients. Re-enable
    # its RID-500 account after OOBE has applied the final answer-file password.
    $administrator = @(Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True" | Where-Object { $_.SID -eq ($result.machine_sid + '-500') })
    if ($administrator.Count -ne 1) { throw 'Cannot identify the built-in Administrator after OOBE' }
    & net.exe user $administrator[0].Name /active:yes | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Cannot enable the built-in Administrator after OOBE' }
    $result.administrator_enabled = $true
    # The final client answer creates this one ordinary account solely to answer
    # Windows 11's supported OOBE account-creation step, without any autologon.
    $temporary = @(Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True AND Name='moxpack-oobe'")
    if ($temporary.Count) {
        if ($temporary.Count -ne 1 -or $temporary[0].Description -ne 'Moxpack temporary unattended OOBE account' -or $temporary[0].SID -match '-500$') { throw 'Temporary OOBE account identity differs; refusing to remove it' }
        & net.exe user 'moxpack-oobe' /delete | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Cannot remove the temporary OOBE account' }
        if (@(Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True AND Name='moxpack-oobe'").Count) { throw 'Temporary OOBE account remains' }
        $result.removed_temporary_account = 'moxpack-oobe'
    }
    $removed = @()
    foreach ($path in @(
        (Join-Path $MoxpackRoot 'final-unattend.xml'),
        (Join-Path $PSScriptRoot 'edition-product-key.txt'),
        "$env:SystemRoot\Panther\unattend.xml",
        "$env:SystemRoot\Panther\Unattend\unattend.xml"
    )) {
        if (Test-Path -LiteralPath $path) {
            Remove-Item -LiteralPath $path -Force
            $removed += $path
        }
    }
    $result.removed_answer_files = $removed
    $result.image_state = $state
    $result.passed = $true
    $result.completed_at = [DateTime]::UtcNow.ToString('o')
    Write-MoxpackJson $result $resultPath
    if ($seal.profile_id -eq 'server2008r2') { Unregister-MoxpackLegacySystemTask -Name 'Moxpack-CompleteFirstBoot' }
    else { Unregister-ScheduledTask -TaskName 'Moxpack-CompleteFirstBoot' -Confirm:$false }
} catch {
    $result.passed = $false
    $result.error = $_.Exception.Message
    Write-MoxpackJson $result $resultPath
    throw
}
