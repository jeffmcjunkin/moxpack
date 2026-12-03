# Runs locally during the first Administrator logon. Compatible with PS 4.0.
# Drivers and bootstrap files come exclusively from the pinned seed/media.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$destination = 'C:\ProgramData\Moxpack'
New-Item -ItemType Directory -Path $destination -Force | Out-Null
& icacls.exe $destination /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Unable to restrict bootstrap directory permissions' }
Start-Transcript -Path (Join-Path $destination 'bootstrap.log') -Append | Out-Null
try {
    # Clear the temporary installer auto-logon before any possible reboot.
    $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    Set-ItemProperty -Path $winlogon -Name AutoAdminLogon -Value '0'
    foreach ($property in @('DefaultPassword','AutoLogonCount','DefaultUserName','DefaultDomainName')) {
        Remove-ItemProperty -Path $winlogon -Name $property -ErrorAction SilentlyContinue
    }
    $configPath = Join-Path $PSScriptRoot 'bootstrap.json'
    $configuration = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
    if ($configuration.schema_version -ne 1) { throw 'Unsupported bootstrap configuration' }
    if ($configuration.virtio_folder -notmatch '^(2k12R2|2k16|2k19|2k22|2k25|w11)$') {
        throw 'Unsupported VirtIO OS directory'
    }
    foreach ($name in @('scripts','patches','final-unattend.xml','bootstrap.json')) {
        $source = Join-Path $PSScriptRoot $name
        if (-not (Test-Path -LiteralPath $source)) { throw ('Missing seed payload: ' + $name) }
        Copy-Item -LiteralPath $source -Destination $destination -Recurse -Force
    }
    $media = @(
        Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=5' | Where-Object {
            Test-Path -LiteralPath ($_.DeviceID + '\NetKVM\' + $configuration.virtio_folder + '\amd64')
        }
    )
    if ($media.Count -ne 1) { throw 'Expected exactly one compatible VirtIO CD-ROM' }
    $virtioRoot = $media[0].DeviceID + '\'
    $driverReceipts = @()
    foreach ($driver in @('NetKVM','vioserial')) {
        $directory = Join-Path $virtioRoot ($driver + '\' + $configuration.virtio_folder + '\amd64')
        $files = @(Get-ChildItem -LiteralPath $directory -Filter '*.inf')
        if ($files.Count -eq 0) { throw ('Driver INF missing: ' + $directory) }
        foreach ($file in $files) {
            # The legacy spelling is supported by 2012 R2 and current Windows.
            & pnputil.exe -i -a $file.FullName | Out-File -FilePath (Join-Path $destination 'drivers.log') -Append
            if ($LASTEXITCODE -notin @(0,3010)) { throw ('Driver installation failed: ' + $file.FullName + ' (' + $LASTEXITCODE + ')') }
            $driverReceipts += @{driver=$driver; inf=$file.Name; sha256=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}
        }
    }
    $guestAgent = Join-Path $virtioRoot 'guest-agent\qemu-ga-x86_64.msi'
    if (-not (Test-Path -LiteralPath $guestAgent)) { throw 'VirtIO CD-ROM lacks the x64 guest agent installer' }
    $process = Start-Process -FilePath msiexec.exe -ArgumentList @('/i', ('"' + $guestAgent + '"'), '/qn', '/norestart', '/L*v', ('"' + $destination + '\qemu-agent-install.log"')) -PassThru -Wait
    if ($process.ExitCode -notin @(0,3010)) { throw ('Guest agent installation failed: ' + $process.ExitCode) }
    Set-Service -Name 'QEMU-GA' -StartupType Automatic
    Start-Service -Name 'QEMU-GA'
    & net.exe user Administrator /active:yes | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Cannot enable the local Administrator account' }
    & tzutil.exe /s 'Pacific Standard Time'
    if ($LASTEXITCODE -ne 0) { throw 'Cannot configure the Pacific timezone' }
    & ipconfig.exe /renew | Out-Null

    # Enable TLS WinRM only after every prerequisite succeeds. Keep Windows
    # Firewall, UAC, Defender and driver-signing enforcement at their defaults.
    Enable-PSRemoting -Force -SkipNetworkProfileCheck
    Get-ChildItem WSMan:\Localhost\Listener | Where-Object { $_.Keys -contains 'Transport=HTTP' } | Remove-Item -Recurse -Force
    $certificate = New-SelfSignedCertificate -DnsName $env:COMPUTERNAME -CertStoreLocation 'Cert:\LocalMachine\My'
    New-Item -Path WSMan:\LocalHost\Listener -Transport HTTPS -Address '*' -CertificateThumbPrint $certificate.Thumbprint -Force | Out-Null
    Set-Item WSMan:\LocalHost\Service\Auth\Basic -Value $true
    Set-Item WSMan:\LocalHost\Service\AllowUnencrypted -Value $false
    New-NetFirewallRule -Name 'Moxpack-WinRM-HTTPS' -DisplayName 'Moxpack WinRM HTTPS' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 5986 -Profile Any | Out-Null
    Set-Service -Name WinRM -StartupType Automatic
    Restart-Service -Name WinRM
    @{
        schema_version=1; complete=$true; completed_at=[DateTime]::UtcNow.ToString('o');
        profile_id=$configuration.profile_id; drivers=$driverReceipts;
        guest_agent_sha256=(Get-FileHash -LiteralPath $guestAgent -Algorithm SHA256).Hash.ToLowerInvariant()
    } | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $destination 'bootstrap-result.json') -Encoding UTF8
} catch {
    @{schema_version=1; complete=$false; error=$_.Exception.Message; failed_at=[DateTime]::UtcNow.ToString('o')} |
        ConvertTo-Json | Set-Content -LiteralPath (Join-Path $destination 'bootstrap-result.json') -Encoding UTF8
    throw
} finally {
    Stop-Transcript | Out-Null
}
