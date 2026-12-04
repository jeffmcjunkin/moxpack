# Runs locally during the first Administrator logon. Compatible with PS 4.0.
# Drivers and bootstrap files come exclusively from the pinned seed/media.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Get-MoxpackVerifiedDriverSigner($Signature, [string]$ProfileId = '', [string]$CatalogSha256 = '') {
    # Windows Authenticode verification uses the native trust provider, including
    # the existing certificate chain and timestamp. Do not accept a merely
    # present certificate, ignore a failed chain, or trust a new root authority.
    if (-not $Signature -or [string]$Signature.Status -ne 'Valid' -or -not $Signature.SignerCertificate) {
        throw 'VirtIO catalog signature verification failed'
    }
    $certificate = $Signature.SignerCertificate
    $publisher = $certificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    # The pinned VirtIO 0.1.173-4 Server 2008 R2 catalogs spell the verified
    # publisher without a final period. Limit that alias to those exact files;
    # native signature/chain/timestamp and leaf-only checks still apply.
    $legacyRedHat = $ProfileId -eq 'server2008r2' -and $publisher -eq 'Red Hat, Inc' -and $CatalogSha256 -in @(
        '54058724f2843bb6e25b25e045e435e854465f4e3d3272d012b8325e1f3da3da', # NetKVM/2k8R2/amd64/netkvm.cat
        '784a9358a49af5517668d94d056daf5f7bb3a8a0889dca8864740e7314ab9db0'  # vioserial/2k8R2/amd64/vioser.cat
    )
    if (-not $legacyRedHat -and $publisher -notin @('Red Hat, Inc.', 'Microsoft Windows Hardware Compatibility Publisher')) {
        throw ('Unexpected VirtIO catalog publisher: ' + $publisher)
    }
    foreach ($extension in $certificate.Extensions) {
        if ($extension.Oid.Value -eq '2.5.29.19' -and $extension.CertificateAuthority) {
            throw 'Refusing to trust a certificate authority as a driver publisher'
        }
    }
    return @{certificate=$certificate; publisher=$publisher; requires_explicit_trust=($publisher -eq 'Red Hat, Inc.' -or $legacyRedHat)}
}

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
    if ($configuration.virtio_folder -notmatch '^(2k8R2|2k12R2|2k16|2k19|2k22|2k25|w11)$') {
        throw 'Unsupported VirtIO OS directory'
    }
    foreach ($name in @('scripts','patches','final-unattend.xml','bootstrap.json')) {
        $source = Join-Path $PSScriptRoot $name
        if (-not (Test-Path -LiteralPath $source)) { throw ('Missing seed payload: ' + $name) }
        Copy-Item -LiteralPath $source -Destination $destination -Recurse -Force
    }
    if ($configuration.profile_id -eq 'server2008r2') {
        . (Join-Path $destination 'scripts\LegacyServer2008R2.ps1')
        Assert-MoxpackServer2008R2 $configuration.profile_id
        if ($configuration.virtio_folder -ne '2k8R2' -or $PSVersionTable.PSVersion -lt [version]'5.1') { throw 'Server 2008 R2 bootstrap requires WMF 5.1 and its exact driver family' }
    } elseif ($configuration.virtio_folder -eq '2k8R2') { throw 'Legacy driver family requires the Server 2008 R2 profile' }
    $clientPolicy = $null
    if ($configuration.profile_id -eq 'windows11-insider') {
        . (Join-Path $destination 'scripts\ClientPolicy.ps1')
        $clientPolicy = Set-MoxpackClientPolicy -ProfileId $configuration.profile_id
    }
    $seedPaths = & (Join-Path $destination 'scripts\Restore-SeedPaths.ps1') -SeedRoot $PSScriptRoot -DestinationRoot (Join-Path $destination 'patches')
    $media = @(
        Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=5' | Where-Object {
            Test-Path -LiteralPath ($_.DeviceID + '\NetKVM\' + $configuration.virtio_folder + '\amd64')
        }
    )
    if ($media.Count -ne 1) { throw 'Expected exactly one compatible VirtIO CD-ROM' }
    $virtioRoot = $media[0].DeviceID + '\'
    $driverReceipts = @()
    $catalogReceipts = @()
    foreach ($driver in @('NetKVM','vioserial')) {
        $directory = Join-Path $virtioRoot ($driver + '\' + $configuration.virtio_folder + '\amd64')
        $catalogs = @(Get-ChildItem -LiteralPath $directory -Filter '*.cat')
        if ($catalogs.Count -eq 0) { throw ('Driver catalog missing: ' + $directory) }
        foreach ($catalog in $catalogs) {
            $catalogSha256 = (Get-FileHash -LiteralPath $catalog.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            $signature = Get-AuthenticodeSignature -LiteralPath $catalog.FullName
            $signer = Get-MoxpackVerifiedDriverSigner $signature -ProfileId $configuration.profile_id -CatalogSha256 $catalogSha256
            $added = $false
            if ($signer.requires_explicit_trust) {
                # Only the verified leaf from the hash-pinned ISO is admitted.
                # Microsoft WHQL publishers already follow Windows' own policy.
                $store = New-Object System.Security.Cryptography.X509Certificates.X509Store 'TrustedPublisher','LocalMachine'
                try {
                    $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
                    $existing = @($store.Certificates | Where-Object { $_.Thumbprint -eq $signer.certificate.Thumbprint })
                    if ($existing.Count -eq 0) { $store.Add($signer.certificate); $added = $true }
                } finally { $store.Close() }
            }
            $catalogReceipts += @{
                driver=$driver; catalog=$catalog.Name; publisher=$signer.publisher;
                signer_thumbprint=$signer.certificate.Thumbprint; signature_status=[string]$signature.Status;
                sha256=$catalogSha256;
                trusted_publisher_added=$added
            }
        }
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
    if ($configuration.profile_id -in @('windows11-insider','server2008r2')) {
        # Packer uses WinRS, not a PowerShell remoting session. Avoid Insider's
        # quick-config Public-network checks and remote UAC policy changes.
        Set-Service -Name WinRM -StartupType Automatic
        Start-Service -Name WinRM
        Set-Item WSMan:\LocalHost\Shell\AllowRemoteShellAccess -Value $true
    } else {
        Enable-PSRemoting -Force -SkipNetworkProfileCheck
    }
    Get-ChildItem WSMan:\Localhost\Listener | Where-Object { $_.Keys -contains 'Transport=HTTP' } | Remove-Item -Recurse -Force
    $certificate = if ($configuration.profile_id -eq 'server2008r2') {
        New-MoxpackServer2008R2Certificate -ProfileId $configuration.profile_id -ComputerName $env:COMPUTERNAME
    } else { New-SelfSignedCertificate -DnsName $env:COMPUTERNAME -CertStoreLocation 'Cert:\LocalMachine\My' }
    New-Item -Path WSMan:\LocalHost\Listener -Transport HTTPS -Address '*' -CertificateThumbPrint $certificate.Thumbprint -Force | Out-Null
    if ($configuration.profile_id -eq 'windows11-insider') {
        # Writing winrm/config/service on this Insider triggers a Public-network
        # quick-config check even for an unchanged value. Preserve and verify its
        # secure transport default; the separate authentication resource works.
        & winrm.cmd set winrm/config/service/auth '@{Basic="true"}' | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Cannot configure WinRM Basic authentication over HTTPS' }
        if ([string](Get-Item WSMan:\LocalHost\Service\AllowUnencrypted).Value -ne 'false') {
            throw 'Windows media must retain the default prohibition on unencrypted WinRM'
        }
    } else {
        Set-Item WSMan:\LocalHost\Service\Auth\Basic -Value $true
        Set-Item WSMan:\LocalHost\Service\AllowUnencrypted -Value $false
    }
    if ($configuration.profile_id -eq 'server2008r2') {
        Add-MoxpackLegacyBuildFirewallRule -ProfileId $configuration.profile_id
    } else {
        New-NetFirewallRule -Name 'Moxpack-WinRM-HTTPS' -DisplayName 'Moxpack WinRM HTTPS' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 5986 -Profile Any | Out-Null
    }
    Set-Service -Name WinRM -StartupType Automatic
    Restart-Service -Name WinRM
    @{
        schema_version=1; complete=$true; completed_at=[DateTime]::UtcNow.ToString('o');
        profile_id=$configuration.profile_id; drivers=$driverReceipts; catalogs=$catalogReceipts;
        seed_paths=$seedPaths;
        client_policy=$clientPolicy;
        winrm_certificate_thumbprint=$certificate.Thumbprint;
        guest_agent_sha256=(Get-FileHash -LiteralPath $guestAgent -Algorithm SHA256).Hash.ToLowerInvariant()
    } | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $destination 'bootstrap-result.json') -Encoding UTF8
} catch {
    @{schema_version=1; complete=$false; error=$_.Exception.Message; failed_at=[DateTime]::UtcNow.ToString('o')} |
        ConvertTo-Json | Set-Content -LiteralPath (Join-Path $destination 'bootstrap-result.json') -Encoding UTF8
    throw
} finally {
    Stop-Transcript | Out-Null
}
