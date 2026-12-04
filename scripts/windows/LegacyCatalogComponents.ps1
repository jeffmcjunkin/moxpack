# The only executable Catalog payloads supported by the Server 2008 R2 path.
# OS servicing MSU/CAB behavior remains in Install-CatalogUpdates.ps1.
function Get-MoxpackLegacyCatalogKind($Package, $Manifest) {
    $property = $Package.PSObject.Properties['installation_kind']
    if ($null -eq $property) { return '' }
    $kind = [string]$property.Value
    if ($Manifest.profile_id -ne 'server2008r2') { throw 'Executable Catalog components require the Server 2008 R2 profile' }
    Assert-MoxpackServer2008R2 'server2008r2'
    $expected = switch ($kind) {
        'dotnet-update' { @{kb='KB4532941'; sha256='49d371db1d3216906dd6874db699ccdc3d60968ba4311e0982e40e232bac3a0b'} }
        'ie11' { @{kb='KB2841134'; sha256='559eafe456e5d29b19cd3a9d6be7c77f3f576a484434bd5b2aa5b6188aaa00b2'} }
        default { throw 'Unsupported executable Catalog installation kind' }
    }
    if ($Package.kb -cne $expected.kb -or $Package.sha256 -ine $expected.sha256) { throw 'Executable Catalog component identity differs from the pinned public payload' }
    if ([IO.Path]::GetExtension([string]$Package.path) -ine '.exe') { throw 'Executable Catalog component must have an EXE path' }
    if ($Package.PSObject.Properties['arguments'] -or $Package.PSObject.Properties['installer_arguments']) { throw 'Executable Catalog components do not accept custom arguments' }
    return $kind
}

function Get-MoxpackMicrosoftComponentSigner([string]$Path) {
    $signature = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
    if (-not $signature -or [string]$signature.Status -ne 'Valid' -or -not $signature.SignerCertificate) { throw 'Executable Catalog component signature is not valid' }
    $certificate = $signature.SignerCertificate
    $publisher = $certificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    if ($publisher -notin @('Microsoft Corporation','Microsoft Windows')) { throw 'Executable Catalog component is not signed by Microsoft' }
    foreach ($extension in $certificate.Extensions) {
        if ($extension.Oid.Value -eq '2.5.29.19' -and $extension.CertificateAuthority) { throw 'Executable Catalog signer cannot be a certificate authority' }
    }
    return @{status=[string]$signature.Status; publisher=$publisher; subject=$certificate.Subject; certificate_thumbprint=$certificate.Thumbprint}
}

function Get-MoxpackIe11Evidence {
    Assert-MoxpackServer2008R2 'server2008r2'
    $key = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Internet Explorer'
    $versionProperty = $key.PSObject.Properties['svcVersion']
    $version = if ($versionProperty) { [string]$versionProperty.Value } else { [string]$key.Version }
    $binary = Get-Item (Join-Path $env:ProgramFiles 'Internet Explorer\iexplore.exe')
    $file = $binary.VersionInfo
    return @{registry_version=$version; file_version=('{0}.{1}.{2}.{3}' -f $file.FileMajorPart,$file.FileMinorPart,$file.FileBuildPart,$file.FilePrivatePart); present=($version -match '^11\.' -and $file.FileMajorPart -eq 11)}
}

function Assert-MoxpackIe11Prerequisites([string[]]$InstalledKbs, [string[]]$PendingReboot) {
    if ($PendingReboot.Count) { throw 'IE11 prerequisites require a normal reboot before installation' }
    # KB3125574 covers the older API updates, but its presence does not prove
    # the graphics branch introduced by a later KB2670838 installation.
    foreach ($kb in @('KB3125574','KB2729094','KB2670838')) {
        if ($kb -notin $InstalledKbs) { throw ('Missing verified offline IE11 prerequisite: ' + $kb) }
    }
    Assert-MoxpackIe11GraphicsPrerequisite
    $apis = Get-MoxpackLegacyKernelApis
    foreach ($name in @('AddDllDirectory','RemoveDllDirectory','SetDefaultDllDirectories','SystemTimeToTzSpecificLocalTimeEx','TzSpecificLocalTimeToSystemTimeEx')) {
        if (-not $apis[$name]) { throw ('Missing installed IE11 prerequisite API: ' + $name) }
    }
}

function Get-MoxpackIe11GraphicsEvidence {
    Assert-MoxpackServer2008R2 'server2008r2'
    if ([IntPtr]::Size -ne 8) { throw 'IE11 graphics inspection requires native x64 PowerShell without filesystem redirection' }
    $result = @{minimum_version='6.2.9200.16570'}
    foreach ($entry in @(@{name='native_version'; directory='System32'}, @{name='wow64_version'; directory='SysWOW64'})) {
        $path = Join-Path (Join-Path $env:SystemRoot $entry.directory) 'd3d11.dll'
        $file = (Get-Item -LiteralPath $path -Force -ErrorAction Stop).VersionInfo
        $result[$entry.name] = '{0}.{1}.{2}.{3}' -f $file.FileMajorPart,$file.FileMinorPart,$file.FileBuildPart,$file.FilePrivatePart
    }
    return $result
}

function Assert-MoxpackIe11GraphicsPrerequisite {
    # The pinned IE11 installer's hard-blocking KB2834140 check requires this
    # D3D11 version. Verify both installed architectures, including after updates.
    $graphics = Get-MoxpackIe11GraphicsEvidence
    foreach ($name in @('native_version','wow64_version')) {
        if ($graphics[$name] -notmatch '^\d+\.\d+\.\d+\.\d+$' -or [version]$graphics[$name] -lt [version]'6.2.9200.16570') {
            throw ('Installed IE11 graphics prerequisite is too old: ' + $name + '=' + $graphics[$name] + '; KB2834140 requires at least 6.2.9200.16570')
        }
    }
}

function Get-MoxpackLegacyKernelApis {
    Assert-MoxpackServer2008R2 'server2008r2'
    if (-not ('MoxpackLegacyKernelExports' -as [type])) {
        Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class MoxpackLegacyKernelExports {
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    public static extern IntPtr GetModuleHandleW(string name);
    [DllImport("kernel32.dll", CharSet=CharSet.Ansi, ExactSpelling=true)]
    public static extern IntPtr GetProcAddress(IntPtr module, string name);
}
'@
    }
    $module = [MoxpackLegacyKernelExports]::GetModuleHandleW('kernel32.dll')
    if ($module -eq [IntPtr]::Zero) { throw 'Cannot inspect the loaded Windows Kernel32 module' }
    $result = @{}
    foreach ($name in @('AddDllDirectory','RemoveDllDirectory','SetDefaultDllDirectories','SystemTimeToTzSpecificLocalTimeEx','TzSpecificLocalTimeToSystemTimeEx')) {
        $result[$name] = ([MoxpackLegacyKernelExports]::GetProcAddress($module, $name) -ne [IntPtr]::Zero)
    }
    return $result
}

function Get-MoxpackLegacyComponentBoot {
    return (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')
}

function Get-MoxpackLegacyComponentReceiptPath($Package, [string]$Stage) {
    if ($Package.kb -notin @('KB4532941','KB2841134') -or $Stage -cnotmatch '^[a-z][a-z0-9_-]*$') { throw 'Invalid executable component receipt identity' }
    return Join-Path $MoxpackRoot ('catalog-' + $Stage + '-' + $Package.kb + '-component.json')
}

function Assert-MoxpackLegacyComponentReceipt($Receipt, $Package, [string]$Kind, [string]$Stage, [string]$Boot) {
    if ($Receipt.schema_version -ne 1 -or $Receipt.profile_id -ne 'server2008r2' -or $Receipt.kb -ne $Package.kb -or $Receipt.sha256 -ine $Package.sha256 -or
        $Receipt.installation_kind -ne $Kind -or $Receipt.stage -ne $Stage) { throw 'Executable component journal identity differs' }
    if ($Receipt.status -notin @('installed','verified') -or [long]$Receipt.exit_code -notin @(0,3010)) { throw 'Refusing to replay a failed or uncertain executable component installation' }
    if (-not $Receipt.boot_before -or -not $Boot -or $Receipt.boot_before -eq $Boot) { throw 'Executable component requires an observed normal reboot before verification' }
}

function Test-MoxpackLegacyComponentInstalled([string]$Kind, $Package, [string[]]$InstalledKbs) {
    if ($Kind -eq 'dotnet-update') { return ($Package.kb -in $InstalledKbs) }
    if ($Kind -eq 'ie11') { return (Get-MoxpackIe11Evidence).present }
    throw 'Unknown executable component evidence kind'
}

function Confirm-MoxpackLegacyCatalogComponent($Package, $Manifest, [string]$Stage, [string[]]$InstalledKbs) {
    $kind = Get-MoxpackLegacyCatalogKind $Package $Manifest
    if (-not $kind) { throw 'Expected a declared executable component' }
    if (-not (Test-MoxpackLegacyComponentInstalled $kind $Package $InstalledKbs)) { throw ('Executable Catalog component did not persist after reboot: ' + $Package.kb) }
    if ($kind -eq 'ie11') { Assert-MoxpackIe11GraphicsPrerequisite }
    $path = Get-MoxpackLegacyComponentReceiptPath $Package $Stage
    if (Test-Path -LiteralPath $path) {
        $receipt = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
        $boot = Get-MoxpackLegacyComponentBoot
        Assert-MoxpackLegacyComponentReceipt $receipt $Package $kind $Stage $boot
        $receipt.status = 'verified'
        $receipt | Add-Member -MemberType NoteProperty -Name boot_after -Value $boot -Force
        $receipt | Add-Member -MemberType NoteProperty -Name verified_at -Value ([DateTime]::UtcNow.ToString('o')) -Force
        $receipt | Add-Member -MemberType NoteProperty -Name installed_kbs -Value $InstalledKbs -Force
        if ($kind -eq 'ie11') {
            $receipt | Add-Member -MemberType NoteProperty -Name ie11 -Value (Get-MoxpackIe11Evidence) -Force
            $receipt | Add-Member -MemberType NoteProperty -Name ie11_graphics -Value (Get-MoxpackIe11GraphicsEvidence) -Force
        }
        Write-MoxpackJson $receipt $path
    }
}

function Install-MoxpackLegacyCatalogComponent($Package, $Manifest, [string]$Stage, [string]$Path, [string[]]$InstalledKbs) {
    $kind = Get-MoxpackLegacyCatalogKind $Package $Manifest
    if (-not $kind) { throw 'Executable component requires explicit installation metadata' }
    if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ine $Package.sha256) { throw 'Executable component SHA256 differs' }
    $signer = Get-MoxpackMicrosoftComponentSigner $Path
    $receiptPath = Get-MoxpackLegacyComponentReceiptPath $Package $Stage
    if (Test-Path -LiteralPath $receiptPath) {
        # Completed attempts can only resume through actual post-reboot evidence.
        Confirm-MoxpackLegacyCatalogComponent $Package $Manifest $Stage $InstalledKbs
        return @{kb=$Package.kb; path=$Package.path; sha256=$Package.sha256; result='already_satisfied'; restart_required=$false}
    }
    if (Test-MoxpackLegacyComponentInstalled $kind $Package $InstalledKbs) {
        return @{kb=$Package.kb; path=$Package.path; sha256=$Package.sha256; result='already_satisfied'; restart_required=$false}
    }
    if ($kind -eq 'ie11') { Assert-MoxpackIe11Prerequisites $InstalledKbs @(Get-MoxpackPendingReboot) }
    $receipt = @{schema_version=1; profile_id='server2008r2'; stage=$Stage; installation_kind=$kind; kb=$Package.kb; sha256=$Package.sha256;
        status='installing'; boot_before=(Get-MoxpackLegacyComponentBoot); started_at=[DateTime]::UtcNow.ToString('o'); signature=$signer; exit_code=$null}
    if ($kind -eq 'ie11') { $receipt.ie11_graphics = Get-MoxpackIe11GraphicsEvidence }
    Write-MoxpackJson $receipt $receiptPath
    try {
        $arguments = if ($kind -eq 'dotnet-update') { @('/q','/norestart') } else { @('/quiet','/norestart','/update-no') }
        $process = Start-Process -FilePath $Path -ArgumentList $arguments -PassThru -Wait
        $exitCode = [long]$process.ExitCode
        if ($exitCode -lt 0) { $exitCode += 4294967296 }
        $receipt.exit_code = $exitCode
        if ($exitCode -notin @(0,3010)) { throw ('Executable component installation failed: {0} ({1})' -f $Package.kb,$exitCode) }
        $receipt.status = 'installed'
        $receipt.completed_at = [DateTime]::UtcNow.ToString('o')
        # Require a normal restart even when the EXE reports zero. Final proof
        # reads the installed component after reboot, not this process status.
        $receipt.restart_required = $true
        Write-MoxpackJson $receipt $receiptPath
        return $receipt
    } catch {
        $receipt.status = 'failed'
        $receipt.error = $_.Exception.Message
        Write-MoxpackJson $receipt $receiptPath
        throw
    }
}
