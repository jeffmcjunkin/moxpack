#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory=$true)][string]$ManifestPath,
    [Parameter(Mandatory=$true)][ValidateSet('defender-bootstrap','defender-platform')][string]$Stage,
    [switch]$VerifyOnly
)
. (Join-Path $PSScriptRoot 'Common.ps1')

function Get-MoxpackDefenderPackage($Manifest, [string]$Stage) {
    if ($Manifest.profile_id -cne 'server2016') { throw 'Defender bootstrap is restricted to Server 2016' }
    if ($Stage -cnotin @('defender-bootstrap','defender-platform')) { throw 'Invalid Defender stage' }
    $packages = @($Manifest.packages | Where-Object { $_.PSObject.Properties['stage'] -and $_.stage -ceq $Stage })
    if ($packages.Count -ne 1) { throw ('Exactly one Defender package is required for ' + $Stage) }
    $package = $packages[0]
    if ($package.kb -cne 'KB4052623' -or $package.kind -cne 'defender-platform') { throw 'Only the KB4052623 platform installer is accepted' }
    if ($package.platform_version -cnotmatch '^4\.18\.\d+\.\d+$') { throw 'Invalid Defender platform version' }
    if ($Stage -eq 'defender-bootstrap' -and $package.platform_version -cne '4.18.2001.10') { throw 'Defender bootstrap must use the documented intermediate platform' }
    if ([version]$package.platform_version -lt [version]'4.18.2001.10') { throw 'Defender platform is older than the required intermediate platform' }
    if ($package.path -cnotmatch '^packages/updateplatform(?:\.amd64fre)?_[a-f0-9]{40}\.exe$') { throw 'Unexpected Defender installer path' }
    if ($package.sha256 -cnotmatch '^[a-f0-9]{64}$' -or [long]$package.bytes -le 0) { throw 'Defender package lacks a pinned digest and size' }
    return $package
}

function Assert-MoxpackDefenderBinary([string]$Path, $Package) {
    $file = Get-Item -LiteralPath $Path
    if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Defender installer cannot be a reparse point' }
    if ($file.Length -ne [long]$Package.bytes -or (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Package.sha256) {
        throw 'Defender installer does not match its pinned bytes and digest'
    }
    $stream = [IO.File]::OpenRead($Path)
    $reader = New-Object IO.BinaryReader($stream)
    try {
        if ($stream.Length -lt 64 -or $reader.ReadUInt16() -ne 0x5A4D) { throw 'Defender installer lacks a DOS header' }
        $stream.Position = 60; $offset = $reader.ReadUInt32()
        if ($offset -lt 64 -or $offset -gt ($stream.Length - 6)) { throw 'Invalid Defender PE offset' }
        $stream.Position = $offset
        if ($reader.ReadUInt32() -ne 0x00004550 -or $reader.ReadUInt16() -ne 0x8664) { throw 'Defender installer is not an AMD64 PE executable' }
    } finally { $reader.Dispose(); $stream.Dispose() }
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'Valid' -or -not $signature.SignerCertificate -or
        $signature.SignerCertificate.Subject -notmatch '(?:^|,\s*)O=Microsoft Corporation(?:,|$)') {
        throw 'Defender installer does not have a valid Microsoft Authenticode signature'
    }
    $version = $file.VersionInfo
    $actual = '{0}.{1}.{2}.{3}' -f $version.FileMajorPart,$version.FileMinorPart,$version.FileBuildPart,$version.FilePrivatePart
    if ($actual -cne $Package.platform_version) { throw ('Defender installer version differs from the manifest: ' + $actual) }
    return @{sha256=$Package.sha256; bytes=$file.Length; architecture='amd64'; file_version=$actual;
        signer_subject=$signature.SignerCertificate.Subject; signer_thumbprint=$signature.SignerCertificate.Thumbprint; signature_status=[string]$signature.Status}
}

function Get-MoxpackDefenderSnapshot {
    $os = Get-CimInstance Win32_OperatingSystem
    if ($os.BuildNumber -ne '14393' -or $os.ProductType -eq 1 -or -not [Environment]::Is64BitProcess) { throw 'Defender bootstrap requires 64-bit Windows Server 2016' }
    $status = Get-MpComputerStatus
    return @{boot_time=$os.LastBootUpTime.ToUniversalTime().ToString('o'); platform_version=[string]$status.AMProductVersion;
        engine_version=[string]$status.AMEngineVersion; signature_version=[string]$status.AntivirusSignatureVersion;
        service_enabled=[bool]$status.AMServiceEnabled; antivirus_enabled=[bool]$status.AntivirusEnabled;
        service_state=[string](Get-Service WinDefend).Status; pending_reboot=@(Get-MoxpackPendingReboot)}
}

function Assert-MoxpackDefenderReceipt($Receipt, $Package, [string]$Stage, [string]$ManifestHash) {
    if ($Receipt.schema_version -ne 1 -or $Receipt.profile_id -cne 'server2016' -or $Receipt.stage -cne $Stage -or
        $Receipt.manifest_sha256 -cne $ManifestHash -or $Receipt.package_sha256 -cne $Package.sha256 -or
        $Receipt.platform_version -cne $Package.platform_version) { throw 'Defender receipt does not match the pinned operation' }
    if ($Receipt.install_complete -isnot [bool] -or $Receipt.install_complete -ne $true -or
        $null -eq $Receipt.exit_code -or $Receipt.exit_code -notin @(0,3010)) { throw 'Defender installer did not complete successfully' }
    if ($Receipt.boot_before -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z$') { throw 'Defender receipt lacks boot evidence' }
}

function Assert-MoxpackDefenderExitCode([long]$ExitCode) {
    if ($ExitCode -notin @(0,3010)) { throw ('Defender platform installer failed: ' + $ExitCode) }
}

function Assert-MoxpackDefenderAfterReboot($Receipt, $Snapshot, $Package) {
    if ($Snapshot.boot_time -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z$' -or
        [DateTime]$Snapshot.boot_time -le [DateTime]$Receipt.boot_before) {
        throw 'Defender verification requires an observed normal reboot after installation'
    }
    if ($Snapshot.platform_version -cnotmatch '^\d+\.\d+\.\d+\.\d+$' -or [version]$Snapshot.platform_version -lt [version]$Package.platform_version) {
        throw 'Defender platform did not persist at the required version after reboot'
    }
    if ($Snapshot.service_enabled -ne $true -or $Snapshot.antivirus_enabled -ne $true -or $Snapshot.service_state -ne 'Running') {
        throw 'Defender antivirus and its service must remain enabled and running'
    }
    if (@($Snapshot.pending_reboot).Count) { throw 'Defender stage still has pending servicing or reboot work' }
}

$manifest = Read-MoxpackManifest $ManifestPath
$package = Get-MoxpackDefenderPackage $manifest $Stage
$manifestHash = (Get-FileHash -LiteralPath $ManifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
$candidate = Join-Path (Split-Path -Parent (Resolve-Path -LiteralPath $ManifestPath).Path) $package.path
$binary = Assert-MoxpackDefenderBinary $candidate $package
$snapshot = Get-MoxpackDefenderSnapshot
$receiptPath = Join-Path $MoxpackRoot ($Stage + '-receipt.json')
$verificationPath = Join-Path $MoxpackRoot ($Stage + '-verification.json')
if ($VerifyOnly) {
    $receipt = Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json
    Assert-MoxpackDefenderReceipt $receipt $package $Stage $manifestHash
    Assert-MoxpackDefenderAfterReboot $receipt $snapshot $package
    Write-MoxpackJson @{schema_version=1;passed=$true;profile_id='server2016';stage=$Stage;manifest_sha256=$manifestHash;
        package_sha256=$package.sha256;platform_version=$package.platform_version;observed=$snapshot;
        receipt_sha256=(Get-FileHash -LiteralPath $receiptPath -Algorithm SHA256).Hash.ToLowerInvariant();verified_at=[DateTime]::UtcNow.ToString('o')} $verificationPath
    exit 0
}
if ($Stage -eq 'defender-platform') {
    $baseline = Get-MoxpackDefenderPackage $manifest 'defender-bootstrap'
    $baselineReceiptPath = Join-Path $MoxpackRoot 'defender-bootstrap-receipt.json'
    $baselineReceipt = Get-Content -LiteralPath $baselineReceiptPath -Raw | ConvertFrom-Json
    Assert-MoxpackDefenderReceipt $baselineReceipt $baseline 'defender-bootstrap' $manifestHash
    Assert-MoxpackDefenderAfterReboot $baselineReceipt $snapshot $baseline
    $verified = Get-Content -LiteralPath (Join-Path $MoxpackRoot 'defender-bootstrap-verification.json') -Raw | ConvertFrom-Json
    if ($verified.passed -ne $true -or $verified.manifest_sha256 -cne $manifestHash -or
        $verified.package_sha256 -cne $baseline.sha256 -or
        $verified.receipt_sha256 -cne (Get-FileHash -LiteralPath $baselineReceiptPath -Algorithm SHA256).Hash.ToLowerInvariant()) {
        throw 'The documented Defender intermediate platform has not been verified after reboot'
    }
}
if (@($snapshot.pending_reboot).Count) { throw 'Reboot normally before starting a Defender platform stage' }
if (Test-Path -LiteralPath $receiptPath) { throw 'Defender installation was already submitted; do not replay an ambiguous installer' }
$lockPath = $receiptPath + '.lock'
$lock = [IO.File]::Open($lockPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
$receipt = @{schema_version=1;profile_id='server2016';stage=$Stage;manifest_sha256=$manifestHash;package_sha256=$package.sha256;
    platform_version=$package.platform_version;binary=$binary;boot_before=$snapshot.boot_time;before=$snapshot;
    install_complete=$false;exit_code=$null;process_id=$null;process_started_ticks=$null;
    result='started';started_at=[DateTime]::UtcNow.ToString('o');last_error=$null}
try {
    Write-MoxpackJson $receipt $receiptPath
    if ([version]$snapshot.platform_version -ge [version]$package.platform_version) {
        $receipt.exit_code=0; $receipt.result='already_satisfied'
    } else {
        # UpdatePlatform.exe is Microsoft's silent standalone platform installer.
        # No metadata-supplied arguments or signature/driver bypasses are used.
        $process = Start-Process -FilePath $candidate -PassThru
        $handle = $process.Handle
        $receipt.process_id=$process.Id
        $receipt.process_started_ticks=[string]$process.StartTime.ToUniversalTime().Ticks
        Write-MoxpackJson $receipt $receiptPath
        if (-not $process.WaitForExit(1200000)) { throw 'Defender installer exceeded 20 minutes; outcome is ambiguous and will not be replayed' }
        if ($null -eq $process.ExitCode) { throw 'Defender installer did not return an exit code' }
        $receipt.exit_code = [long]$process.ExitCode
        if ($receipt.exit_code -lt 0) { $receipt.exit_code += 4294967296 }
        Assert-MoxpackDefenderExitCode $receipt.exit_code
        $receipt.result='installed'
    }
    $receipt.install_complete=$true
    $receipt.completed_at=[DateTime]::UtcNow.ToString('o')
} catch {
    $receipt.last_error=$_.Exception.Message
    throw
} finally {
    try { Write-MoxpackJson $receipt $receiptPath } finally { $lock.Dispose() }
}
# A separate normal reboot and VerifyOnly pass are mandatory even for exit 0.
exit 3010
