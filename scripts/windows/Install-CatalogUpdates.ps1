#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory=$true)][string]$ManifestPath,
    [ValidatePattern('^[a-z][a-z0-9_-]*$')][string]$Stage = 'final',
    [switch]$VerifyOnly
)
. (Join-Path $PSScriptRoot 'Common.ps1')
. (Join-Path $PSScriptRoot 'LegacyCatalogComponents.ps1')
function Get-MoxpackCatalogStagePackages($Manifest, [string]$Stage) {
    if ($Stage -cnotmatch '^[a-z][a-z0-9_-]*$') { throw ('Invalid requested Catalog stage: ' + $Stage) }
    foreach ($package in @($Manifest.packages)) {
        # Older manifests without a stage belong only to the final pass.
        $property = $package.PSObject.Properties['stage']
        $packageStage = if ($null -eq $property) { 'final' } else { [string]$property.Value }
        if ($packageStage -cnotmatch '^[a-z][a-z0-9_-]*$') { throw ('Invalid Catalog package stage: ' + $packageStage) }
        if ($packageStage -ceq $Stage) { $package }
    }
}
function Get-MoxpackCatalogMinimumBuild($Package, $Manifest, [string]$Stage) {
    $property = $Package.PSObject.Properties['minimum_build']
    if ($null -ne $property) { return $property.Value }
    if ($Stage -eq 'final' -and @($Manifest.packages).Count -eq 1) { return $Manifest.minimum_build }
    return $null
}
function Assert-MoxpackCatalogStage($Manifest, [string]$Stage, [string[]]$InstalledKbs, [string[]]$PendingReboot) {
    $packages = @(Get-MoxpackCatalogStagePackages $Manifest $Stage)
    if (-not $packages.Count) { throw ('No Catalog packages are defined for verification stage ' + $Stage) }
    if ($PendingReboot.Count) { throw ('Catalog stage ' + $Stage + ' still requires servicing/reboot: ' + ($PendingReboot -join ', ')) }
    foreach ($package in $packages) {
        if (Get-MoxpackLegacyCatalogKind $package $Manifest) {
            Confirm-MoxpackLegacyCatalogComponent $package $Manifest $Stage $InstalledKbs
            continue
        }
        $minimum = Get-MoxpackCatalogMinimumBuild $package $Manifest $Stage
        $buildSatisfied = Test-MoxpackMinimumBuild $minimum
        # WUSA can return 3010 before a later boot rolls back its transaction.
        # Verify the resulting OS, rather than trusting the installation receipt.
        if ($minimum -and -not $buildSatisfied) {
            throw ('Catalog stage {0} did not persist after reboot: {1} requires build {2}; actual build {3}. Inspect CBS.log for rollback.' -f $Stage,$package.kb,$minimum,(Get-MoxpackBuild))
        }
        if ($package.kb -notin $InstalledKbs -and -not $buildSatisfied) {
            throw ('Catalog stage {0} prerequisite {1} is not installed or superseded after reboot. Inspect CBS.log for rollback.' -f $Stage,$package.kb)
        }
    }
}
$manifest = Read-MoxpackManifest $ManifestPath
$bundleRoot = (Resolve-Path (Split-Path -Parent $ManifestPath)).Path.TrimEnd('\') + '\'
$selectedPackages = @(Get-MoxpackCatalogStagePackages $manifest $Stage)
foreach ($package in $selectedPackages) {
    if ((Get-MoxpackLegacyCatalogKind $package $manifest) -eq 'ie11' -and $selectedPackages.Count -ne 1) { throw 'IE11 requires a separate Catalog stage followed by a normal reboot and verification' }
}
$installedKbs = if ($selectedPackages.Count) { @(Get-MoxpackInstalledKbs) } else { @() }
if ($VerifyOnly) {
    $pending = @(Get-MoxpackPendingReboot)
    Assert-MoxpackCatalogStage $manifest $Stage $installedKbs $pending
    Write-MoxpackJson @{schema_version=1; passed=$true; profile_id=$manifest.profile_id; stage=$Stage; verified_at=[DateTime]::UtcNow.ToString('o'); build=(Get-MoxpackBuild); installed_kbs=$installedKbs; pending_reboot=$pending} (Join-Path $MoxpackRoot ('catalog-' + $Stage + '-verification.json'))
    exit 0
}
$receipts = @()
$needsReboot = $false
Start-Transcript -Path (Join-Path $MoxpackRoot 'catalog.log') -Append | Out-Null
try {
    foreach ($package in $selectedPackages) {
        $candidate = [IO.Path]::GetFullPath((Join-Path $bundleRoot $package.path))
        if (-not $candidate.StartsWith($bundleRoot, [StringComparison]::OrdinalIgnoreCase)) { throw 'Package path escapes its bundle' }
        if ($package.sha256 -notmatch '^[a-fA-F0-9]{64}$') { throw ('Missing SHA256 for ' + $package.kb) }
        if ((Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash -ne $package.sha256) { throw ('Package hash mismatch: ' + $package.path) }
        if (Get-MoxpackLegacyCatalogKind $package $manifest) {
            $component = Install-MoxpackLegacyCatalogComponent $package $manifest $Stage $candidate $installedKbs
            $receipts += $component
            if ($component.restart_required) { $needsReboot = $true }
            continue
        }
        $minimum = Get-MoxpackCatalogMinimumBuild $package $manifest $Stage
        if ($package.kb -in $installedKbs -or (Test-MoxpackMinimumBuild $minimum)) {
            $receipts += @{kb=$package.kb; path=$package.path; sha256=$package.sha256; result='already_satisfied'; build=(Get-MoxpackBuild)}
            continue
        }
        $extension = [IO.Path]::GetExtension($candidate).ToLowerInvariant()
        if ($extension -eq '.msu') {
            # WUSA/CBS validates the package's embedded Microsoft signature.
            $process = Start-Process -FilePath "$env:SystemRoot\System32\wusa.exe" -ArgumentList @(('"' + $candidate + '"'), '/quiet', '/norestart') -PassThru -Wait
        } elseif ($extension -eq '.cab') {
            $process = Start-Process -FilePath "$env:SystemRoot\System32\dism.exe" -ArgumentList @('/Online','/Add-Package',('/PackagePath:"' + $candidate + '"'),'/Quiet','/NoRestart') -PassThru -Wait
        } else {
            throw ('Only Windows MSU/CAB packages are accepted: ' + $candidate)
        }
        $exitCode = [long]$process.ExitCode
        if ($exitCode -lt 0) { $exitCode += 4294967296 }
        # WU_S_ALREADY_INSTALLED=0x00240006; never silently accept NOT_APPLICABLE.
        if ($exitCode -notin @(0,3010,2359302)) { throw ('Installing {0} failed: {1} (0x{1:X8})' -f $package.kb,$exitCode) }
        if ($exitCode -eq 3010) { $needsReboot = $true }
        $receipts += @{kb=$package.kb; path=$package.path; sha256=$package.sha256; exit_code=$exitCode; result='installed'; build=(Get-MoxpackBuild)}
    }
    $receipt = @{profile_id=$manifest.profile_id; stage=$Stage; completed_at=[DateTime]::UtcNow.ToString('o'); packages=$receipts; restart_required=$needsReboot}
    Write-MoxpackJson $receipt (Join-Path $MoxpackRoot ('catalog-' + $Stage + '-receipt.json'))
    if ($Stage -eq 'final') { Write-MoxpackJson $receipt (Join-Path $MoxpackRoot 'catalog-receipt.json') }
} finally {
    Stop-Transcript | Out-Null
}
if ($needsReboot) { exit 3010 }
