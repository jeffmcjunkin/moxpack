#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory=$true)][string]$ManifestPath,
    [string]$Stage = 'final'
)
. (Join-Path $PSScriptRoot 'Common.ps1')
$manifest = Read-MoxpackManifest $ManifestPath
$bundleRoot = (Resolve-Path (Split-Path -Parent $ManifestPath)).Path.TrimEnd('\') + '\'
$installedKbs = @(Get-MoxpackInstalledKbs)
$receipts = @()
$needsReboot = $false
Start-Transcript -Path (Join-Path $MoxpackRoot 'catalog.log') -Append | Out-Null
try {
    foreach ($package in @($manifest.packages)) {
        if ($package.stage -and $package.stage -ne $Stage) { continue }
        $candidate = [IO.Path]::GetFullPath((Join-Path $bundleRoot $package.path))
        if (-not $candidate.StartsWith($bundleRoot, [StringComparison]::OrdinalIgnoreCase)) { throw 'Package path escapes its bundle' }
        if ($package.sha256 -notmatch '^[a-fA-F0-9]{64}$') { throw ('Missing SHA256 for ' + $package.kb) }
        if ((Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash -ne $package.sha256) { throw ('Package hash mismatch: ' + $package.path) }
        $minimum = $package.minimum_build
        if (-not $minimum -and @($manifest.packages).Count -eq 1) { $minimum = $manifest.minimum_build }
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
    Write-MoxpackJson @{profile_id=$manifest.profile_id; completed_at=[DateTime]::UtcNow.ToString('o'); packages=$receipts; restart_required=$needsReboot} (Join-Path $MoxpackRoot 'catalog-receipt.json')
} finally {
    Stop-Transcript | Out-Null
}
if ($needsReboot) { exit 3010 }
