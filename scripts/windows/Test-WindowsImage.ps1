#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory=$true)][string]$ProfileId,
    [Parameter(Mandatory=$true)][string]$ManifestPath,
    [string]$ExpectedBuild = '',
    [string]$TimeZone = 'Pacific Standard Time',
    [string]$Keyboard = '0409:00000409'
)
. (Join-Path $PSScriptRoot 'Common.ps1')
. (Join-Path $PSScriptRoot 'UpdatePolicy.ps1')
. (Join-Path $PSScriptRoot 'InboxAppVersions.ps1')
$manifest = Read-MoxpackManifest $ManifestPath
if ($manifest.profile_id -ne $ProfileId) { throw 'Patch manifest belongs to a different Windows profile' }
$configuration = Get-Content (Join-Path $MoxpackRoot 'configuration.json') -Raw | ConvertFrom-Json
if ($configuration.profile_id -ne $ProfileId) { throw 'Initialized Windows profile does not match requested profile' }
$failures = New-Object 'System.Collections.Generic.List[string]'
$version = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$osInfo = Get-CimInstance Win32_OperatingSystem
$edition = (Get-WindowsEdition -Online).Edition
$actualBuild = Get-MoxpackBuild
$timezoneValue = (& tzutil.exe /g | Out-String).Trim()
$languages = @(Get-WinUserLanguageList)
$tips = @($languages | ForEach-Object { $_.InputMethodTips })
$kbs = @(Get-MoxpackInstalledKbs)
$pendingReboot = @(Get-MoxpackPendingReboot)
$baseBuilds = @{server2012r2='9600';server2016='14393';server2019='17763';server2022='20348';server2025='26100'}
if ($baseBuilds.ContainsKey($ProfileId) -and $version.CurrentBuildNumber -ne $baseBuilds[$ProfileId]) { $failures.Add('Unexpected Windows generation/build') }
if ($edition -match 'Eval' -or $osInfo.Caption -match 'Evaluation') { $failures.Add('Evaluation Windows edition is not allowed') }
if ($osInfo.OSArchitecture -notmatch '64') { $failures.Add('Expected x64 Windows') }
if ($timezoneValue -ne $TimeZone) { $failures.Add('Wrong timezone: ' + $timezoneValue) }
if ($tips.Count -ne 1 -or $tips[0] -ne $Keyboard) { $failures.Add('Expected only the US keyboard layout') }
if ((Get-WinSystemLocale).Name -ne 'en-US') { $failures.Add('Wrong Windows system locale') }
if ($pendingReboot.Count -ne 0) { $failures.Add('Windows requires another reboot') }
if ($manifest.minimum_build -and -not (Test-MoxpackMinimumBuild $manifest.minimum_build)) { $failures.Add('Minimum patched OS build not reached: ' + $manifest.minimum_build) }
if ($ExpectedBuild -and -not (Test-MoxpackMinimumBuild $ExpectedBuild)) { $failures.Add('Expected media/build baseline not reached: ' + $ExpectedBuild) }
foreach ($kb in @($manifest.required_kbs)) {
    if ($kb -notin $kbs) { $failures.Add('Required public update is absent: ' + $kb) }
}
$agent = Get-Service -Name 'QEMU-GA' -ErrorAction SilentlyContinue
if (-not $agent -or $agent.Status -ne 'Running') { $failures.Add('QEMU guest agent is not running') }
$clientPolicy = $null
if ($ProfileId -eq 'windows11-insider') {
    try {
        . (Join-Path $PSScriptRoot 'ClientPolicy.ps1')
        $clientPolicy = Get-MoxpackClientPolicy
        Assert-MoxpackClientPolicy -Policy $clientPolicy
    } catch {
        $failures.Add('Insider template policy verification failed: ' + $_.Exception.Message)
    }
}
$provisionedApps = @()
$inboxAppVersions = @()
$inboxManifestPath = Join-Path $MoxpackRoot 'patches\inbox-apps.json'
if (Test-Path -LiteralPath $inboxManifestPath) {
    $inboxManifest = Read-MoxpackManifest $inboxManifestPath
    if ($inboxManifest.profile_id -ne $ProfileId) { throw 'Inbox-app manifest belongs to a different Windows profile' }
    $provisionedApps = @(Get-AppxProvisionedPackage -Online | Select-Object DisplayName,Version,Architecture,PackageName)
    $mainApps = @(Get-AppxPackage -AllUsers -PackageTypeFilter Main)
    $bundleApps = @(Get-AppxPackage -AllUsers -PackageTypeFilter Bundle)
    foreach ($app in @($inboxManifest.apps)) {
        if ($app.framework) { continue }
        try {
            $versions = Assert-MoxpackInboxAppVersions -App $app -Provisioned $provisionedApps -MainPackages $mainApps -BundlePackages $bundleApps
            $inboxAppVersions += Complete-MoxpackInboxVersionEvidence -Versions $versions -MainPackages $mainApps
        } catch {
            $failures.Add('Inbox application verification failed: ' + $_.Exception.Message)
        }
    }
}
$missing = @()
$excluded = @()
$searchSucceeded = $false
try {
    $session = New-Object -ComObject Microsoft.Update.Session
    $session.ClientApplicationID = 'Moxpack image verification'
    $searcher = $session.CreateUpdateSearcher()
    $search = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    # OperationResultCode.orcSucceeded=2. Partial success is not an up-to-date proof.
    if ([int]$search.ResultCode -ne 2) { throw ('Windows Update scan did not succeed completely: ' + $search.ResultCode) }
    $searchSucceeded = $true
    foreach ($update in @($search.Updates)) {
        $row = @{title=$update.Title; kbs=@($update.KBArticleIDs); update_id=$update.Identity.UpdateID; deployment_date=$update.LastDeploymentChangeTime.ToUniversalTime().ToString('o')}
        $decision = Get-MoxpackUpdateDisposition $update $ProfileId $manifest
        $row.reason = $decision.reason
        if ($decision.action -eq 'exclude') { $excluded += $row } else { $missing += $row }
    }
    if ($missing.Count -ne 0) { $failures.Add('Applicable public software updates remain: ' + $missing.Count) }
} catch {
    $failures.Add('Windows Update verification failed: ' + $_.Exception.Message)
}
$licenses = @(Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f'" | Where-Object { $_.PartialProductKey } | Select-Object Name,Description,LicenseStatus)
$kernel = Get-Item "$env:SystemRoot\System32\ntoskrnl.exe"
$features = @()
if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
    $features = @(Get-WindowsFeature | Where-Object Installed | Select-Object -ExpandProperty Name)
} else {
    $features = @(Get-WindowsOptionalFeature -Online | Where-Object State -eq 'Enabled' | Select-Object -ExpandProperty FeatureName)
}
$audit = @{
    schema_version=1; profile_id=$ProfileId; verified_at=[DateTime]::UtcNow.ToString('o'); passed=($failures.Count -eq 0); failures=@($failures.ToArray());
    os=@{caption=$osInfo.Caption; edition=$edition; version=$osInfo.Version; build=$actualBuild; architecture=$osInfo.OSArchitecture; installation_type=$version.InstallationType; machine_sid=(Get-MoxpackMachineSid)};
    regional=@{timezone=$timezoneValue; keyboard=$tips; system_locale=(Get-WinSystemLocale).Name; culture=(Get-Culture).Name};
    licensing=$licenses; installed_kbs=$kbs; enabled_features=$features; pending_reboot=$pendingReboot; provisioned_apps=$provisionedApps; inbox_app_versions=$inboxAppVersions;
    client_policy=$clientPolicy;
    windows_update=@{scan_succeeded=$searchSucceeded; missing=$missing; excluded=$excluded; cutoff=$manifest.windows_update_cutoff};
    kernel=@{version=$kernel.VersionInfo.FileVersion; sha256=(Get-FileHash $kernel.FullName -Algorithm SHA256).Hash.ToLowerInvariant()};
    package_manifest_sha256=(Get-FileHash $ManifestPath -Algorithm SHA256).Hash.ToLowerInvariant();
    guest_agent=@{status=[string]$agent.Status; start_type=[string]$agent.StartType}
}
Write-MoxpackJson $audit (Join-Path $MoxpackRoot 'audit.json')
if ($failures.Count -ne 0) { throw ('Image verification failed: ' + ($failures -join '; ')) }
Write-Output ('Verified {0}: {1}, {2}, {3}' -f $ProfileId,$edition,$actualBuild,$timezoneValue)
