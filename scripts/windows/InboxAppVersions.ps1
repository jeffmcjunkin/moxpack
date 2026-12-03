# Bundle/container and main application versions are distinct signed identities.
# Keep this pure validation shared by installation receipts and the final audit.
function Assert-MoxpackInboxAppVersions {
    param($App, [object[]]$Provisioned = @(), [object[]]$MainPackages = @(), [object[]]$BundlePackages = @())
    foreach ($field in @('main_version','provisioned_version')) {
        if ([string]$App.$field -notmatch '^\d+\.\d+\.\d+\.\d+$') { throw ('Inbox manifest lacks explicit ' + $field + ': ' + $App.name) }
    }
    if ($App.version -ne $App.main_version -or $App.main_architecture -notin @('x64','x86','neutral')) { throw ('Inconsistent main application identity: ' + $App.name) }
    if ($App.package_kind -notin @('bundle','main')) { throw ('Unsupported provisioned package kind: ' + $App.name) }
    if ($App.package_kind -eq 'bundle') {
        if ([string]$App.bundle_version -notmatch '^\d+\.\d+\.\d+\.\d+$' -or $App.bundle_version -ne $App.provisioned_version) { throw ('Inconsistent bundle/container version: ' + $App.name) }
    } elseif ($App.bundle_version -or $App.provisioned_version -ne $App.main_version) {
        throw ('Inconsistent standalone main package version: ' + $App.name)
    }
    $provisionedMatches = @($Provisioned | Where-Object {
        $_.DisplayName -eq $App.name -and [version]$_.Version -ge [version]$App.provisioned_version
    })
    if (-not $provisionedMatches.Count) { throw ('Required provisioned container version is absent: ' + $App.name + ' ' + $App.provisioned_version) }
    $mainMatches = @($MainPackages | Where-Object {
        $_.Name -eq $App.name -and $_.IsBundle -eq $false -and $_.IsResourcePackage -eq $false -and $_.IsFramework -eq $false -and
        [string]$_.Architecture -eq $App.main_architecture -and [version]$_.Version -ge [version]$App.main_version
    })
    if (-not $mainMatches.Count) { throw ('Required main application version/architecture is absent: ' + $App.name + ' ' + $App.main_version + ' ' + $App.main_architecture) }
    $bundleMatches = @()
    if ($App.package_kind -eq 'bundle') {
        $bundleMatches = @($BundlePackages | Where-Object {
            $_.Name -eq $App.name -and $_.IsBundle -eq $true -and [version]$_.Version -ge [version]$App.bundle_version
        })
        if (-not $bundleMatches.Count) { throw ('Required bundle package version is absent: ' + $App.name + ' ' + $App.bundle_version) }
        $shared = @($bundleMatches | Where-Object { [string]$_.Version -in @($provisionedMatches | ForEach-Object { [string]$_.Version }) })
        if (-not $shared.Count) { throw ('Provisioned and deployed bundle versions disagree: ' + $App.name) }
    }
    return @{
        name=$App.name; passed=$true;
        expected=@{main_version=$App.main_version;main_architecture=$App.main_architecture;provisioned_version=$App.provisioned_version;bundle_version=$App.bundle_version};
        provisioned=@($provisionedMatches | Select-Object DisplayName,Version,Architecture,PackageName);
        main_packages=@($mainMatches | Select-Object Name,Version,Architecture,PackageFullName,IsBundle);
        bundle_packages=@($bundleMatches | Select-Object Name,Version,Architecture,PackageFullName,IsBundle)
    }
}

function Get-MoxpackInboxAppVersions($App) {
    $provisioned = @(Get-AppxProvisionedPackage -Online | Where-Object { $_.DisplayName -eq $App.name })
    $main = @(Get-AppxPackage -AllUsers -Name $App.name -PackageTypeFilter Main)
    $bundles = @()
    if ($App.package_kind -eq 'bundle') { $bundles = @(Get-AppxPackage -AllUsers -Name $App.name -PackageTypeFilter Bundle) }
    return Assert-MoxpackInboxAppVersions -App $App -Provisioned $provisioned -MainPackages $main -BundlePackages $bundles
}
