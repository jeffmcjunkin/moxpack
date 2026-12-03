# Bundle/container and main application versions are distinct signed identities.
# Keep this pure validation shared by installation receipts and the final audit.
function Get-MoxpackMainIdentityMatch {
    param($App, $Package)
    if ($Package.Name -cne $App.name -or $Package.IsBundle -ne $false -or $Package.IsResourcePackage -ne $false -or $Package.IsFramework -ne $false -or
        [version]$Package.Version -lt [version]$App.main_version) { return }
    $familyProperty = $App.PSObject.Properties['package_family_name']
    if ($null -ne $familyProperty -and $Package.PackageFamilyName -cne $App.package_family_name) { return }
    if ([string]$Package.Architecture -eq $App.main_architecture) { return 'source_architecture' }
    # Windows supports newer package versions changing architecture. In this
    # x64 profile only a trusted newer x64 successor of a neutral standalone
    # package is accepted; its original source identity remains in the receipt.
    if ($App.package_kind -eq 'main' -and $App.main_architecture -eq 'neutral' -and [string]$Package.Architecture -eq 'x64' -and
        [version]$Package.Version -gt [version]$App.main_version -and $null -ne $familyProperty -and
        [string]$Package.SignatureKind -in @('Developer','Enterprise','Store','System') -and
        $Package.IsDevelopmentMode -eq $false -and [string]$Package.Status -eq 'Ok') {
        return 'newer_neutral_to_x64'
    }
}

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
    $mainMatches = @($MainPackages | Where-Object { [bool](Get-MoxpackMainIdentityMatch $App $_) })
    if (-not $mainMatches.Count) { throw ('Required main application version/architecture is absent: ' + $App.name + ' ' + $App.main_version + ' ' + $App.main_architecture) }
    $bundleMatches = @()
    if ($App.package_kind -eq 'bundle') {
        $bundleMatches = @($BundlePackages | Where-Object {
            $_.Name -eq $App.name -and $_.IsBundle -eq $true -and [version]$_.Version -ge [version]$App.bundle_version
        })
        if (-not $bundleMatches.Count) { throw ('Required bundle package version is absent: ' + $App.name + ' ' + $App.bundle_version) }
        $shared = @($bundleMatches | Where-Object { [string]$_.Version -in @($provisionedMatches | ForEach-Object { [string]$_.Version }) })
        if (-not $shared.Count) { throw ('Provisioned and deployed bundle versions disagree: ' + $App.name) }
    } else {
        $mainMatches = @($mainMatches | Where-Object { [string]$_.Version -in @($provisionedMatches | ForEach-Object { [string]$_.Version }) })
        if (-not $mainMatches.Count) { throw ('Provisioned and deployed standalone main versions disagree: ' + $App.name) }
    }
    $upgrades = @($mainMatches | Where-Object { (Get-MoxpackMainIdentityMatch $App $_) -eq 'newer_neutral_to_x64' } | ForEach-Object {
        @{reason='newer_neutral_to_x64'; source_version=$App.main_version; source_architecture=$App.main_architecture;
          actual_version=[string]$_.Version; actual_architecture=[string]$_.Architecture; package_family_name=$_.PackageFamilyName;
          signature_kind=[string]$_.SignatureKind; development_mode=$_.IsDevelopmentMode; status=[string]$_.Status}
    })
    return @{
        name=$App.name; passed=$true;
        expected=@{main_version=$App.main_version;main_architecture=$App.main_architecture;provisioned_version=$App.provisioned_version;bundle_version=$App.bundle_version};
        provisioned=@($provisionedMatches | Select-Object DisplayName,Version,Architecture,PackageName);
        main_packages=@($mainMatches | Select-Object Name,Version,Architecture,PackageFullName,PackageFamilyName,IsBundle,SignatureKind,IsDevelopmentMode,Status);
        architecture_upgrades=$upgrades;
        bundle_packages=@($bundleMatches | Select-Object Name,Version,Architecture,PackageFullName,IsBundle)
    }
}

function Complete-MoxpackInboxVersionEvidence {
    param($Versions, [object[]]$MainPackages = @())
    foreach ($upgrade in @($Versions.architecture_upgrades)) {
        $packages = @($MainPackages | Where-Object {
            $_.Name -ceq $Versions.name -and $_.PackageFamilyName -ceq $upgrade.package_family_name -and
            [string]$_.Version -eq $upgrade.actual_version -and [string]$_.Architecture -eq $upgrade.actual_architecture
        })
        if ($packages.Count -ne 1) { throw 'Architecture upgrade has ambiguous installed signature evidence' }
        $package = $packages[0]
        $signature = Get-AuthenticodeSignature -LiteralPath ([IO.Path]::Combine($package.InstallLocation, 'AppxSignature.p7x')) -ErrorAction Stop
        if ([string]$signature.Status -ne 'Valid' -or -not $package.Publisher -or $signature.SignerCertificate.Subject -cne $package.Publisher) {
            throw ('Architecture upgrade lacks a valid matching publisher signature: ' + $Versions.name)
        }
        $upgrade.package_signature = @{status=[string]$signature.Status; signer=$signature.SignerCertificate.Subject;
            issuer=$signature.SignerCertificate.Issuer; certificate_thumbprint=$signature.SignerCertificate.Thumbprint}
    }
    return $Versions
}

function Get-MoxpackInboxAppVersions($App) {
    $provisioned = @(Get-AppxProvisionedPackage -Online | Where-Object { $_.DisplayName -eq $App.name })
    $main = @(Get-AppxPackage -AllUsers -Name $App.name -PackageTypeFilter Main)
    $bundles = @()
    if ($App.package_kind -eq 'bundle') { $bundles = @(Get-AppxPackage -AllUsers -Name $App.name -PackageTypeFilter Bundle) }
    $versions = Assert-MoxpackInboxAppVersions -App $App -Provisioned $provisioned -MainPackages $main -BundlePackages $bundles
    return Complete-MoxpackInboxVersionEvidence -Versions $versions -MainPackages $main
}
