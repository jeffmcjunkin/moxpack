$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'scripts/windows/InboxAppVersions.ps1')
$script:cases = 0
function New-Fixture {
    return @{
        App=[pscustomobject]@{name='Microsoft.WindowsStore';version='22604.1400.0.0';main_version='22604.1400.0.0';main_architecture='x64';provisioned_version='2026.1113.647.0';bundle_version='2026.1113.647.0';package_kind='bundle'}
        Provisioned=@([pscustomobject]@{DisplayName='Microsoft.WindowsStore';Version='2026.1113.647.0';Architecture='neutral';PackageName='store_bundle'})
        MainPackages=@([pscustomobject]@{Name='Microsoft.WindowsStore';Version='22604.1400.0.0';Architecture='X64';PackageFullName='store_main';IsBundle=$false;IsResourcePackage=$false;IsFramework=$false})
        BundlePackages=@([pscustomobject]@{Name='Microsoft.WindowsStore';Version='2026.1113.647.0';Architecture='neutral';PackageFullName='store_bundle';IsBundle=$true})
    }
}
$fixture=New-Fixture
$result=Assert-MoxpackInboxAppVersions @fixture
if (-not $result.passed -or $result.expected.main_version -ne '22604.1400.0.0' -or $result.expected.bundle_version -ne '2026.1113.647.0') { throw 'Distinct signed Store identities were not verified independently' }
$script:cases++
foreach ($change in @('missing_main','old_main','wrong_arch','resource_as_main','bundle_as_main','missing_bundle','old_bundle','old_provisioned','unpaired_bundle','missing_expected','contradictory_expected')) {
    $fixture=New-Fixture
    switch ($change) {
        'missing_main' { $fixture.MainPackages=@() }
        'old_main' { $fixture.MainPackages[0].Version='2026.1113.647.0' }
        'wrong_arch' { $fixture.MainPackages[0].Architecture='ARM64' }
        'resource_as_main' { $fixture.MainPackages[0].IsResourcePackage=$true }
        'bundle_as_main' { $fixture.MainPackages[0].IsBundle=$true }
        'missing_bundle' { $fixture.BundlePackages=@() }
        'old_bundle' { $fixture.BundlePackages[0].Version='2025.1.1.0' }
        'old_provisioned' { $fixture.Provisioned[0].Version='2025.1.1.0' }
        'unpaired_bundle' { $fixture.BundlePackages[0].Version='2027.1.1.0' }
        'missing_expected' { $fixture.App.main_version='' }
        'contradictory_expected' { $fixture.App.bundle_version='2027.1.1.0' }
    }
    $rejected=$false
    try { Assert-MoxpackInboxAppVersions @fixture | Out-Null } catch { $rejected=$true }
    if (-not $rejected) { throw ('Invalid version evidence was accepted: ' + $change) }
    $script:cases++
}
$fixture=New-Fixture
$fixture.App.package_kind='main'
$fixture.App.bundle_version=$null
$fixture.App.provisioned_version=$fixture.App.main_version
$fixture.Provisioned[0].Version=$fixture.App.main_version
$fixture.BundlePackages=@()
if (-not (Assert-MoxpackInboxAppVersions @fixture).passed) { throw 'A standalone main package was not verified' }
$script:cases++

# The query wrapper must request the distinct package types for every user.
$script:fixture=New-Fixture
$script:queries=@()
function Get-AppxProvisionedPackage { param([switch]$Online) if (-not $Online) { throw 'Expected online image' }; return $script:fixture.Provisioned }
function Get-AppxPackage {
    param([switch]$AllUsers,[string]$Name,[string[]]$PackageTypeFilter)
    if (-not $AllUsers -or $Name -ne 'Microsoft.WindowsStore') { throw 'Expected exact all-user identity query' }
    $script:queries += $PackageTypeFilter
    if ($PackageTypeFilter -contains 'Main') { return $script:fixture.MainPackages }
    if ($PackageTypeFilter -contains 'Bundle') { return $script:fixture.BundlePackages }
    throw 'Unexpected package query type'
}
if (-not (Get-MoxpackInboxAppVersions $script:fixture.App).passed -or ($script:queries -join ',') -ne 'Main,Bundle') { throw 'Matching Appx APIs were not both queried' }
$script:cases++
Write-Output ('Passed {0} inbox version cases: separate bundle/main identities, architecture, missing/old/mismatched evidence, and exact API filters.' -f $script:cases)
