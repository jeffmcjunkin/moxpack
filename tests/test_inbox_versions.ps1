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

function New-NeutralUpgradeFixture {
    $family='Microsoft.OutlookForWindows_8wekyb3d8bbwe'
    return @{
        App=[pscustomobject]@{name='Microsoft.OutlookForWindows';package_family_name=$family;version='1.0.0.0';main_version='1.0.0.0';main_architecture='neutral';provisioned_version='1.0.0.0';bundle_version=$null;package_kind='main'}
        Provisioned=@([pscustomobject]@{DisplayName='Microsoft.OutlookForWindows';Version='1.2026.1026.100';Architecture='x64';PackageName='outlook_main'})
        MainPackages=@([pscustomobject]@{Name='Microsoft.OutlookForWindows';Version='1.2026.1026.100';Architecture='X64';PackageFullName='outlook_main';PackageFamilyName=$family;IsBundle=$false;IsResourcePackage=$false;IsFramework=$false;SignatureKind='Developer';IsDevelopmentMode=$false;Status='Ok'})
        BundlePackages=@()
    }
}
$upgradeCases=0
foreach($kind in @('Developer','Enterprise','Store','System')) {
    $f=New-NeutralUpgradeFixture;$f.MainPackages[0].SignatureKind=$kind
    $result=Assert-MoxpackInboxAppVersions @f
    if($result.architecture_upgrades.Count -ne 1 -or $result.architecture_upgrades[0].signature_kind -ne $kind -or $result.expected.main_architecture -ne 'neutral') {throw 'Trusted newer identity/source evidence was lost'}
    $upgradeCases++
}
foreach($change in @('equal_version','older_version','wrong_family','no_family','unsigned','unknown_signature','arm64','x86','development','bad_status','unpaired_provisioned')) {
    $f=New-NeutralUpgradeFixture
    switch($change) {
        equal_version {$f.MainPackages[0].Version='1.0.0.0';$f.Provisioned[0].Version='1.0.0.0'}
        older_version {$f.MainPackages[0].Version='0.9.0.0'}
        wrong_family {$f.MainPackages[0].PackageFamilyName='Microsoft.OutlookForWindows_0000000000000'}
        no_family {$f.App.PSObject.Properties.Remove('package_family_name')}
        unsigned {$f.MainPackages[0].SignatureKind='None'}
        unknown_signature {$f.MainPackages[0].SignatureKind='Unknown'}
        arm64 {$f.MainPackages[0].Architecture='Arm64'}
        x86 {$f.MainPackages[0].Architecture='X86'}
        development {$f.MainPackages[0].IsDevelopmentMode=$true}
        bad_status {$f.MainPackages[0].Status='Modified'}
        unpaired_provisioned {$f.Provisioned[0].Version='1.0.0.0'}
    }
    $rejected=$false;try {Assert-MoxpackInboxAppVersions @f|Out-Null}catch{$rejected=$true}
    if(-not $rejected){throw ('Unsafe neutral architecture replacement accepted: '+$change)}
    $upgradeCases++
}
Write-Output ('Passed {0} neutral-to-newer-x64 trust and identity cases.' -f $upgradeCases)

$script:signature=[pscustomobject]@{Status='Valid';SignerCertificate=[pscustomobject]@{Subject='CN=Microsoft Corporation';Issuer='CN=Microsoft Code Signing PCA';Thumbprint='aabb'}}
function Get-AuthenticodeSignature {param([string]$LiteralPath,[string]$ErrorAction) if(-not $LiteralPath.EndsWith('AppxSignature.p7x')){throw 'Expected signed package footprint'};return $script:signature}
function New-SignatureFixture {
    $f=New-NeutralUpgradeFixture
    $f.MainPackages[0]|Add-Member Publisher 'CN=Microsoft Corporation'
    $f.MainPackages[0]|Add-Member InstallLocation '/signed/outlook'
    return $f
}
$f=New-SignatureFixture
$e=Complete-MoxpackInboxVersionEvidence -Versions (Assert-MoxpackInboxAppVersions @f) -MainPackages $f.MainPackages
if($e.architecture_upgrades[0].package_signature.status -ne 'Valid'){throw 'Package certificate evidence missing'}
foreach($change in @('invalid','wrong_signer')) {
    $script:signature=[pscustomobject]@{Status='Valid';SignerCertificate=[pscustomobject]@{Subject='CN=Microsoft Corporation';Issuer='CN=Microsoft Code Signing PCA';Thumbprint='aabb'}}
    if($change -eq 'invalid'){$script:signature.Status='NotTrusted'}else{$script:signature.SignerCertificate.Subject='CN=Other Publisher'}
    $f=New-SignatureFixture;$rejected=$false
    try{Complete-MoxpackInboxVersionEvidence -Versions (Assert-MoxpackInboxAppVersions @f) -MainPackages $f.MainPackages|Out-Null}catch{$rejected=$true}
    if(-not $rejected){throw ('Invalid package signature accepted: '+$change)}
}
Write-Output 'Passed 3 installed package signature evidence cases.'
