$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../scripts/windows/Provision-InboxApp.ps1')
$count = 0
function Reject($Name, [scriptblock]$Body) {
    $failed = $false
    try { & $Body | Out-Null } catch { $failed = $true }
    if (-not $failed) { throw ('Expected rejection: ' + $Name) }
    $script:count++
}
$app = [pscustomobject]@{name='Microsoft.MicrosoftSolitaireCollection'; package_family_name='Microsoft.MicrosoftSolitaireCollection_8wekyb3d8bbwe'; main_version='4.25.4290.0'; main_architecture='x64'; package_kind='bundle'}
$package = [pscustomobject]@{Name=$app.name; PackageFamilyName=$app.package_family_name; Version='4.25.4290.0'; Architecture='X64'; IsBundle=$false; IsResourcePackage=$false; IsFramework=$false}
if ((Assert-MoxpackStagedAppFamily $app @($package)) -cne $app.package_family_name) { throw 'Signed family identity was not retained' }
$count++
foreach ($field in @('Name','PackageFamilyName','Version','Architecture','IsBundle','IsResourcePackage','IsFramework')) {
    $wrong = $package.PSObject.Copy()
    switch ($field) {
        Name { $wrong.Name = 'Microsoft.OtherApp' }
        PackageFamilyName { $wrong.PackageFamilyName = 'Microsoft.MicrosoftSolitaireCollection_0000000000000' }
        Version { $wrong.Version = '4.25.4289.0' }
        Architecture { $wrong.Architecture = 'X86' }
        default { $wrong.$field = $true }
    }
    Reject $field { Assert-MoxpackStagedAppFamily $app @($wrong) }
}
Reject 'no staged main' { Assert-MoxpackStagedAppFamily $app @() }
$wrong = $package.PSObject.Copy(); $wrong.PackageFamilyName = 'Microsoft.MicrosoftSolitaireCollection_0000000000000'
Reject 'mixed publishers' { Assert-MoxpackStagedAppFamily $app @($package, $wrong) }
$missing = $app.PSObject.Copy(); $missing.package_family_name = ''
Reject 'missing expected family' { Assert-MoxpackStagedAppFamily $missing @($package) }
$missing = $app.PSObject.Copy(); $missing.main_version = ''
Reject 'missing expected main version' { Assert-MoxpackStagedAppFamily $missing @($package) }
$missing = $app.PSObject.Copy(); $missing.main_architecture = 'arm64'
Reject 'unsupported expected main architecture' { Assert-MoxpackStagedAppFamily $missing @($package) }
Reject 'zero operation timeout' { Wait-MoxpackWinRtOperation -Operation $null -TimeoutSeconds 0 }
Reject 'unbounded operation timeout' { Wait-MoxpackWinRtOperation -Operation $null -TimeoutSeconds 3601 }
Reject 'no license authorization' { Invoke-MoxpackNativeInboxProvision -App $app -PackagePath 'unused.msix' }
$bundle = Get-MoxpackNativeStagePolicy 'bundle'
if (-not $bundle.all_resources -or -not $bundle.full_bundle) { throw 'Signed bundle must stage all resources and its full application' }
$count++
$standalone = Get-MoxpackNativeStagePolicy 'main'
if ($standalone.all_resources -or $standalone.full_bundle) { throw 'Standalone packages reject bundle-only staging options' }
$count++
Reject 'framework standalone provision' { Get-MoxpackNativeStagePolicy 'framework' }
"Inbox provisioning identity tests passed: $count"
