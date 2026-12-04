# Exercise selection without requiring an Administrator session or invoking WUSA.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'scripts/windows/LegacyCatalogComponents.ps1')
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'scripts/windows/Install-CatalogUpdates.ps1'), [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors -join '; ') }
foreach ($name in @('Get-MoxpackCatalogStagePackages','Get-MoxpackCatalogMinimumBuild','Assert-MoxpackCatalogStage')) {
    $function = $ast.Find({param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name}, $true)
    if ($null -eq $function) { throw ('Missing Catalog policy function ' + $name) }
    . ([scriptblock]::Create($function.Extent.Text))
}
$legacy = [pscustomobject]@{kb='legacy'}
$final = [pscustomobject]@{kb='final';stage='final';minimum_build='14393.9688'}
$prerequisite = [pscustomobject]@{kb='prerequisite';stage='preconversion';minimum_build='14393.8246'}
$manifest = [pscustomobject]@{minimum_build='14393.9688';packages=@($prerequisite,$legacy,$final)}
$selected = @(Get-MoxpackCatalogStagePackages $manifest 'preconversion')
if ($selected.Count -ne 1 -or $selected[0].kb -ne 'prerequisite') { throw 'Preconversion selected a final/unstaged package' }
$selected = @(Get-MoxpackCatalogStagePackages $manifest 'final')
if (($selected.kb -join ',') -ne 'legacy,final') { throw 'Final pass lost legacy packages or included prerequisites' }
if (@(Get-MoxpackCatalogStagePackages $manifest 'empty').Count) { throw 'Unknown empty stage selected packages' }
foreach ($badStage in @('', '../final', 'FINAL')) {
    $rejected = $false
    try { Get-MoxpackCatalogStagePackages $manifest $badStage | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'Unsafe stage could influence receipt path' }
    $rejected = $false
    $badManifest = [pscustomobject]@{packages=@([pscustomobject]@{kb='bad';stage=$badStage})}
    try { Get-MoxpackCatalogStagePackages $badManifest 'final' | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'Malformed package stage was silently ignored' }
}
if ((Get-MoxpackCatalogMinimumBuild $prerequisite $manifest 'preconversion') -ne '14393.8246') { throw 'Final target replaced baseline build' }
$single = [pscustomobject]@{minimum_build='14393.9688';packages=@($legacy)}
if ((Get-MoxpackCatalogMinimumBuild $legacy $single 'final') -ne '14393.9688') { throw 'Legacy single-package fallback changed' }
if ($null -ne (Get-MoxpackCatalogMinimumBuild $legacy $single 'preconversion')) { throw 'Preconversion inherited final target' }
$explicitNull = [pscustomobject]@{minimum_build=$null}
if ($null -ne (Get-MoxpackCatalogMinimumBuild $explicitNull $single 'final')) { throw 'Explicit null minimum was overridden' }
function Get-MoxpackBuild { $script:actualBuild }
function Test-MoxpackMinimumBuild([string]$Minimum) {
    if (-not $Minimum) { return $false }
    $actual = [version]$script:actualBuild
    $expected = [version]$Minimum
    return ($actual.Major -eq $expected.Major -and $actual.Minor -ge $expected.Minor)
}
$ssu = [pscustomobject]@{kb='KB4132216';stage='preconversion';minimum_build=$null}
$baseline = [pscustomobject]@{packages=@($ssu,$prerequisite)}
$script:actualBuild = '14393.8246'
Assert-MoxpackCatalogStage $baseline 'preconversion' @('KB4132216') @()
# A superseding OS build can satisfy a CU, but cannot prove an independent SSU.
$script:actualBuild = '14393.9688'
Assert-MoxpackCatalogStage $baseline 'preconversion' @('KB4132216') @()
foreach ($case in @(
    @{build='14393.693';kbs=@('KB4132216','prerequisite');pending=@();stage='preconversion';message='did not persist'},
    @{build='17763.9999';kbs=@('KB4132216','prerequisite');pending=@();stage='preconversion';message='did not persist'},
    @{build='14393.9688';kbs=@();pending=@();stage='preconversion';message='not installed or superseded'},
    @{build='14393.8246';kbs=@('KB4132216');pending=@('PackagesPending');stage='preconversion';message='still requires'},
    @{build='14393.8246';kbs=@('KB4132216');pending=@();stage='typo';message='No Catalog packages'}
)) {
    $script:actualBuild = $case.build
    $rejected = $false
    try { Assert-MoxpackCatalogStage $baseline $case.stage $case.kbs $case.pending } catch {
        if ($_.Exception.Message -notlike ('*' + $case.message + '*')) { throw }
        $rejected = $true
    }
    if (-not $rejected) { throw ('Catalog verification accepted unsafe state: ' + $case.message) }
}
Write-Output 'Catalog stage selection, defaults, build boundaries, rollback detection and prerequisite verification passed.'
