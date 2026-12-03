# Exercise selection without requiring an Administrator session or invoking WUSA.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'scripts/windows/Install-CatalogUpdates.ps1'), [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors -join '; ') }
foreach ($name in @('Get-MoxpackCatalogStagePackages','Get-MoxpackCatalogMinimumBuild')) {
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
Write-Output 'Catalog stage selection, legacy defaults, build boundaries and invalid-stage rejection passed.'
