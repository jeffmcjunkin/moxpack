# Dependency-free policy regression tests; also parses the shipped guest scripts.
# Runs on pwsh for host checks and Windows PowerShell on supported guests.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
$scripts = @(Get-ChildItem -LiteralPath (Join-Path $root 'scripts/windows') -Filter '*.ps1')
$scripts += Get-Item -LiteralPath (Join-Path $root 'windows/seed/Bootstrap.ps1')
foreach ($script in $scripts) {
    $tokens = $null
    $errors = $null
    [System.Management.Automation.Language.Parser]::ParseFile($script.FullName, [ref]$tokens, [ref]$errors) | Out-Null
    if ($errors.Count) { throw ($script.Name + ': ' + ($errors -join '; ')) }
}
. (Join-Path $root 'scripts/windows/UpdatePolicy.ps1')
$manifest = [pscustomobject]@{required_kbs=@(); public_exception_kbs=@(); packages=@()}
function Update([string]$Title, [string[]]$Kbs=@('9999999')) {
    return [pscustomobject]@{Title=$Title; KBArticleIDs=$Kbs; Categories=@(); LastDeploymentChangeTime=[DateTime]'2026-12-01T00:00:00Z'}
}
function Expect-Action($Update, [string]$Profile, [string]$Action, $Manifest=$manifest) {
    $actual = Get-MoxpackUpdateDisposition $Update $Profile $Manifest
    if ($actual.action -ne $Action) { throw ('Expected {0} for {1}, received {2}' -f $Action,$Update.Title,$actual.action) }
}
Expect-Action (Update '2026-11 Cumulative Update Preview') 'server2025' 'include'
$upgrade = Update 'Windows Server 2025 upgrade'
$upgrade.Categories = @([pscustomobject]@{Name='Localized upgrade category';CategoryID='3689bdc8-b205-4af4-8d4a-a63924c5e9d5'})
Expect-Action $upgrade 'server2022' 'exclude'
Expect-Action (Update '2023-10 Security Monthly Quality Rollup') 'server2012r2' 'include'
Expect-Action (Update '2026-11 Security Monthly Quality Rollup') 'server2012r2' 'exclude'
Expect-Action (Update 'Extended Security Updates Licensing Preparation') 'server2012r2' 'exclude'
Expect-Action (Update '2026-11 Windows Malicious Software Removal Tool x64') 'server2012r2' 'include'
Expect-Action (Update 'Security Intelligence Update for Microsoft Defender Antivirus') 'server2012r2' 'include'
Expect-Action (Update 'Security Update for Windows Server 2012 R2' @('5031419')) 'server2012r2' 'include'
$legacy = Update 'Undated legacy security update'
$legacy.LastDeploymentChangeTime = [DateTime]'2022-01-01T00:00:00Z'
Expect-Action $legacy 'server2012r2' 'include'
$ambiguous = Update 'Undated republished Windows update'
Expect-Action $ambiguous 'server2012r2' 'review'
$allowlisted = [pscustomobject]@{required_kbs=@();public_exception_kbs=@('KB9999999');packages=@()}
Expect-Action $ambiguous 'server2012r2' 'include' $allowlisted
$failedClosed = $false
try { Test-MoxpackUpdateIncluded $ambiguous 'server2012r2' '' | Out-Null } catch { $failedClosed = $true }
if (-not $failedClosed) { throw 'Unknown public/ESU eligibility must stop provisioning for review' }
Write-Output ('Parsed {0} guest scripts and passed 12 update-policy cases.' -f $scripts.Count)
