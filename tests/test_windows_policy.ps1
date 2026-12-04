# Dependency-free policy regression tests; also parses the shipped guest scripts.
# Runs on pwsh for host checks and Windows PowerShell on supported guests.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
$scripts = @(Get-ChildItem -LiteralPath (Join-Path $root 'scripts/windows') -Filter '*.ps1')
$scripts += Get-Item -LiteralPath (Join-Path $root 'windows/seed/Bootstrap.ps1')
$scripts += Get-Item -LiteralPath (Join-Path $root 'windows/seed/Bootstrap-Server2008R2.ps1')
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
Expect-Action (Update '2020-01 Security Monthly Quality Rollup') 'server2008r2' 'include'
Expect-Action (Update '2020-02 Security Monthly Quality Rollup') 'server2008r2' 'exclude'
Expect-Action (Update 'Extended Security Updates Licensing Preparation') 'server2008r2' 'exclude'
Expect-Action (Update '2026-11 Windows Malicious Software Removal Tool x64') 'server2008r2' 'include'
$oldPublic = Update 'Undated legacy security update'
$oldPublic.LastDeploymentChangeTime = [DateTime]'2020-01-14T23:59:59Z'
Expect-Action $oldPublic 'server2008r2' 'include'
$oldPublic.LastDeploymentChangeTime = [DateTime]'2020-01-15T00:00:00Z'
Expect-Action $oldPublic 'server2008r2' 'review'
$legacyExceptions = [pscustomobject]@{required_kbs=@();public_exception_kbs=@('KB4539601');packages=@()}
Expect-Action (Update '2020-02 Update for Windows Server 2008 R2' @('4539601')) 'server2008r2' 'include' $legacyExceptions
Expect-Action $ambiguous 'server2008r2' 'review'
# Execute both shipped filter expressions through the same Where-Object path
# used by the plugin. Compact positional binding must retain every decision,
# including the failure for an unknown republished update.
$hcl = Get-Content -LiteralPath (Join-Path $root 'windows/windows.pkr.hcl') -Raw
$filters = [regex]::Match($hcl, 'update_filters\s*= var.profile_id == "server2008r2" \? \[\s*"(?<legacy>[^"\r\n]+)"\s*\] : \[\s*"(?<modern>[^"\r\n]+)"')
if (-not $filters.Success) { throw 'Missing legacy-specific update filter' }
$policyManifest = Join-Path ([IO.Path]::GetTempPath()) ('moxpack-policy-' + [Guid]::NewGuid().ToString('N') + '.json')
try {
    [IO.File]::WriteAllText($policyManifest, ($legacyExceptions | ConvertTo-Json -Depth 5))
    $cases = @(
        @{update=(Update '2020-01 Security Monthly Quality Rollup'); expected='include'},
        @{update=(Update '2020-02 Security Monthly Quality Rollup'); expected='exclude'},
        @{update=(Update '2020-02 Update for Windows Server 2008 R2' @('4539601')); expected='include'},
        @{update=(Update 'Extended Security Updates Licensing Preparation'); expected='exclude'},
        @{update=(Update '2026-11 Windows Malicious Software Removal Tool x64'); expected='include'},
        @{update=$upgrade; expected='exclude'},
        @{update=$ambiguous; expected='review'}
    )
    foreach ($variant in @('legacy','modern')) {
        $expression = $filters.Groups[$variant].Value.Substring('include:'.Length)
        $expression = $expression.Replace('${var.profile_id}', 'server2008r2')
        $expression = $expression.Replace('C:/ProgramData/Moxpack/scripts/UpdatePolicy.ps1', (Join-Path $root 'scripts/windows/UpdatePolicy.ps1').Replace("'", "''"))
        $expression = $expression.Replace('C:/ProgramData/Moxpack/patches/bundle.json', $policyManifest.Replace("'", "''"))
        $filter = [scriptblock]::Create($expression)
        foreach ($case in $cases) {
            $failed = $false
            $selected = $false
            try { $selected = @(Where-Object -InputObject $case.update -FilterScript $filter).Count -eq 1 } catch { $failed = $true }
            if ($case.expected -eq 'review') {
                if (-not $failed) { throw "$variant filter accepted an ambiguous update without review" }
            } elseif ($failed -or $selected -ne ($case.expected -eq 'include')) {
                throw ("{0} filter changed the {1} decision for {2}" -f $variant,$case.expected,$case.update.Title)
            }
        }
    }
} finally { Remove-Item -LiteralPath $policyManifest -Force -ErrorAction SilentlyContinue }
# Exercise log redaction without importing the administrator-only conversion
# script or invoking DISM. The function handles both UTF-16 and UTF-8 logs.
$conversionTokens = $null
$conversionErrors = $null
$conversionAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'scripts/windows/Convert-ServerEdition.ps1'), [ref]$conversionTokens, [ref]$conversionErrors)
$redactor = $conversionAst.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Protect-MoxpackConversionLogs' }, $true)
. ([scriptblock]::Create($redactor.Extent.Text))
$scratch = Join-Path ([System.IO.Path]::GetTempPath()) ('moxpack-conversion-test-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $scratch | Out-Null
try {
    $fixtureKey = 'AAAAA-BBBBB-CCCCC-DDDDD-EEEEE'
    [System.IO.File]::WriteAllText((Join-Path $scratch 'edition-conversion.log'), ('diagnostic /ProductKey:' + $fixtureKey), [System.Text.Encoding]::Unicode)
    [System.IO.File]::WriteAllText((Join-Path $scratch 'edition-conversion.stdout'), ('result ' + $fixtureKey.ToLowerInvariant()), [System.Text.Encoding]::UTF8)
    Protect-MoxpackConversionLogs $scratch $fixtureKey
    foreach ($file in Get-ChildItem -LiteralPath $scratch) {
        $contents = [System.IO.File]::ReadAllText($file.FullName)
        if ($contents -match [regex]::Escape($fixtureKey) -or $contents -notmatch '\[REDACTED\]') { throw 'Conversion diagnostics retained the supplied product key' }
    }
} finally { Remove-Item -LiteralPath $scratch -Recurse -Force }
Write-Output ('Parsed {0} guest scripts, passed public-update policy cases for current and legacy releases, and verified conversion-log redaction.' -f $scripts.Count)
