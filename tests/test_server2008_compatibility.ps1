# Portable tests for legacy manifests, restart journals and strict OS/resource gates.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'scripts/windows/LegacyServer2008R2.ps1')
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'windows/seed/Bootstrap-Server2008R2.ps1'), [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors -join '; ') }
foreach ($function in $ast.FindAll({param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst]}, $true)) {
    . ([scriptblock]::Create($function.Extent.Text))
}
function Expect-Rejection([scriptblock]$Action, [string]$Label) {
    $rejected = $false
    try { & $Action | Out-Null } catch { $rejected=$true }
    if (-not $rejected) { throw ('Unsafe legacy input accepted: ' + $Label) }
}
$script:os = [pscustomobject]@{Version='6.1.7601'; ProductType=3; OSArchitecture='64-bit'}
function Get-CimInstance { param($ClassName) return $script:os }
Assert-MoxpackServer2008R2 'server2008r2'
Expect-Rejection { Assert-MoxpackServer2008R2 'server2012r2' } 'wrong profile'
foreach ($change in @('client','vista','no_sp1','x86')) {
    $script:os = [pscustomobject]@{Version='6.1.7601'; ProductType=3; OSArchitecture='64-bit'}
    switch ($change) {
        'client' { $script:os.ProductType=1 }
        'vista' { $script:os.Version='6.0.6002' }
        'no_sp1' { $script:os.Version='6.1.7600' }
        'x86' { $script:os.OSArchitecture='32-bit' }
    }
    Expect-Rejection { Assert-MoxpackServer2008R2 'server2008r2' } $change
}
$packages = @(ConvertFrom-MoxpackDismPackages @('Package Identity : Package_for_KB4490628~amd64~~6.1.1.0','State : Installed','Package Identity : Package_for_KB3020369~amd64~~6.1.1.0','State : Superseded'))
if ($packages.Count -ne 2 -or $packages[0].PackageState -ne 'Installed' -or $packages[1].PackageState -ne 'Superseded') { throw 'Legacy DISM package evidence was lost' }
Expect-Rejection { ConvertFrom-MoxpackDismPackages @('State : Installed') } 'orphan package state'
Expect-Rejection { ConvertFrom-MoxpackDismPackages @('Package Identity : Package_for_KB1') } 'orphan package identity'
$rule = [pscustomobject]@{Name='Moxpack-WinRM-HTTPS'; Description='Moxpack WinRM HTTPS'; Direction=1; Action=1; Protocol=6; LocalPorts='5986'; Enabled=$true; Profiles=2147483647; ApplicationName=''; ServiceName=''; LocalAddresses='*'; RemoteAddresses='*'}
Assert-MoxpackLegacyBuildFirewallRule $rule
foreach ($field in @('Name','Description','Direction','Action','Protocol','LocalPorts','Enabled','Profiles','ApplicationName','ServiceName','LocalAddresses','RemoteAddresses')) {
    $changed = $rule | ConvertTo-Json | ConvertFrom-Json
    switch ($field) {
        'Direction' { $changed.$field=2 }
        'Action' { $changed.$field=0 }
        'Protocol' { $changed.$field=17 }
        'Profiles' { $changed.$field=1 }
        'Enabled' { $changed.$field=$false }
        default { $changed.$field='unrelated' }
    }
    Expect-Rejection { Assert-MoxpackLegacyBuildFirewallRule $changed } ('firewall '+$field)
}
Expect-Rejection { Assert-MoxpackLegacyBuildFirewallRule @($rule,$rule) } 'duplicate firewall rules'

$scratch = Join-Path ([IO.Path]::GetTempPath()) ('moxpack-2008-test-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $scratch | Out-Null
try {
    [IO.File]::WriteAllText((Join-Path $scratch 'dotnet.bin'),'fixture dotnet')
    [IO.File]::WriteAllText((Join-Path $scratch 'wmf.bin'),'fixture wmf')
    $dotnetHash = Get-MoxpackLegacySha256 (Join-Path $scratch 'dotnet.bin')
    $wmfHash = Get-MoxpackLegacySha256 (Join-Path $scratch 'wmf.bin')
    if ($dotnetHash -ne (Get-FileHash (Join-Path $scratch 'dotnet.bin') -Algorithm SHA256).Hash.ToLowerInvariant()) { throw 'PS2 hash implementation differs' }
    $xml = '<moxpackLegacyBootstrap schema_version="1" profile_id="server2008r2"><package id="dotnet48" path="dotnet.bin" sha256="'+$dotnetHash+'" kind="exe" reboot_after="true"/><package id="wmf51" path="wmf.bin" sha256="'+$wmfHash+'" kind="msu" reboot_after="true"/></moxpackLegacyBootstrap>'
    $manifestPath = Join-Path $scratch 'manifest.xml'
    [IO.File]::WriteAllText($manifestPath,$xml)
    $resolved = @(Read-MoxpackLegacyBootstrapManifest $manifestPath $scratch)
    if ($resolved.Count -ne 2 -or $resolved[0].id -ne 'dotnet48' -or -not $resolved[1].reboot_after) { throw 'Manifest lost installer ordering or reboot requirements' }
    foreach ($bad in @(
        $xml.Replace('profile_id="server2008r2"','profile_id="server2012r2"'),
        $xml.Replace('id="wmf51"','id="dotnet48"'),
        $xml.Replace('kind="msu"','kind="cab"'),
        $xml.Replace('path="wmf.bin"','path="../wmf.bin"'),
        $xml.Replace('path="wmf.bin"','path="wmf.bin:stream"'),
        $xml.Replace($wmfHash,('0'*64)),
        $xml.Replace('reboot_after="true"','reboot_after="false"'),
        ('<!DOCTYPE moxpackLegacyBootstrap [<!ENTITY bad SYSTEM "file:///etc/passwd">]>'+$xml)
    )) {
        [IO.File]::WriteAllText($manifestPath,$bad)
        Expect-Rejection { Read-MoxpackLegacyBootstrapManifest $manifestPath $scratch } 'malformed or unsafe manifest'
    }
    foreach ($badPath in @('..\wmf.bin','/wmf.bin','C:\wmf.bin','dotnet.bin/child','CON','dotnet.bin ')) {
        Expect-Rejection { Resolve-MoxpackLegacyPayload $scratch $badPath } ('payload path '+$badPath)
    }
    $journal = @{schema_version=1; profile_id='server2008r2'; manifest_sha256=('A'*64); script_sha256=('B'*64); status='reboot_pending'; reboot=@{boot_before='old-boot'}; packages=@(@{id='dotnet48';status='installed'})}
    Assert-MoxpackLegacyResume $journal ('A'*64) ('B'*64) ('B'*64) 'new-boot'
    Expect-Rejection { Assert-MoxpackLegacyResume $journal ('A'*64) ('B'*64) ('B'*64) 'old-boot' } 'unobserved reboot'
    Expect-Rejection { Assert-MoxpackLegacyResume $journal ('C'*64) ('B'*64) ('B'*64) 'new-boot' } 'changed manifest'
    Expect-Rejection { Assert-MoxpackLegacyResume $journal ('A'*64) ('B'*64) ('C'*64) 'new-boot' } 'changed local script'
    foreach ($state in @('ready','installing','handoff','failed','complete')) {
        $journal.status=$state
        Expect-Rejection { Assert-MoxpackLegacyResume $journal ('A'*64) ('B'*64) ('B'*64) 'new-boot' } ('uncertain replay '+$state)
    }
    $journalPath = Join-Path $scratch 'journal.clixml'
    Save-MoxpackLegacyJournal $journal $journalPath
    $roundTrip = Import-Clixml $journalPath
    if ($roundTrip.packages[0].status -ne 'installed' -or $roundTrip.status -ne 'complete') { throw 'Package journal did not survive serialization' }
} finally { Remove-Item -LiteralPath $scratch -Recurse -Force }
$script:os = [pscustomobject]@{Version='6.1.7601'; ProductType=3; OSArchitecture='64-bit'}
function Get-ItemProperty { param($Path,$ErrorAction)
    if ($Path -ne 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full') { throw 'Unexpected runtime registry query' }
    return @{Release=528049}
}
$runtime = Get-MoxpackServer2008R2Runtime
if ($runtime.powershell_version -ne [string]$PSVersionTable.PSVersion -or $runtime.dotnet_release -ne 528049) { throw 'Legacy runtime evidence differs from actual observations' }
function Test-Path { param($LiteralPath) return $true }
function Get-ChildItem { param($LiteralPath)
    if ($LiteralPath -like '*Microsoft\Updates') {
        return @([pscustomobject]@{PSChildName='Microsoft .NET Framework 4.8';PSPath='fixture-net'},[pscustomobject]@{PSChildName='Unrelated application';PSPath='fixture-unrelated'})
    }
    if ($LiteralPath -ne 'fixture-net') { throw 'Inspected unrelated application updates' }
    return @([pscustomobject]@{PSChildName='KB4532941'},[pscustomobject]@{PSChildName='KB4532941v2'},[pscustomobject]@{PSChildName='not-an-update'})
}
$dotnetKbs = @(Get-MoxpackServer2008R2DotNetKbs)
if ($dotnetKbs.Count -ne 1 -or $dotnetKbs[0] -ne 'KB4532941') { throw 'Legacy .NET installed-update evidence differs' }
Write-Output 'Passed Server 2008 R2 OS gates, legacy package parsing, firewall ownership, offline manifest and reboot journal tests.'
& (Join-Path $PSScriptRoot 'test_server2008_regional.ps1')
& (Join-Path $PSScriptRoot 'test_server2008_sysprep.ps1')
