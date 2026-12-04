$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$root=Split-Path -Parent $PSScriptRoot
$tokens=$null; $errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'scripts/windows/Install-DefenderPlatform.ps1'),[ref]$tokens,[ref]$errors)
if ($errors.Count) { throw ($errors -join '; ') }
foreach ($function in $ast.FindAll({param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst]},$true)) {
    . ([scriptblock]::Create($function.Extent.Text))
}
$script:rejections=0
function Assert-Rejected([scriptblock]$Action) {
    $rejected=$false
    try { & $Action | Out-Null } catch { $rejected=$true }
    if (-not $rejected) { throw 'An invalid Defender servicing operation was accepted' }
    $script:rejections++
}
function New-Package {
    [pscustomobject]@{kb='KB4052623';kind='defender-platform';stage='defender-bootstrap';platform_version='4.18.2001.10';
        path=('packages/updateplatform_'+('a'*40)+'.exe');sha256=('b'*64);bytes=256}
}
$package=New-Package
$manifest=[pscustomobject]@{profile_id='server2016';packages=@($package)}
if ((Get-MoxpackDefenderPackage $manifest 'defender-bootstrap').platform_version -ne '4.18.2001.10') { throw 'Valid baseline was rejected' }
foreach ($case in @('profile','duplicate','missing','kind','kb','path','hash','size','version','baseline')) {
    $package=New-Package; $manifest=[pscustomobject]@{profile_id='server2016';packages=@($package)}
    switch($case) {
        profile {$manifest.profile_id='server2019'}
        duplicate {$manifest.packages=@($package,$package)}
        missing {$manifest.packages=@()}
        kind {$package.kind='exe'}
        kb {$package.kb='KB1'}
        path {$package.path='packages/../arbitrary.exe'}
        hash {$package.sha256='abc'}
        size {$package.bytes=0}
        version {$package.platform_version='not-a-version'}
        baseline {$package.platform_version='4.18.26100.4'}
    }
    Assert-Rejected {Get-MoxpackDefenderPackage $manifest 'defender-bootstrap'}
}
$package=New-Package; $package.stage='defender-platform'; $package.platform_version='4.18.26100.4'
$manifest=[pscustomobject]@{profile_id='server2016';packages=@($package)}
Get-MoxpackDefenderPackage $manifest 'defender-platform' | Out-Null
Assert-Rejected {Get-MoxpackDefenderPackage $manifest 'final'}

function New-Receipt {
    @{schema_version=1;profile_id='server2016';stage='defender-bootstrap';manifest_sha256=('c'*64);
        package_sha256=('b'*64);platform_version='4.18.2001.10';install_complete=$true;exit_code=3010;boot_before='2026-12-04T00:00:00.0000000Z'}
}
function New-Snapshot {
    @{boot_time='2026-12-04T00:05:00.0000000Z';platform_version='4.18.2001.10';service_enabled=$true;
        antivirus_enabled=$true;service_state='Running';pending_reboot=@()}
}
$package=New-Package; $receipt=New-Receipt; $snapshot=New-Snapshot
Assert-MoxpackDefenderReceipt $receipt $package 'defender-bootstrap' ('c'*64)
Assert-MoxpackDefenderAfterReboot $receipt $snapshot $package
foreach ($field in @('schema_version','profile_id','stage','manifest_sha256','package_sha256','platform_version','install_complete','exit_code','boot_before')) {
    $receipt=New-Receipt; $receipt[$field]='invalid'
    Assert-Rejected {Assert-MoxpackDefenderReceipt $receipt $package 'defender-bootstrap' ('c'*64)}
}
$receipt=New-Receipt
foreach ($case in @('same_boot','earlier_boot','invalid_boot','old_version','invalid_version','disabled','av_disabled','stopped','pending')) {
    $snapshot=New-Snapshot
    switch($case) {
        same_boot {$snapshot.boot_time=$receipt.boot_before}
        earlier_boot {$snapshot.boot_time='2026-12-03T23:59:00.0000000Z'}
        invalid_boot {$snapshot.boot_time='invalid'}
        old_version {$snapshot.platform_version='4.10.14393.4651'}
        invalid_version {$snapshot.platform_version='unknown'}
        disabled {$snapshot.service_enabled=$false}
        av_disabled {$snapshot.antivirus_enabled=$false}
        stopped {$snapshot.service_state='Stopped'}
        pending {$snapshot.pending_reboot=@('PendingFileRenameOperations')}
    }
    Assert-Rejected {Assert-MoxpackDefenderAfterReboot $receipt $snapshot $package}
}
foreach($code in @(0,3010)) {Assert-MoxpackDefenderExitCode $code}
foreach($code in @(1641,2359302,2149842967,2147944003,-2147023293)) {Assert-Rejected {Assert-MoxpackDefenderExitCode $code}}

# Real byte/hash/PE checks; only the Windows Authenticode and version APIs are mocked.
$fixture=Join-Path ([IO.Path]::GetTempPath()) ('moxpack-defender-'+[Guid]::NewGuid().ToString()+'.exe')
$script:trust='Valid';$script:subject='CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US'
$script:fileVersion=@{FileMajorPart=4;FileMinorPart=18;FileBuildPart=2001;FilePrivatePart=10}
function Get-Item { param($LiteralPath)
    $actual=Microsoft.PowerShell.Management\Get-Item -LiteralPath $LiteralPath
    [pscustomobject]@{Length=$actual.Length;Attributes=$actual.Attributes;VersionInfo=[pscustomobject]$script:fileVersion}
}
function Get-AuthenticodeSignature { param($LiteralPath)
    [pscustomobject]@{Status=$script:trust;SignerCertificate=[pscustomobject]@{Subject=$script:subject;Thumbprint='test-fixture-only'}}
}
try {
    $bytes=New-Object byte[] 256
    $bytes[0]=0x4d;$bytes[1]=0x5a;$bytes[60]=128;$bytes[128]=0x50;$bytes[129]=0x45;$bytes[132]=0x64;$bytes[133]=0x86
    [IO.File]::WriteAllBytes($fixture,$bytes)
    $package=New-Package;$package.sha256=(Get-FileHash $fixture -Algorithm SHA256).Hash.ToLowerInvariant()
    Assert-MoxpackDefenderBinary $fixture $package | Out-Null
    $package.bytes=255;Assert-Rejected {Assert-MoxpackDefenderBinary $fixture $package};$package.bytes=256
    $hash=$package.sha256;$package.sha256='b'*64;Assert-Rejected {Assert-MoxpackDefenderBinary $fixture $package};$package.sha256=$hash
    foreach($trust in @('NotSigned','UnknownError','NotTrusted','HashMismatch')) {
        $script:trust=$trust;Assert-Rejected {Assert-MoxpackDefenderBinary $fixture $package}
    }
    $script:trust='Valid';$script:subject='CN=Unrelated vendor, O=Other Corporation'
    Assert-Rejected {Assert-MoxpackDefenderBinary $fixture $package}
    $script:subject='CN=Microsoft Windows, O=Microsoft Corporation, C=US';$script:fileVersion.FileBuildPart=1999
    Assert-Rejected {Assert-MoxpackDefenderBinary $fixture $package};$script:fileVersion.FileBuildPart=2001
    $bytes[132]=0x4c;$bytes[133]=1;[IO.File]::WriteAllBytes($fixture,$bytes)
    $package.sha256=(Get-FileHash $fixture -Algorithm SHA256).Hash.ToLowerInvariant()
    Assert-Rejected {Assert-MoxpackDefenderBinary $fixture $package}
    $bytes[60]=255;[IO.File]::WriteAllBytes($fixture,$bytes)
    $package.sha256=(Get-FileHash $fixture -Algorithm SHA256).Hash.ToLowerInvariant()
    Assert-Rejected {Assert-MoxpackDefenderBinary $fixture $package}
} finally { Remove-Item -LiteralPath $fixture -Force -ErrorAction SilentlyContinue }
Write-Output ('Passed Defender baseline/current selection, reboot verification, trust checks and '+$script:rejections+' rejection cases.')
