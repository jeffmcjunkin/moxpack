$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'scripts/windows/LegacyCatalogComponents.ps1')
function Assert-MoxpackServer2008R2 { param($ProfileId) if ($ProfileId -ne 'server2008r2') { throw 'Wrong OS gate' } }
function Reject([scriptblock]$Action) {
    $rejected=$false
    try { & $Action | Out-Null } catch { $rejected=$true }
    if (-not $rejected) { throw 'Unsafe legacy component accepted' }
}
$manifest=[pscustomobject]@{profile_id='server2008r2'}
$net=[pscustomobject]@{kb='KB4532941';installation_kind='dotnet-update';path='packages/net.exe';sha256='49d371db1d3216906dd6874db699ccdc3d60968ba4311e0982e40e232bac3a0b'}
$ie=[pscustomobject]@{kb='KB2841134';installation_kind='ie11';path='packages/ie.exe';sha256='559eafe456e5d29b19cd3a9d6be7c77f3f576a484434bd5b2aa5b6188aaa00b2'}
if ((Get-MoxpackLegacyCatalogKind ([pscustomobject]@{kb='KB1'}) $null) -ne '') { throw 'Modern package behavior changed' }
foreach ($package in @($net,$ie)) {
    if ((Get-MoxpackLegacyCatalogKind $package $manifest) -ne $package.installation_kind) { throw 'Declared component lost' }
    Reject { Get-MoxpackLegacyCatalogKind $package ([pscustomobject]@{profile_id='server2012r2'}) }
    foreach ($field in @('kb','installation_kind','sha256','path')) {
        $bad=$package|ConvertTo-Json|ConvertFrom-Json
        $bad.$field='unapproved'
        Reject { Get-MoxpackLegacyCatalogKind $bad $manifest }
    }
    $bad=$package|ConvertTo-Json|ConvertFrom-Json
    $bad|Add-Member NoteProperty arguments '/anything'
    Reject { Get-MoxpackLegacyCatalogKind $bad $manifest }
}
$script:publisher='Microsoft Corporation'
$script:signatureStatus='Valid'
$script:ca=$false
function Get-AuthenticodeSignature { param($LiteralPath,$ErrorAction)
    $cert=[pscustomobject]@{Subject='CN=Microsoft Corporation';Thumbprint='fixture';Extensions=@([pscustomobject]@{Oid=[pscustomobject]@{Value='2.5.29.19'};CertificateAuthority=$script:ca})}
    $cert|Add-Member ScriptMethod GetNameInfo {param($kind,$issuer) $script:publisher}
    return [pscustomobject]@{Status=$script:signatureStatus;SignerCertificate=$cert}
}
Get-MoxpackMicrosoftComponentSigner 'fixture.exe'|Out-Null
foreach ($status in @('NotSigned','UnknownError','NotTrusted','HashMismatch')) {
    $script:signatureStatus=$status
    Reject { Get-MoxpackMicrosoftComponentSigner 'fixture.exe' }
}
$script:signatureStatus='Valid';$script:publisher='Other vendor'
Reject { Get-MoxpackMicrosoftComponentSigner 'fixture.exe' }
$script:publisher='Microsoft Corporation';$script:ca=$true
Reject { Get-MoxpackMicrosoftComponentSigner 'fixture.exe' }
$script:ca=$false
$env:ProgramFiles='/fixture-program-files'
$env:SystemRoot='/fixture-system-root'
$script:graphics=@{System32=@(6,2,9200,16570);SysWOW64=@(6,2,9200,16570)}
$script:ieRegistryVersion='11.0.9600.16428';$script:ieFileMajor=11
function Get-ItemProperty { param($Path) return [pscustomobject]@{svcVersion=$script:ieRegistryVersion;Version='9.11.9600.16428'} }
function Get-Item { param($Path,$LiteralPath,$ErrorAction,[switch]$Force)
    if ($LiteralPath -like '*d3d11.dll') {
        if(-not$Force){throw 'System files must be measured even when hidden'}
        $arch=if($LiteralPath -like '*SysWOW64*'){'SysWOW64'}else{'System32'}
        $version=$script:graphics[$arch]
        if($null -eq $version){throw 'Missing D3D11 file'}
        return @{VersionInfo=@{FileMajorPart=$version[0];FileMinorPart=$version[1];FileBuildPart=$version[2];FilePrivatePart=$version[3]}}
    }
    return @{VersionInfo=@{FileMajorPart=$script:ieFileMajor;FileMinorPart=0;FileBuildPart=9600;FilePrivatePart=16428}}
}
if (-not (Get-MoxpackIe11Evidence).present) { throw 'IE11 actual registry/file evidence was lost' }
$script:ieFileMajor=8
if ((Get-MoxpackIe11Evidence).present) { throw 'IE11 registry value masked an older binary' }
$script:ieFileMajor=11;$script:ieRegistryVersion='8.0.7601.17514'
if ((Get-MoxpackIe11Evidence).present) { throw 'IE11 binary masked an older registry version' }
$script:ieRegistryVersion='11.0.9600.16428'
$script:apis=@{AddDllDirectory=$true;RemoveDllDirectory=$true;SetDefaultDllDirectories=$true;SystemTimeToTzSpecificLocalTimeEx=$true;TzSpecificLocalTimeToSystemTimeEx=$true}
function Get-MoxpackLegacyKernelApis { return $script:apis }
$prerequisites=@('KB3125574','KB2729094','KB2670838')
Assert-MoxpackIe11Prerequisites $prerequisites @()
foreach($architecture in @('System32','SysWOW64')) {
    foreach($version in @(@(6,2,9200,16492),@(6,1,7601,23403),$null)) {
        $script:graphics[$architecture]=$version
        Reject { Assert-MoxpackIe11Prerequisites $prerequisites @() }
    }
    $script:graphics[$architecture]=@(6,2,9200,20807)
    Assert-MoxpackIe11Prerequisites $prerequisites @()
    $script:graphics[$architecture]=@(6,2,9200,16570)
}
foreach ($missing in $prerequisites) { Reject { Assert-MoxpackIe11Prerequisites @($prerequisites|Where-Object {$_ -ne $missing}) @() } }
Reject { Assert-MoxpackIe11Prerequisites $prerequisites @('reboot') }
foreach ($missing in @($script:apis.Keys)) {
    $script:apis[$missing]=$false
    Reject { Assert-MoxpackIe11Prerequisites $prerequisites @() }
    $script:apis[$missing]=$true
}
$MoxpackRoot='/fixture'
$script:journal=$null
$script:boot='before'
$script:hash=$net.sha256
$script:starts=0
$script:exitCode=3010
$script:iePresent=$false
$script:pending=@()
function Get-FileHash { param($LiteralPath,$Algorithm) return @{Hash=$script:hash} }
function Get-MoxpackLegacyComponentBoot { return $script:boot }
function Get-MoxpackIe11Evidence { return @{present=$script:iePresent;registry_version='11.0';file_version='11.0'} }
function Get-MoxpackPendingReboot { return $script:pending }
function Test-Path { param($LiteralPath) return ($null -ne $script:journal) }
function Get-Content { param($LiteralPath,[switch]$Raw) return ($script:journal|ConvertTo-Json -Depth 8) }
function Write-MoxpackJson { param($Value,$Path) $script:journal=$Value|ConvertTo-Json -Depth 8|ConvertFrom-Json }
function Start-Process { param($FilePath,$ArgumentList,[switch]$PassThru,[switch]$Wait)
    if (-not $PassThru -or -not $Wait -or $FilePath -ne 'fixture.exe') { throw 'Unsafe process invocation' }
    if ($script:journal.status -ne 'installing') { throw 'Process started without durable journal' }
    $script:starts++
    $script:arguments=@($ArgumentList)
    return @{ExitCode=$script:exitCode}
}
$script:hash='0'*64
Reject { Install-MoxpackLegacyCatalogComponent $net $manifest 'final' 'fixture.exe' @() }
if ($script:starts) { throw 'Tampered component ran' }
$script:hash=$net.sha256
$receipt=Install-MoxpackLegacyCatalogComponent $net $manifest 'final' 'fixture.exe' @()
if ($script:starts -ne 1 -or ($script:arguments -join ' ') -ne '/q /norestart' -or -not $receipt.restart_required) { throw 'Wrong .NET installation behavior' }
Reject { Confirm-MoxpackLegacyCatalogComponent $net $manifest 'final' @('KB4532941') }
$script:boot='after'
Reject { Confirm-MoxpackLegacyCatalogComponent $net $manifest 'final' @() }
Confirm-MoxpackLegacyCatalogComponent $net $manifest 'final' @('KB4532941')
if ($script:journal.status -ne 'verified' -or $script:journal.boot_after -ne 'after') { throw 'Post-reboot evidence was not journaled' }
foreach ($field in @('profile_id','kb','sha256','installation_kind','stage','schema_version')) {
    $bad=$script:journal|ConvertTo-Json -Depth 8|ConvertFrom-Json
    $bad.$field='other'
    Reject { Assert-MoxpackLegacyComponentReceipt $bad $net 'dotnet-update' 'final' 'after' }
}
Install-MoxpackLegacyCatalogComponent $net $manifest 'final' 'fixture.exe' @('KB4532941')|Out-Null
if ($script:starts -ne 1) { throw 'Verified component was installed twice' }
foreach ($state in @('installing','failed')) {
    $script:journal.status=$state
    Reject { Install-MoxpackLegacyCatalogComponent $net $manifest 'final' 'fixture.exe' @('KB4532941') }
}
$script:journal=$null;$script:hash=$ie.sha256;$script:boot='before-ie';$script:exitCode=0
$receipt=Install-MoxpackLegacyCatalogComponent $ie $manifest 'components' 'fixture.exe' $prerequisites
if (($script:arguments -join ' ') -ne '/quiet /norestart /update-no' -or -not $receipt.restart_required) { throw 'IE11 did not use its fixed offline options/reboot policy' }
$script:boot='after-ie'
Reject { Confirm-MoxpackLegacyCatalogComponent $ie $manifest 'components' @() }
$script:iePresent=$true
Confirm-MoxpackLegacyCatalogComponent $ie $manifest 'components' @()
if (-not $script:journal.ie11.present) { throw 'IE11 actual version evidence missing' }
if ($script:journal.ie11_graphics.native_version -ne '6.2.9200.16570' -or $script:journal.ie11_graphics.wow64_version -ne '6.2.9200.16570') { throw 'Actual graphics evidence missing' }
$script:graphics.System32=@(6,2,9200,16492)
Reject { Confirm-MoxpackLegacyCatalogComponent $ie $manifest 'components' @() }
$script:graphics.System32=@(6,2,9200,16570)
foreach ($exitCode in @(2359302,1603,-2145124329)) {
    $script:journal=$null;$script:hash=$net.sha256;$script:exitCode=$exitCode
    Reject { Install-MoxpackLegacyCatalogComponent $net $manifest 'final' 'fixture.exe' @() }
    if ($script:journal.status -ne 'failed') { throw 'Executable failure was not journaled' }
}
Write-Output 'Passed pinned executable identities, Microsoft trust, IE prerequisites, fixed arguments, failed-install replay guards and post-reboot component proof.'
