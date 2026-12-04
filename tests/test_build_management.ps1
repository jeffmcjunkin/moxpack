# Portable regression tests for ownership validation and scoped key deletion.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'scripts/windows/BuildManagement.ps1')
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'scripts/windows/LegacyServer2008R2.ps1')
$thumb = 'A' * 40
$bootstrap = [pscustomobject]@{complete=$true;profile_id='server2012r2';winrm_certificate_thumbprint=$thumb}
$certificate = [pscustomobject]@{Thumbprint=$thumb;Subject='CN=MOXPACK-BUILD';Issuer='CN=MOXPACK-BUILD';HasPrivateKey=$true}
if ((Get-MoxpackOwnedWinRmThumbprint $bootstrap 'server2012r2' $certificate 'MOXPACK-BUILD') -ne $thumb) { throw 'Valid build certificate was rejected' }
foreach ($change in @('wrong_profile','incomplete','invalid_thumb','other_certificate','other_subject','other_issuer','missing_key')) {
    $receipt = $bootstrap | ConvertTo-Json | ConvertFrom-Json
    $cert = $certificate | ConvertTo-Json | ConvertFrom-Json
    switch ($change) {
        'wrong_profile' { $receipt.profile_id='server2025' }
        'incomplete' { $receipt.complete=$false }
        'invalid_thumb' { $receipt.winrm_certificate_thumbprint='..\Root\*' }
        'other_certificate' { $cert.Thumbprint='B'*40 }
        'other_subject' { $cert.Subject='CN=Unrelated' }
        'other_issuer' { $cert.Issuer='CN=Unrelated CA' }
        'missing_key' { $cert.HasPrivateKey=$false }
    }
    $rejected=$false
    try { Get-MoxpackOwnedWinRmThumbprint $receipt 'server2012r2' $cert 'MOXPACK-BUILD' | Out-Null } catch { $rejected=$true }
    if (-not $rejected) { throw ('Unsafe certificate ownership accepted: ' + $change) }
}

# Simulate two HTTPS listeners and an HTTP listener: only the receipt's own
# listener/certificate and named firewall rule may be changed.
$savedComputerName=$env:COMPUTERNAME
$env:COMPUTERNAME='MOXPACK-BUILD'
$script:changes=New-Object 'System.Collections.Generic.List[string]'
$script:wrongPort=$false
$script:certRemoved=$false
function Get-Content { param($LiteralPath,[switch]$Raw) return ($bootstrap|ConvertTo-Json) }
function Get-ChildItem { param($Path)
    return @(
        [pscustomobject]@{Name='Owned';PSPath='WSMan:\Localhost\Listener\Owned';Keys=@('Transport=HTTPS','Address=*')},
        [pscustomobject]@{Name='Unrelated';PSPath='WSMan:\Localhost\Listener\Unrelated';Keys=@('Transport=HTTPS','Address=*')},
        [pscustomobject]@{Name='HTTP';PSPath='WSMan:\Localhost\Listener\HTTP';Keys=@('Transport=HTTP','Address=*')}
    )
}
function Get-Item { param($Path,$ErrorAction)
    if ($Path -like 'Cert:*') { return $certificate }
    if ($Path -like '*\Unrelated\CertificateThumbprint') { return [pscustomobject]@{Value=('B'*40)} }
    if ($Path -like '*\CertificateThumbprint') { return [pscustomobject]@{Value=$thumb} }
    return [pscustomobject]@{Value='5986'}
}
function Get-NetFirewallRule { param($Name,$ErrorAction) return [pscustomobject]@{Name=$Name;DisplayName='Moxpack WinRM HTTPS';Direction='Inbound';Action='Allow'} }
function Get-NetFirewallPortFilter { param([Parameter(ValueFromPipeline=$true)]$InputObject) process { return [pscustomobject]@{Protocol='TCP';LocalPort=$(if($script:wrongPort){'443'}else{'5986'})} } }
function Set-Item { param($Path,$Value) $script:changes.Add('basic:'+ $Value) }
function Invoke-MoxpackWinRmCommand { param([string[]]$Arguments)
    if (($Arguments -join ' ') -ne 'set winrm/config/service/auth @{Basic="false"}') { throw 'Unexpected native WinRM mutation' }
    $script:changes.Add('native-basic:false')
}
function Remove-NetFirewallRule { param($Name) $script:changes.Add('firewall:'+ $Name) }
function Remove-Item { param($Path,[switch]$Recurse,[switch]$Force,[switch]$DeleteKey)
    if ($Path -like 'Cert:*') {
        if (-not $DeleteKey -or $Path -ne ('Cert:\LocalMachine\My\'+$thumb)) { throw 'Private key deletion was not exactly scoped' }
        $script:certRemoved=$true
    }
    $script:changes.Add('remove:'+ $Path)
}
function Test-Path { param($Path) return (-not $script:certRemoved) }
function Assert-MoxpackServer2008R2 { param($ProfileId) if ($ProfileId -ne 'server2008r2') { throw 'Wrong legacy profile' } }
$legacyRules = [pscustomobject]@{}
$legacyRules | Add-Member -MemberType ScriptMethod -Name Remove -Value { param($Name) $script:changes.Add('firewall:'+ $Name) }
function Get-MoxpackLegacyFirewallPolicy { return [pscustomobject]@{Rules=$legacyRules} }
function Get-MoxpackLegacyBuildFirewallRule { param($Policy)
    return [pscustomobject]@{Name='Moxpack-WinRM-HTTPS';Description='Moxpack WinRM HTTPS';Direction=1;Action=1;Protocol=6;LocalPorts=$(if($script:wrongPort){'443'}else{'5986'});Enabled=$true;Profiles=2147483647;ApplicationName='';ServiceName='';LocalAddresses='*';RemoteAddresses='*'}
}
try {
    $script:wrongPort=$true
    $rejected=$false
    try { Remove-MoxpackBuildWinRM 'fixture.json' 'server2012r2' | Out-Null } catch { $rejected=$true }
    if (-not $rejected -or $script:changes.Count) { throw 'Resource validation did not fail before mutations' }
    $script:wrongPort=$false
    $receipt=Remove-MoxpackBuildWinRM 'fixture.json' 'server2012r2'
    if (-not $receipt.passed -or -not $receipt.certificate_private_key_deleted) { throw 'Missing successful management-cleanup receipt' }
    if ($script:changes.Count -ne 4 -or @($script:changes|Where-Object {$_ -match 'Unrelated|\\HTTP'}).Count) { throw 'Cleanup touched unrelated management resources' }
    $bootstrap.profile_id='windows11-insider'
    $script:changes.Clear()
    $script:certRemoved=$false
    $receipt=Remove-MoxpackBuildWinRM 'fixture.json' 'windows11-insider'
    if (-not $receipt.passed -or $script:changes[0] -ne 'native-basic:false' -or $script:changes.Count -ne 4) { throw 'Client cleanup did not use the supported native authentication mutation' }
    $bootstrap.profile_id='server2008r2'
    $script:changes.Clear()
    $script:certRemoved=$false
    $script:wrongPort=$true
    $rejected=$false
    try { Remove-MoxpackBuildWinRM 'fixture.json' 'server2008r2' | Out-Null } catch { $rejected=$true }
    if (-not $rejected -or $script:changes.Count) { throw 'Legacy firewall validation did not fail before mutations' }
    $script:wrongPort=$false
    $receipt=Remove-MoxpackBuildWinRM 'fixture.json' 'server2008r2'
    if (-not $receipt.passed -or $script:changes.Count -ne 4 -or @($script:changes|Where-Object {$_ -match 'Unrelated|\\HTTP'}).Count) { throw 'Legacy cleanup touched unrelated management resources' }
} finally { $env:COMPUTERNAME=$savedComputerName }
Write-Output 'Passed build-management ownership, fail-before-mutation, and scoped private-key cleanup tests.'
