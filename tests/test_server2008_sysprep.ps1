$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'scripts/windows/LegacyServer2008R2.ps1')
function Reject([scriptblock]$Action) {
    $rejected = $false
    try { & $Action | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'Unsafe legacy Sysprep preparation accepted' }
}
$script:expectedPath = 'HKLM:\SOFTWARE\Microsoft\Windows\StreamProvider'
function Assert-Path($Path) { if ($Path -ne $script:expectedPath) { throw 'Touched an unrelated registry key' } }
function Get-CimInstance { param($ClassName) return $script:os }
function Test-Path { param($LiteralPath) Assert-Path $LiteralPath; return $script:keyPresent }
function New-Item { param($Path,[switch]$Force,$ErrorAction)
    Assert-Path $Path
    $script:creates++
    $script:keyPresent = $true
}
function Get-Item { param($LiteralPath,$ErrorAction)
    Assert-Path $LiteralPath
    if (-not $script:keyPresent) { throw 'Registry key missing' }
    $key = [pscustomobject]@{}
    $key | Add-Member ScriptMethod GetValueNames { if ($script:valuePresent) { 'LastFullPayloadTime' } }
    $key | Add-Member ScriptMethod GetValueKind { param($Name) if ($Name -ne 'LastFullPayloadTime') { throw 'Wrong value' }; $script:kind }
    $key | Add-Member ScriptMethod GetValue { param($Name) if ($Name -ne 'LastFullPayloadTime') { throw 'Wrong value' }; $script:value }
    return $key
}
function New-ItemProperty { param($LiteralPath,$Name,$PropertyType,$Value,[switch]$Force,$ErrorAction)
    Assert-Path $LiteralPath
    if ($Name -ne 'LastFullPayloadTime' -or $PropertyType -ne 'DWord' -or $Value -ne 0 -or -not $Force) { throw 'Wrong prerequisite mutation' }
    $script:writes++
    if ($script:writeError) { throw 'Access denied fixture' }
    $script:valuePresent = $script:readback -ne 'missing'
    $script:kind = if ($script:readback -eq 'wrong_type') { [Microsoft.Win32.RegistryValueKind]::String } else { [Microsoft.Win32.RegistryValueKind]::DWord }
    $script:value = if ($script:readback -eq 'nonzero') { 1 } else { 0 }
}
function Reset-Fixture {
    $script:os = [pscustomobject]@{Version='6.1.7601';ProductType=3;OSArchitecture='64-bit'}
    $script:keyPresent = $true; $script:valuePresent = $false
    $script:kind = [Microsoft.Win32.RegistryValueKind]::DWord; $script:value = 0
    $script:writes = 0; $script:creates = 0; $script:writeError = $false; $script:readback = 'correct'
}
Reset-Fixture
$result = Initialize-MoxpackServer2008R2Sysprep 'server2008r2'
if (-not $result.passed -or $result.previously_present -or $result.value -ne 0 -or $script:writes -ne 1 -or $script:creates -ne 0) { throw 'Missing-value prerequisite was not recorded' }
$again = Initialize-MoxpackServer2008R2Sysprep 'server2008r2'
if (-not $again.passed -or -not $again.previously_present -or $again.previous_value -ne 0) { throw 'Existing DWORD zero is not idempotent' }
Reset-Fixture
$script:keyPresent = $false
Initialize-MoxpackServer2008R2Sysprep 'server2008r2' | Out-Null
if ($script:creates -ne 1 -or $script:writes -ne 1) { throw 'Missing key was not initialized' }
Reset-Fixture
$script:valuePresent = $true; $script:value = 123
$result = Initialize-MoxpackServer2008R2Sysprep 'server2008r2'
if ($result.previous_value -ne 123 -or $script:value -ne 0) { throw 'Documented zero initialization lost prior-value evidence' }
foreach ($failure in @('wrong_profile','client','modern','x86','wrong_type')) {
    Reset-Fixture
    $profile = 'server2008r2'
    switch ($failure) {
        'wrong_profile' { $profile='server2012r2' }
        'client' { $script:os.ProductType=1 }
        'modern' { $script:os.Version='10.0.20348' }
        'x86' { $script:os.OSArchitecture='32-bit' }
        'wrong_type' { $script:valuePresent=$true; $script:kind=[Microsoft.Win32.RegistryValueKind]::String }
    }
    Reject { Initialize-MoxpackServer2008R2Sysprep $profile }
    if ($script:writes -ne 0 -or $script:creates -ne 0) { throw 'Failed precondition changed the registry' }
}
foreach ($failure in @('missing','wrong_type','nonzero','write_error')) {
    Reset-Fixture
    $script:readback = $failure; $script:writeError = $failure -eq 'write_error'
    Reject { Initialize-MoxpackServer2008R2Sysprep 'server2008r2' }
}
# The compatibility preparation must precede Sysprep and cannot replace its gates.
$seal = Get-Content -LiteralPath (Join-Path $root 'scripts/windows/Seal-WindowsImage.ps1') -Raw
if ($seal -notmatch "(?s)if \(\`$audit.profile_id -eq 'server2008r2'\) \{\s*\`$seal.legacy_sysprep_preparation = Initialize-MoxpackServer2008R2Sysprep" -or
    $seal.IndexOf('Initialize-MoxpackServer2008R2Sysprep') -gt $seal.IndexOf('$process = Start-Process') -or
    $seal -notmatch 'if \(\$process.ExitCode -ne 0\)' -or
    $seal -notmatch "if \(\`$state -ne 'IMAGE_STATE_GENERALIZE_RESEAL_TO_OOBE'\)") {
    throw 'Legacy preparation lost its scope, ordering or strict native Sysprep gates'
}
Write-Output 'Passed legacy Sysprep prerequisite scope, missing/existing value, readback and failure cases.'
