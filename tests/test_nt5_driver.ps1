param([string]$DriverPath = '')
$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitProcess) { throw 'Native helper tests require x64 PowerShell' }
if ([Environment]::OSVersion.Version.Major -le 5) { throw 'These rejection tests must run on modern Windows' }
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$temporary = Join-Path ([IO.Path]::GetTempPath()) ('moxpack-driver-test-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temporary | Out-Null
$targets = @('4EB6D578499B1CCF5F581EAD56BE3D9B6744A5E5',
             'BE36A4562FB2EE05DBB3D32323ADF445084ED656',
             '66ED6843B0F6DC9B636C6814E53A26983EF32B4E')
function Get-TrustSnapshot {
    $result = @()
    foreach ($name in @('Root', 'TrustedPublisher')) {
        $store = New-Object Security.Cryptography.X509Certificates.X509Store($name, 'LocalMachine')
        try {
            $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
            foreach ($certificate in $store.Certificates) {
                if ($targets -contains $certificate.Thumbprint) { $result += "$name/$($certificate.Thumbprint)" }
            }
        } finally { $store.Close() }
    }
    return (@($result | Sort-Object) -join ',')
}
function Invoke-Helper([string]$Arguments, [int]$ExpectedFlags = 4) {
    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = $DriverPath
    $start.Arguments = $Arguments
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $process = New-Object Diagnostics.Process
    $process.StartInfo = $start
    try {
        if (-not $process.Start()) { throw 'Helper did not start' }
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(30000)) { $process.Kill(); throw 'Helper exceeded native-test timeout' }
        $text = $stdout.Result
        if ($stderr.Result -ne '' -or $text.Length -gt 4096 -or $text.Trim().Split("`n").Count -ne 1) {
            throw 'Helper emitted unexpected or unbounded output'
        }
        $result = $text | ConvertFrom-Json
        if ($result.schema_version -ne 1 -or $result.install_flags -ne $ExpectedFlags -or
            $result.hardware_id -cne 'PCI\VEN_1AF4&DEV_1003&SUBSYS_00031AF4&REV_00' -or
            $result.inf_path -cne 'C:\Moxpack\drivers\vioserial\vioser.inf' -or
            $result.certificates.Count -ne 3 -or $result.reboot_required -ne $false -or
            $result.authenticode_trusted -ne $false) { throw 'Helper output contract differs' }
        return @{ ExitCode = $process.ExitCode; Receipt = $result }
    } finally { $process.Dispose() }
}
try {
    if ($DriverPath -eq '') {
        $code = @'
import sys
from pathlib import Path
sys.path.insert(0,str(Path(sys.argv[1])/'tests'))
from test_build_nt5_driver import write_certificates
from build_nt5_driver import build_driver
root=Path(sys.argv[2])
print(build_driver(root/'build',certificates=write_certificates(root/'certificates'))['path'])
'@
        $DriverPath = (& python -c $code $root $temporary | Select-Object -Last 1)
        if ($LASTEXITCODE -ne 0) { throw 'Native driver helper build failed' }
    }
    $DriverPath = (Resolve-Path -LiteralPath $DriverPath).Path
    $before = Get-TrustSnapshot
    $normal = Invoke-Helper ''
    if ($normal.ExitCode -ne 1 -or $normal.Receipt.passed -ne $false -or
        $normal.Receipt.stage -ne 'os-guard' -or $normal.Receipt.win32_error -ne 1150) {
        throw 'Modern Windows was not rejected before certificate/device writes'
    }
    $verification = Invoke-Helper '--verify' 0
    if ($verification.ExitCode -ne 1 -or $verification.Receipt.passed -ne $false -or
        $verification.Receipt.action -ne 'driver-verify' -or
        $verification.Receipt.stage -ne 'os-guard' -or $verification.Receipt.win32_error -ne 1150 -or
        $verification.Receipt.read_only -ne $true -or $verification.Receipt.store_writes -ne $false -or
        $verification.Receipt.source_catalog_trusted -ne $false -or
        $verification.Receipt.installed_sys_trusted -ne $false -or
        $verification.Receipt.installed_sys_path -cne 'C:\WINDOWS\System32\drivers\vioser.sys') {
        throw 'Read-only verification did not preserve the NT5 guard and bounded evidence contract'
    }
    foreach ($arguments in @('--install', 'install', '--self-test extra', '--verify extra', '--verify=C:\other.sys')) {
        $invalid = Invoke-Helper $arguments
        if ($invalid.ExitCode -ne 1 -or $invalid.Receipt.passed -ne $false -or
            $invalid.Receipt.stage -ne 'arguments' -or $invalid.Receipt.win32_error -ne 87) {
            throw 'Unexpected arguments were not rejected before writes'
        }
    }
    $selfTest = Invoke-Helper '--self-test'
    if ($selfTest.ExitCode -ne 0 -or $selfTest.Receipt.passed -ne $true -or
        $selfTest.Receipt.action -ne 'driver-self-test' -or
        $selfTest.Receipt.stage -ne 'self-test-complete' -or $selfTest.Receipt.win32_error -ne 0 -or
        @(2,3) -notcontains $selfTest.Receipt.signature_result) {
        throw 'Native certificate parsing or missing-INF SetupAPI contract failed'
    }
    if ((Get-TrustSnapshot) -cne $before) { throw 'Read-only native tests changed certificate trust' }
    Write-Output 'NT5 native certificate/API and fail-closed installation checks passed'
} finally {
    Remove-Item -LiteralPath $temporary -Recurse -Force
}
