#Requires -RunAsAdministrator
# Supported DISM edition conversion; never bypasses licensing or activation.
param(
    [Parameter(Mandatory=$true)][ValidateSet('ServerStandard','ServerDatacenter')][string]$TargetEdition,
    [string]$ProductKeyFile = '',
    [switch]$AcceptEula,
    [switch]$Execute
)
. (Join-Path $PSScriptRoot 'Common.ps1')
function Protect-MoxpackConversionLogs([string]$Directory, [string]$ProductKey) {
    # DISM can echo its command line to its diagnostic log. Retain diagnostics
    # while removing the exact supplied key, including on failed conversions.
    foreach ($name in @('edition-conversion.log','edition-conversion.stdout','edition-conversion.stderr')) {
        $path = Join-Path $Directory $name
        if (Test-Path -LiteralPath $path) {
            $contents = [System.IO.File]::ReadAllText($path)
            $redacted = [regex]::Replace($contents, [regex]::Escape($ProductKey), '[REDACTED]', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
            [System.IO.File]::WriteAllText($path, $redacted, (New-Object System.Text.UTF8Encoding($false)))
        }
    }
}
$current = (Get-WindowsEdition -Online).Edition
$targets = @(& "$env:SystemRoot\System32\dism.exe" /English /Online /Get-TargetEditions)
if ($LASTEXITCODE -ne 0) { throw 'Cannot query supported edition conversions' }
$supported = @($targets | ForEach-Object { if ($_ -match '^\s*Target Edition\s*:\s*(\S+)') { $Matches[1] } })
$report = @{current_edition=$current; requested_edition=$TargetEdition; supported_target_editions=$supported; executed=$false}
if (-not $Execute) { $report | ConvertTo-Json -Depth 4; exit 0 }
if (-not $AcceptEula) { throw 'Edition conversion requires explicit -AcceptEula' }
if ($current -eq $TargetEdition) { Write-Output 'Requested non-evaluation edition is already installed.'; exit 0 }
if ($current -notmatch 'Eval$') { throw 'This helper converts evaluation sources only; current edition is already non-evaluation' }
if ($TargetEdition -notin $supported) { throw 'Requested edition is not in DISM Get-TargetEditions output; use appropriate installation media' }
if ((Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4) { throw 'Microsoft does not support evaluation conversion on a domain controller' }
$pending = @(Get-MoxpackPendingReboot)
if ($pending.Count -ne 0) { throw ('Edition conversion requires a settled reboot before servicing: ' + ($pending -join '; ')) }
if (-not $ProductKeyFile) { throw 'Supply a private file containing the appropriate product key' }
$private = Join-Path $MoxpackRoot 'private'
New-Item -ItemType Directory $private -Force | Out-Null
& icacls.exe $private /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Cannot protect conversion logs' }
# Microsoft documents exporting the target edition terms before Set-Edition.
# Fail before any product-key mutation if the image cannot provide those terms.
$eulaPath = Join-Path $private 'target-edition-license.rtf'
$eulaArguments = @('/English','/Online',('/Set-Edition:' + $TargetEdition),('/GetEula:"' + $eulaPath + '"'),('/LogPath:"' + $private + '\edition-eula.log"'))
$eulaProcess = Start-Process -FilePath "$env:SystemRoot\System32\dism.exe" -ArgumentList $eulaArguments -Wait -PassThru -RedirectStandardOutput (Join-Path $private 'edition-eula.stdout') -RedirectStandardError (Join-Path $private 'edition-eula.stderr')
$report.get_eula_exit_code = $eulaProcess.ExitCode
if ($eulaProcess.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $eulaPath) -or (Get-Item -LiteralPath $eulaPath).Length -eq 0) {
    Write-MoxpackJson $report (Join-Path $MoxpackRoot 'edition-conversion.json')
    throw ('Cannot export target edition license terms; no key conversion attempted. DISM exit code ' + $eulaProcess.ExitCode + '; inspect private edition-eula logs')
}
$report.target_eula_sha256 = (Get-FileHash -LiteralPath $eulaPath -Algorithm SHA256).Hash.ToLowerInvariant()
$key = (Get-Content -LiteralPath $ProductKeyFile -Raw).Trim()
if ($key -notmatch '^[A-Za-z0-9]{5}(-[A-Za-z0-9]{5}){4}$') { throw 'Product key file has an invalid format' }
try {
    $arguments = @('/English','/Online',('/Set-Edition:' + $TargetEdition),('/ProductKey:' + $key),'/AcceptEula','/NoRestart',('/LogPath:"' + $private + '\edition-conversion.log"'))
    $process = Start-Process -FilePath "$env:SystemRoot\System32\dism.exe" -ArgumentList $arguments -Wait -PassThru -RedirectStandardOutput (Join-Path $private 'edition-conversion.stdout') -RedirectStandardError (Join-Path $private 'edition-conversion.stderr')
    if ($process.ExitCode -notin @(0,3010)) { throw ('Supported DISM conversion failed with exit code ' + $process.ExitCode + '; inspect the private guest logs') }
    $report.executed = $true
    $report.exit_code = $process.ExitCode
    $report.completed_at = [DateTime]::UtcNow.ToString('o')
    Write-MoxpackJson $report (Join-Path $MoxpackRoot 'edition-conversion.json')
    Write-Output 'Edition conversion completed; reboot and verify the non-evaluation edition before patching/sealing.'
} finally {
    try { Protect-MoxpackConversionLogs -Directory $private -ProductKey $key } finally {
        $key = $null
        Remove-Item -LiteralPath $ProductKeyFile -Force -ErrorAction SilentlyContinue
    }
}
exit 3010
