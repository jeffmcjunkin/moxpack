param([Parameter(Mandatory=$true)][string]$NativeFixture)
$ErrorActionPreference = 'Stop'
$test = (Resolve-Path (Join-Path $PSScriptRoot 'test_nt5_guest.vbs')).Path
$NativeFixture = (Resolve-Path -LiteralPath $NativeFixture).Path
$temporary = Join-Path ([IO.Path]::GetTempPath()) ('nt5-driver-health-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temporary | Out-Null
try {
    foreach ($mode in @('healthy', 'error', 'version', 'unsigned', 'missing')) {
        $stdout = Join-Path $temporary ($mode + '.stdout')
        $stderr = Join-Path $temporary ($mode + '.stderr')
        $arguments = '//B //NoLogo "' + $test + '" "' + $NativeFixture + '" driver-health-' + $mode
        $process = Start-Process (Join-Path $env:WINDIR 'System32/cscript.exe') -ArgumentList $arguments -PassThru -Wait -RedirectStandardOutput $stdout -RedirectStandardError $stderr
        if ($mode -eq 'healthy') {
            if ($process.ExitCode -ne 0) { throw ('Healthy driver rejected: ' + [IO.File]::ReadAllText($stderr)) }
            $rows = @([IO.File]::ReadAllText($stdout) | ConvertFrom-Json)
            if ($rows.Count -ne 1 -or $rows[0].is_signed -ne $true -or $rows[0].config_manager_error_code -ne 0) {
                throw 'Actual driver evidence is incomplete'
            }
        } elseif ($process.ExitCode -ne 1 -or [IO.File]::ReadAllText($stderr) -notmatch 'Moxpack NT5:') {
            throw ('Invalid driver state was not rejected: ' + $mode)
        }
    }
    Write-Output 'NT5 signed driver/device-health checks passed'
} finally { Remove-Item -LiteralPath $temporary -Recurse -Force }
