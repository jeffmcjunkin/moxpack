param([Parameter(Mandatory=$true)][string]$NativeFixture)
$ErrorActionPreference = 'Stop'
$test = (Resolve-Path (Join-Path $PSScriptRoot 'test_nt5_guest.vbs')).Path
$NativeFixture = (Resolve-Path -LiteralPath $NativeFixture).Path
$temporary = Join-Path ([IO.Path]::GetTempPath()) ('nt5-driver-health-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temporary | Out-Null
try {
    foreach ($name in @('Bootstrap.vbs','WindowsUpdate.vbs','PreLogon.vbs','HashFile.js')) {
        Copy-Item -LiteralPath (Join-Path $NativeFixture $name) -Destination (Join-Path $temporary $name)
    }
    New-Item -ItemType Directory -Path (Join-Path $temporary 'tools') | Out-Null
    Copy-Item -LiteralPath (Join-Path $NativeFixture 'tools/7za.exe') -Destination (Join-Path $temporary 'tools/7za.exe')
    foreach ($directory in @('private','drivers/vioserial','driver-health/INF','driver-health/System32/drivers')) {
        New-Item -ItemType Directory -Path (Join-Path $temporary $directory) -Force | Out-Null
    }
    foreach ($mode in @('healthy','wmi-true','error','version','wmi-unknown','missing','inf-path','inf-bytes','sys-bytes','source-bytes')) {
        $pins = "[build]`r`nfile_count=2`r`n"
        $index = 0
        foreach ($name in @('vioser.inf','vioser.sys')) {
            $source = Join-Path $temporary ('drivers/vioserial/' + $name)
            [IO.File]::WriteAllText($source, ('Independent fixture bytes: ' + $name), [Text.Encoding]::ASCII)
            $installed = if ($name -eq 'vioser.inf') { 'driver-health/INF/oem0.inf' } else { 'driver-health/System32/drivers/vioser.sys' }
            Copy-Item -LiteralPath $source -Destination (Join-Path $temporary $installed) -Force
            $hash = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant()
            $length = (Get-Item -LiteralPath $source).Length
            $pins += "[file$index]`r`npath=drivers\vioserial\$name`r`nsha256=$hash`r`nbytes=$length`r`n"
            $index++
        }
        [IO.File]::WriteAllText((Join-Path $temporary 'driver-health/fixture.ini'), $pins, [Text.Encoding]::ASCII)
        $stdout = Join-Path $temporary ($mode + '.stdout')
        $stderr = Join-Path $temporary ($mode + '.stderr')
        $arguments = '//B //NoLogo "' + $test + '" "' + $temporary + '" driver-health-' + $mode
        $process = Start-Process (Join-Path $env:WINDIR 'System32/cscript.exe') -ArgumentList $arguments -PassThru -Wait -RedirectStandardOutput $stdout -RedirectStandardError $stderr
        if ($mode -in @('healthy','wmi-true')) {
            if ($process.ExitCode -ne 0) { throw ('Healthy driver rejected: ' + [IO.File]::ReadAllText($stderr)) }
            $rows = @([IO.File]::ReadAllText($stdout) | ConvertFrom-Json)
            if ($rows.Count -ne 1 -or $rows[0].is_signed -ne ($mode -eq 'wmi-true') -or $rows[0].config_manager_error_code -ne 0) {
                throw 'Actual driver evidence is incomplete'
            }
            foreach ($field in @('installed_inf','installed_sys')) {
                $actual = $rows[0].$field
                if ($actual.sha256 -ne (Get-FileHash -LiteralPath $actual.path -Algorithm SHA256).Hash.ToLowerInvariant() -or
                    $actual.bytes -ne (Get-Item -LiteralPath $actual.path).Length) { throw 'Installed-file evidence differs' }
            }
        } elseif ($process.ExitCode -ne 1 -or [IO.File]::ReadAllText($stderr) -notmatch 'Moxpack NT5:') {
            throw ('Invalid driver state was not rejected: ' + $mode)
        }
    }
    Write-Output 'NT5 installed driver bytes, raw WMI observation and device-health checks passed'
} finally { Remove-Item -LiteralPath $temporary -Recurse -Force }
