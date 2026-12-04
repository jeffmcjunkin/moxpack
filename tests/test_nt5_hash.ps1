param(
    [string]$ScriptPath = (Join-Path $PSScriptRoot '../windows/legacy2003/HashFile.js'),
    [string]$NativeFixture = '',
    [string]$GuestTestPath = (Join-Path $PSScriptRoot 'test_nt5_guest.vbs')
)
$ErrorActionPreference = 'Stop'
$ScriptPath = (Resolve-Path -LiteralPath $ScriptPath).Path
$base = if ($NativeFixture) { (Resolve-Path -LiteralPath $NativeFixture).Path } else { [IO.Path]::GetTempPath() }
$fixtureName = 'hash-fixture-' + [guid]::NewGuid().ToString('N')
$fixture = Join-Path $base $fixtureName
New-Item -ItemType Directory -Path $fixture | Out-Null
try {
    $checks = 0
    $rows = @()
    foreach ($length in @(0, 1, 55, 56, 63, 64, 65, 255, 256, 257, 1048575, 1048576, 1048577)) {
        $bytes = New-Object byte[] $length
        for ($i = 0; $i -lt $length; $i++) { $bytes[$i] = [byte]($i % 256) }
        $name = 'bytes with spaces~' + $length + '.bin'
        $path = Join-Path $fixture $name
        [IO.File]::WriteAllBytes($path, $bytes)
        $expected = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
        $actual = & cscript.exe //E:JScript //B //NoLogo $ScriptPath $path
        if ($LASTEXITCODE -ne 0 -or $actual -is [array] -or $actual -cne $expected) {
            throw ('Native NT5 binary SHA-256 failed for length ' + $length)
        }
        $rows += @{path=($fixtureName + '\' + $name); bytes=$length; sha256=$expected}
        $checks++
    }
    Write-Output ('NT5 native binary hash checks passed: ' + $checks)
    if ($NativeFixture) {
        $NativeFixture = (Resolve-Path -LiteralPath $NativeFixture).Path
        $GuestTestPath = (Resolve-Path -LiteralPath $GuestTestPath).Path
        $tool = Join-Path $NativeFixture 'tools/7za.exe'
        $pin = 'dd3757f31c97e33776f2590317d4fb12f2da075db3dbb1e3f94d0f2a01d84ffa'
        $header = "[build]`r`nhash_tool_path=tools\7za.exe`r`nhash_tool_sha256=$pin`r`nhash_tool_bytes=1328640`r`nfile_count=$($rows.Count)`r`n"
        $ini = $header
        for ($i=0; $i -lt $rows.Count; $i++) {
            $row=$rows[$i]
            $ini += "[file$i]`r`npath=$($row.path)`r`nbytes=$($row.bytes)`r`nsha256=$($row.sha256)`r`n"
        }
        $manifest = Join-Path $NativeFixture 'hash-fixtures.ini'
        [IO.File]::WriteAllText($manifest,$ini,[Text.Encoding]::ASCII)
        function Invoke-GuestTest([string]$Mode,[int]$ExpectedExit) {
            $stdout=Join-Path $fixture 'stdout.txt'; $stderr=Join-Path $fixture 'stderr.txt'
            $arguments='//B //NoLogo "' + $GuestTestPath + '" "' + $NativeFixture + '" ' + $Mode
            $process=Start-Process (Join-Path $env:WINDIR 'System32/cscript.exe') -ArgumentList $arguments -Wait -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
            $outText=[IO.File]::ReadAllText($stdout); $errText=[IO.File]::ReadAllText($stderr)
            if ($process.ExitCode -ne $ExpectedExit) { throw "Native wrapper $Mode exit $($process.ExitCode): $errText $outText" }
            return @{stdout=$outText;stderr=$errText}
        }
        $pass=Invoke-GuestTest 'verify-fixture' 0
        $receipt=$pass.stdout | ConvertFrom-Json
        if ($receipt.passed -ne $true -or $receipt.file_count -ne $rows.Count) { throw 'Native full file proof is incomplete' }
        if (-not [Environment]::Is64BitProcess) { throw 'Kernel reference hash must be measured by a 64-bit process' }
        $kernel=(Get-FileHash -LiteralPath (Join-Path $env:WINDIR 'System32/ntoskrnl.exe') -Algorithm SHA256).Hash.ToLowerInvariant()
        $actual=(Invoke-GuestTest 'kernel-hash' 0).stdout.Trim()
        if ($actual -cne $kernel) { throw 'Native kernel hash was redirected or differs' }
        [IO.File]::WriteAllText($manifest,$ini.Replace($pin,('0'*64)),[Text.Encoding]::ASCII)
        $failure=Invoke-GuestTest 'verify-fixture' 1
        if ($failure.stderr -notmatch 'Native hash tool SHA-256 differs') { throw 'Bad native tool pin did not fail explicitly' }
        [IO.File]::WriteAllText($manifest,$ini,[Text.Encoding]::ASCII)
        $backup=$tool+'.test-backup'
        Move-Item -LiteralPath $tool -Destination $backup
        try {
            $failure=Invoke-GuestTest 'verify-fixture' 1
            if ($failure.stderr -notmatch 'Pinned native hash tool is missing') { throw 'Missing native tool did not fail explicitly' }
            $corrupt=[IO.File]::ReadAllBytes($backup); $corrupt[$corrupt.Length-1]=$corrupt[$corrupt.Length-1] -bxor 1
            [IO.File]::WriteAllBytes($tool,$corrupt)
            $failure=Invoke-GuestTest 'verify-fixture' 1
            if ($failure.stderr -notmatch 'Native hash tool SHA-256 differs') { throw 'Corrupted native tool was accepted' }
        } finally {
            if (Test-Path -LiteralPath $tool) { Remove-Item -LiteralPath $tool }
            Move-Item -LiteralPath $backup -Destination $tool
        }
        Write-Output 'NT5 pinned native wrapper checks passed: binary bytes, empty files, spaces, kernel, missing/corrupt pins'
    }
} finally {
    Remove-Item -LiteralPath $fixture -Recurse -Force
}
