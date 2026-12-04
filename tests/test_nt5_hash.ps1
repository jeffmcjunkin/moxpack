param(
    [string]$ScriptPath = (Join-Path $PSScriptRoot '../windows/legacy2003/HashFile.js')
)
$ErrorActionPreference = 'Stop'
$ScriptPath = (Resolve-Path -LiteralPath $ScriptPath).Path
$fixture = Join-Path ([IO.Path]::GetTempPath()) ('moxpack-nt5-hash-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $fixture | Out-Null
try {
    $checks = 0
    foreach ($length in @(0, 1, 55, 56, 63, 64, 65, 255, 256, 257, 1048575, 1048576, 1048577)) {
        $bytes = New-Object byte[] $length
        for ($i = 0; $i -lt $length; $i++) { $bytes[$i] = [byte]($i % 256) }
        $path = Join-Path $fixture ('bytes-' + $length + '.bin')
        [IO.File]::WriteAllBytes($path, $bytes)
        $expected = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
        $actual = & cscript.exe //E:JScript //B //NoLogo $ScriptPath $path
        if ($LASTEXITCODE -ne 0 -or $actual -is [array] -or $actual -cne $expected) {
            throw ('Native NT5 binary SHA-256 failed for length ' + $length)
        }
        $checks++
    }
    Write-Output ('NT5 native binary hash checks passed: ' + $checks)
} finally {
    Remove-Item -LiteralPath $fixture -Recurse -Force
}
