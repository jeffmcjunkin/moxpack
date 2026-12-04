param([Parameter(Mandatory=$true)][string]$NativeFixture)
$ErrorActionPreference = 'Stop'
$temporary = Join-Path ([IO.Path]::GetTempPath()) ('nt5-cd2-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temporary | Out-Null
$test = (Resolve-Path (Join-Path $PSScriptRoot 'test_nt5_guest.vbs')).Path
function Invoke-Archive([string]$Directory, [string]$Label, [bool]$ExpectedPass) {
    $stdout = Join-Path $temporary ($Label + '.stdout')
    $stderr = Join-Path $temporary ($Label + '.stderr')
    $arguments = '//NoLogo "' + $test + '" "' + $Directory + '" r2-extract'
    $process = Start-Process (Join-Path $env:WINDIR 'System32/cscript.exe') -ArgumentList $arguments -PassThru -Wait -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    if ($ExpectedPass) {
        $outputText = [IO.File]::ReadAllText($stdout)
        $errorText = [IO.File]::ReadAllText($stderr)
        if ($process.ExitCode -ne 0 -or $errorText.Length -ne 0) { throw ('CD2 extraction failed: ' + $errorText.Substring(0,[Math]::Min(4096,$errorText.Length))) }
        $proof = $outputText | ConvertFrom-Json
        if ($proof.member_count -ne 4 -or $proof.extraction_receipt_sha256 -notmatch '^[a-f0-9]{64}$') {
            $diagnostic = @{ label=$Label; exit_code=$process.ExitCode; stdout=$outputText.Substring(0,[Math]::Min(4096,$outputText.Length)); stderr=$errorText.Substring(0,[Math]::Min(4096,$errorText.Length)) } | ConvertTo-Json -Compress
            throw ('CD2 completion evidence is incomplete: ' + $diagnostic)
        }
    } elseif ($process.ExitCode -ne 1 -or [IO.File]::ReadAllText($stderr) -notmatch 'Moxpack NT5:') {
        throw ('Invalid CD2 state was not rejected: ' + $Label)
    }
}
try {
    foreach ($mode in @('healthy','mixed','unfinished','corrupt-archive','extra','traversal','wrong-size')) {
        $directory = Join-Path $temporary $mode
        python (Join-Path $PSScriptRoot 'nt5_archive_fixture.py') $directory $NativeFixture $mode
        if ($LASTEXITCODE -ne 0) { throw 'CD2 fixture creation failed' }
        Invoke-Archive $directory $mode ($mode -eq 'healthy')
        if ($mode -eq 'healthy') {
            if ((Get-Item -LiteralPath (Join-Path $directory 'private/r2-extract.stdout')).Length -ne 0) { throw 'Quiet extraction must exercise the empty output read' }
            $original = Join-Path $directory 'fixture-original'
            foreach ($file in Get-ChildItem -LiteralPath $original -File -Recurse) {
                $relative = $file.FullName.Substring($original.Length + 1)
                $installed = Join-Path (Join-Path $directory 'R2') $relative
                if ((Get-FileHash -LiteralPath $file.FullName).Hash -ne (Get-FileHash -LiteralPath $installed).Hash) { throw 'Original compressed member bytes changed' }
            }
            $receipt = Join-Path $directory 'r2-payload.json'
            $before = (Get-FileHash -LiteralPath $receipt).Hash
            Invoke-Archive $directory 'repeat-completed' $true
            if ((Get-FileHash -LiteralPath $receipt).Hash -ne $before) { throw 'Completed extraction was replayed' }
            [IO.File]::AppendAllText((Join-Path $directory 'R2/CMPNENTS/R2/ADFS.CA_'), 'changed')
            Invoke-Archive $directory 'changed-completed' $false
            if ((Get-FileHash -LiteralPath $receipt).Hash -ne $before) { throw 'Changed extraction was silently repaired' }
        } elseif ($mode -in @('extra','traversal','wrong-size')) {
            if (Test-Path (Join-Path $directory 'R2.extracting')) { throw 'Unsafe archive reached extraction' }
            if (Test-Path (Join-Path $directory 'escape.txt')) { throw 'Archive escaped its destination' }
        }
    }
    Write-Output 'NT5 CD2 archive bytes, bounded extraction and no-replay checks passed'
} finally { Remove-Item -LiteralPath $temporary -Recurse -Force }
