param([string]$ScriptPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'scripts/windows/Restore-SeedPaths.ps1'))
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Join-Path ([IO.Path]::GetTempPath()) ('moxpack-seed-test-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
$longName = 'Microsoft.Example_' + ('resource' * 8) + '.msix'
$script:cases = 0
function New-Fixture([string]$Name) {
    $path = Join-Path $root $Name
    $seed = Join-Path $path 'seed'
    $target = Join-Path $path 'patches'
    New-Item -ItemType Directory -Path (Join-Path $seed 'payload'), $target -Force | Out-Null
    $entries = @()
    foreach ($i in 0,1) {
        $alias = 'payload/p{0:D6}.bin' -f $i
        $file = Join-Path $seed $alias
        [IO.File]::WriteAllText($file, ('signed-content-fixture-' + $i))
        $relative = if ($i -eq 0) { 'apps/' + $longName } else { 'apps/AppxMetadata/Stub/' + $longName }
        $entries += [pscustomobject]@{alias=$alias;path=$relative;bytes=(Get-Item $file).Length;sha256=(Get-FileHash $file -Algorithm SHA256).Hash.ToLowerInvariant()}
    }
    return @{seed=$seed; target=$target; map=@{schema_version=1;files=$entries}}
}
function Save-Map($Fixture) {
    $Fixture.map | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $Fixture.seed 'payload-map.json') -Encoding UTF8
}
try {
    $fixture = New-Fixture 'valid'
    Save-Map $fixture
    $result = & $ScriptPath -SeedRoot $fixture.seed -DestinationRoot $fixture.target
    if (-not $result.passed -or $result.restored_files -ne 2 -or $result.mapped_files -ne 2) { throw 'Exact-path reconstruction did not complete' }
    foreach ($entry in $fixture.map.files) {
        $target = Join-Path $fixture.target $entry.path
        if (-not (Test-Path -LiteralPath $target) -or (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -ne $entry.sha256) { throw 'Sparse sidecar path or bytes changed' }
    }
    $result = & $ScriptPath -SeedRoot $fixture.seed -DestinationRoot $fixture.target
    if ($result.restored_files -ne 0) { throw 'Verified existing content was recopied' }
    $script:cases++

    foreach ($change in @('traversal','absolute','backslash','alternate_stream','empty_component','trailing_dot','reserved_name','bad_alias','case_collision','alias_collision','file_directory_collision','parent_file','wrong_size','bool_size','bad_digest','corrupt_payload','different_destination')) {
        $fixture = New-Fixture $change
        # Mutate the second entry so failure proves the first was not copied.
        $entry = $fixture.map.files[1]
        switch ($change) {
            'traversal' { $entry.path='../outside.msix' }
            'absolute' { $entry.path='/outside.msix' }
            'backslash' { $entry.path='apps\outside.msix' }
            'alternate_stream' { $entry.path='apps/file:stream' }
            'empty_component' { $entry.path='apps//file.msix' }
            'trailing_dot' { $entry.path='apps/file.' }
            'reserved_name' { $entry.path='apps/CON.msix' }
            'bad_alias' { $entry.alias='payload/../outside.bin' }
            'case_collision' { $entry.path=$fixture.map.files[0].path.ToUpperInvariant() }
            'alias_collision' { $entry.alias=$fixture.map.files[0].alias }
            'file_directory_collision' { $entry.path=$fixture.map.files[0].path + '/child.msix' }
            'parent_file' {
                $entry.path='existing-file/child.msix'
                [IO.File]::WriteAllText((Join-Path $fixture.target 'existing-file'), 'unrelated parent content')
            }
            'wrong_size' { $entry.bytes++ }
            'bool_size' { $entry.bytes=$true }
            'bad_digest' { $entry.sha256='not-a-digest' }
            'corrupt_payload' { [IO.File]::WriteAllText((Join-Path $fixture.seed $entry.alias), 'corrupt') }
            'different_destination' {
                $existing = Join-Path $fixture.target $entry.path
                New-Item -ItemType Directory -Path (Split-Path -Parent $existing) -Force | Out-Null
                [IO.File]::WriteAllText($existing, 'unrelated content')
            }
        }
        Save-Map $fixture
        $rejected = $false
        try { & $ScriptPath -SeedRoot $fixture.seed -DestinationRoot $fixture.target | Out-Null } catch { $rejected=$true }
        if (-not $rejected -or (Test-Path -LiteralPath (Join-Path $fixture.target $fixture.map.files[0].path))) { throw ('Unsafe map was not rejected before mutation: ' + $change) }
        if ($change -eq 'different_destination' -and [IO.File]::ReadAllText($existing) -ne 'unrelated content') { throw 'Existing content was overwritten' }
        $script:cases++
    }
    $fixture = New-Fixture 'empty'
    $fixture.map.files = @()
    Save-Map $fixture
    $result = & $ScriptPath -SeedRoot $fixture.seed -DestinationRoot $fixture.target
    if (-not $result.passed -or $result.mapped_files -ne 0) { throw 'Empty payload map must pass' }
    $script:cases++
    Write-Output ('Passed {0} seed transport cases: exact long names, nested sparse sidecars, idempotence, and fail-before-copy validation.' -f $script:cases)
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force
}
