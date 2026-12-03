# Restore exact package names that cannot survive Windows' Joliet CD view.
# The transport aliases are opaque; signed package contents remain unchanged.
param(
    [Parameter(Mandatory=$true)][string]$SeedRoot,
    [Parameter(Mandatory=$true)][string]$DestinationRoot
)
$ErrorActionPreference = 'Stop'
$separator = [IO.Path]::DirectorySeparatorChar
$sourceRoot = [IO.Path]::GetFullPath($SeedRoot).TrimEnd($separator) + $separator
$targetRoot = [IO.Path]::GetFullPath($DestinationRoot).TrimEnd($separator) + $separator
$mapPath = Join-Path $sourceRoot 'payload-map.json'
$map = Get-Content -LiteralPath $mapPath -Raw | ConvertFrom-Json
if ($map.schema_version -ne 1 -or $null -eq $map.files) { throw 'Unsupported or incomplete seed payload map' }

function Assert-MoxpackPlainPath([string]$Path, [string]$Root) {
    if (-not $Path.StartsWith($Root, [StringComparison]::OrdinalIgnoreCase)) { throw 'Seed payload path escapes its root' }
    $current = $Path
    while ($current -and $current.Length -ge $Root.TrimEnd($separator).Length) {
        if (Test-Path -LiteralPath $current) {
            $item = Get-Item -LiteralPath $current -Force
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Seed payload paths cannot traverse a reparse point' }
            if ($current -ne $Path -and -not $item.PSIsContainer) { throw 'Seed payload parent path is an existing file' }
        }
        $current = [IO.Path]::GetDirectoryName($current)
    }
}

function Test-MoxpackPayload([string]$Path, $Entry) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    $item = Get-Item -LiteralPath $Path -Force
    return ($item.Length -eq $Entry.bytes -and (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -eq $Entry.sha256)
}

$seen = @{}
$aliases = @{}
$plan = @()
# Validate the whole map before copying anything. In particular, a valid first
# entry must not hide an invalid later entry or overwrite unrelated content.
foreach ($entry in @($map.files)) {
    if ([string]$entry.alias -cnotmatch '^payload/p[0-9]{6}\.bin$') { throw 'Invalid short seed payload alias' }
    $relative = [string]$entry.path
    $parts = $relative.Split('/')
    if (-not $relative -or [IO.Path]::IsPathRooted($relative) -or $relative -match '[\\:*?"<>|\x00-\x1f]' -or
        @($parts | Where-Object { -not $_ -or $_ -in @('.','..') -or $_ -match '[. ]$' -or $_ -match '^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)' }).Count) {
        throw 'Invalid original seed payload path'
    }
    if ($entry.sha256 -notmatch '^[a-fA-F0-9]{64}$' -or $entry.bytes -isnot [ValueType] -or
        $entry.bytes -is [bool] -or [decimal]$entry.bytes -lt 0 -or [decimal]$entry.bytes -ne [Math]::Truncate([decimal]$entry.bytes)) { throw 'Invalid seed payload size or digest' }
    if ($seen.ContainsKey($relative) -or $aliases.ContainsKey([string]$entry.alias)) { throw 'Duplicate seed payload destination or alias' }
    foreach ($previous in @($seen.Keys)) {
        if ($relative.StartsWith(($previous + '/'), [StringComparison]::OrdinalIgnoreCase) -or $previous.StartsWith(($relative + '/'), [StringComparison]::OrdinalIgnoreCase)) { throw 'Seed payload file and directory paths collide' }
    }
    $seen[$relative] = $true
    $aliases[[string]$entry.alias] = $true
    $source = [IO.Path]::GetFullPath((Join-Path $sourceRoot ([string]$entry.alias).Replace('/', $separator)))
    $target = [IO.Path]::GetFullPath((Join-Path $targetRoot $relative.Replace('/', $separator)))
    Assert-MoxpackPlainPath $source $sourceRoot
    Assert-MoxpackPlainPath $target $targetRoot
    if (-not (Test-MoxpackPayload $source $entry)) { throw ('Seed payload size or SHA256 mismatch: ' + $relative) }
    $exists = Test-Path -LiteralPath $target
    if ($exists -and -not (Test-MoxpackPayload $target $entry)) { throw ('Refusing to overwrite different seed payload content: ' + $relative) }
    $plan += @{source=$source; target=$target; entry=$entry; exists=$exists}
}
$restored = 0
foreach ($item in $plan) {
    if ($item.exists) { continue }
    $parent = Split-Path -Parent $item.target
    New-Item -ItemType Directory -Path $parent -Force | Out-Null
    Assert-MoxpackPlainPath $item.target $targetRoot
    $temporary = Join-Path $parent ('.moxpack-' + [Guid]::NewGuid().ToString('N') + '.tmp')
    try {
        Copy-Item -LiteralPath $item.source -Destination $temporary
        if (-not (Test-MoxpackPayload $temporary $item.entry)) { throw ('Copied seed payload failed verification: ' + $item.entry.path) }
        # File.Move fails if the destination appeared after validation; it never
        # silently replaces an existing file, even when a process races us.
        [IO.File]::Move($temporary, $item.target)
        $restored++
    } finally {
        if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Force }
    }
}
@{
    schema_version=1; passed=$true; mapped_files=$plan.Count; restored_files=$restored;
    map_sha256=(Get-FileHash -LiteralPath $mapPath -Algorithm SHA256).Hash.ToLowerInvariant();
    completed_at=[DateTime]::UtcNow.ToString('o')
}
