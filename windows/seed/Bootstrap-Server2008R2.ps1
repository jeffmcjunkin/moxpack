# Stock Server 2008 R2 SP1 has PowerShell 2 and .NET 2. Keep this file PS2-safe.
# All installers come from the pinned seed. Uncertain installs are never replayed.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Get-MoxpackLegacySha256([string]$Path) {
    $algorithm = New-Object Security.Cryptography.SHA256Managed
    $stream = [IO.File]::OpenRead($Path)
    try { return ([BitConverter]::ToString($algorithm.ComputeHash($stream))).Replace('-', '').ToLowerInvariant() }
    finally { $stream.Close(); $algorithm.Clear() }
}

function Resolve-MoxpackLegacyPayload([string]$Root, [string]$Relative) {
    if (-not $Relative -or [IO.Path]::IsPathRooted($Relative) -or $Relative -match '[:*?"<>|\x00-\x1f]' -or
        @($Relative.Split([char[]]'\/') | Where-Object { -not $_ -or $_ -eq '.' -or $_ -eq '..' -or $_ -match '[. ]$' -or $_ -match '^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)' }).Count) {
        throw 'Invalid legacy bootstrap payload path'
    }
    $separator = [IO.Path]::DirectorySeparatorChar
    $boundary = [IO.Path]::GetFullPath($Root).TrimEnd($separator) + $separator
    $resolved = [IO.Path]::GetFullPath((Join-Path $boundary $Relative.Replace('\', $separator).Replace('/', $separator)))
    if (-not $resolved.StartsWith($boundary, [StringComparison]::OrdinalIgnoreCase)) { throw 'Legacy bootstrap payload escapes its seed' }
    $current = $resolved
    while ($current -and $current.Length -ge $boundary.TrimEnd($separator).Length) {
        $item = Get-Item -LiteralPath $current -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Legacy bootstrap payload traverses a reparse point' }
        $current = [IO.Path]::GetDirectoryName($current)
    }
    if (-not (Test-Path -LiteralPath $resolved -PathType Leaf)) { throw 'Legacy bootstrap payload is not a file' }
    return $resolved
}

function Read-MoxpackLegacyBootstrapManifest([string]$Path, [string]$SeedRoot) {
    $reader = New-Object Xml.XmlTextReader $Path
    $reader.ProhibitDtd = $true
    $reader.XmlResolver = $null
    $document = New-Object Xml.XmlDocument
    $document.XmlResolver = $null
    try { $document.Load($reader) } finally { $reader.Close() }
    $root = $document.DocumentElement
    if ($root.Name -ne 'moxpackLegacyBootstrap' -or $root.schema_version -ne '1' -or $root.profile_id -ne 'server2008r2') { throw 'Invalid legacy bootstrap manifest identity' }
    $seen = @{}
    $packages = @()
    foreach ($node in @($root.ChildNodes)) {
        if ($node.NodeType -eq [Xml.XmlNodeType]::Comment) { continue }
        if ($node.Name -ne 'package' -or $node.HasChildNodes) { throw 'Unexpected legacy bootstrap manifest content' }
        if ([string]$node.id -notmatch '^(KB[0-9]+|dotnet48|wmf51)$' -or $seen.ContainsKey([string]$node.id)) { throw 'Invalid or duplicate legacy bootstrap package ID' }
        if ([string]$node.sha256 -notmatch '^[a-fA-F0-9]{64}$' -or [string]$node.reboot_after -notmatch '^(true|false)$') { throw 'Invalid legacy bootstrap package hash or reboot policy' }
        $kind = [string]$node.kind
        if ($kind -ne 'msu' -and $kind -ne 'exe') { throw 'Unsupported legacy bootstrap installer type' }
        if (($kind -eq 'exe') -ne ([string]$node.id -eq 'dotnet48')) { throw 'Only the .NET bootstrap package may be an executable installer' }
        $source = Resolve-MoxpackLegacyPayload $SeedRoot ([string]$node.path)
        # Aliases may end in .bin; install a verified copy with its proper suffix.
        if ((Get-MoxpackLegacySha256 $source) -ne ([string]$node.sha256).ToLowerInvariant()) { throw ('Legacy bootstrap payload hash differs: ' + $node.id) }
        $seen[[string]$node.id] = $true
        $packages += @{id=[string]$node.id; path=$source; sha256=([string]$node.sha256).ToLowerInvariant(); kind=$kind; reboot_after=([string]$node.reboot_after -eq 'true')}
    }
    if (-not $seen.ContainsKey('dotnet48') -or -not $seen.ContainsKey('wmf51') -or $packages[-1].id -ne 'wmf51' -or -not $packages[-1].reboot_after) { throw 'Legacy bootstrap must include .NET 4.8 and finish with WMF 5.1 plus a reboot' }
    return $packages
}

function Save-MoxpackLegacyJournal($Journal, [string]$Path) {
    $temporary = $Path + '.tmp'
    $Journal | Export-Clixml -Path $temporary -Depth 20
    Move-Item -LiteralPath $temporary -Destination $Path -Force
}

function Assert-MoxpackLegacyResume($Journal, [string]$ManifestHash, [string]$ScriptHash, [string]$LocalScriptHash, [string]$Boot) {
    if ($Journal.schema_version -ne 1 -or $Journal.profile_id -ne 'server2008r2' -or $Journal.manifest_sha256 -ne $ManifestHash -or
        $Journal.script_sha256 -ne $ScriptHash -or $LocalScriptHash -ne $ScriptHash) { throw 'Legacy bootstrap inputs changed after journaling' }
    if ($Journal.status -ne 'reboot_pending') { throw ('Refusing to replay a completed, failed or uncertain legacy bootstrap: ' + $Journal.status) }
    if (-not $Boot -or -not $Journal.reboot.boot_before -or $Journal.reboot.boot_before -eq $Boot) { throw 'Legacy bootstrap resumed without observing the required reboot' }
}

function Register-MoxpackLegacyBootstrapTask([string]$ScriptPath) {
    $service = New-Object -ComObject Schedule.Service
    $service.Connect()
    $folder = $service.GetFolder('\')
    if (@($folder.GetTasks(0) | Where-Object { $_.Name -eq 'Moxpack-LegacyBootstrap' }).Count) { throw 'Legacy bootstrap task already exists before initial registration' }
    $task = $service.NewTask(0)
    $task.RegistrationInfo.Description = 'Moxpack Server 2008 R2 offline bootstrap'
    $task.Principal.UserId = 'SYSTEM'
    $task.Principal.LogonType = 5
    $task.Principal.RunLevel = 1
    $task.Settings.Enabled = $true
    $task.Settings.StartWhenAvailable = $true
    $task.Settings.ExecutionTimeLimit = 'PT4H'
    $task.Settings.DisallowStartIfOnBatteries = $false
    $task.Settings.StopIfGoingOnBatteries = $false
    $trigger = $task.Triggers.Create(8)
    $trigger.Delay = 'PT30S'
    $trigger.Enabled = $true
    $action = $task.Actions.Create(0)
    $action.Path = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $action.Arguments = '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $ScriptPath + '"'
    $folder.RegisterTaskDefinition('Moxpack-LegacyBootstrap', $task, 2, 'SYSTEM', $null, 5) | Out-Null
}

function Remove-MoxpackLegacyBootstrapTask([string]$ScriptPath) {
    $service = New-Object -ComObject Schedule.Service
    $service.Connect()
    $folder = $service.GetFolder('\')
    $tasks = @($folder.GetTasks(0) | Where-Object { $_.Name -eq 'Moxpack-LegacyBootstrap' })
    if ($tasks.Count -ne 1 -or $tasks[0].Definition.RegistrationInfo.Description -ne 'Moxpack Server 2008 R2 offline bootstrap' -or
        $tasks[0].Definition.Actions.Item(1).Arguments -ne ('-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $ScriptPath + '"')) { throw 'Legacy bootstrap task ownership differs' }
    $folder.DeleteTask('Moxpack-LegacyBootstrap', 0)
}

function Enable-MoxpackLegacyTls12 {
    foreach ($side in @('Client','Server')) {
        $path = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\' + $side
        New-Item -Path $path -Force | Out-Null
        New-ItemProperty -Path $path -Name Enabled -PropertyType DWord -Value 1 -Force | Out-Null
        New-ItemProperty -Path $path -Name DisabledByDefault -PropertyType DWord -Value 0 -Force | Out-Null
    }
    # KB3140245 enables this WinHTTP default-protocol setting on Windows 6.1.
    foreach ($path in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp', 'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp')) {
        New-Item -Path $path -Force | Out-Null
        New-ItemProperty -Path $path -Name DefaultSecureProtocols -PropertyType DWord -Value 2048 -Force | Out-Null
    }
}

$destination = 'C:\ProgramData\Moxpack\legacy-bootstrap'
$journalPath = Join-Path $destination 'journal.clixml'
$journal = $null
$transcribing = $false
try {
    $os = Get-WmiObject Win32_OperatingSystem
    if ([string]$os.Version -notmatch '^6\.1\.7601(?:\.|$)' -or [int]$os.ProductType -lt 2 -or [int]$os.ProductType -gt 3 -or [string]$os.OSArchitecture -notmatch '64') { throw 'Offline legacy bootstrap requires Server 2008 R2 SP1 x64' }
    New-Item -ItemType Directory -Path $destination -Force | Out-Null
    & icacls.exe (Split-Path -Parent $destination) /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Unable to restrict legacy bootstrap directory' }
    Start-Transcript -Path (Join-Path $destination 'bootstrap.log') -Append | Out-Null
    $transcribing = $true
    $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    Set-ItemProperty -Path $winlogon -Name AutoAdminLogon -Value '0'
    foreach ($property in @('DefaultPassword','AutoLogonCount','DefaultUserName','DefaultDomainName')) { Remove-ItemProperty -Path $winlogon -Name $property -ErrorAction SilentlyContinue }
    $media = @(Get-WmiObject Win32_LogicalDisk -Filter 'DriveType=5' | Where-Object { $_.VolumeName -eq 'MOXPACK' })
    if ($media.Count -ne 1) { throw 'Expected one MOXPACK seed CD for legacy bootstrap' }
    $seedRoot = $media[0].DeviceID + '\'
    $manifestPath = Join-Path $seedRoot 'legacy-bootstrap.xml'
    $packages = @(Read-MoxpackLegacyBootstrapManifest $manifestPath $seedRoot)
    $manifestHash = Get-MoxpackLegacySha256 $manifestPath
    $localScript = Join-Path $destination 'Bootstrap-Server2008R2.ps1'
    $seedScript = Join-Path $seedRoot 'Bootstrap-Server2008R2.ps1'
    $scriptHash = Get-MoxpackLegacySha256 $seedScript
    $boot = [string]$os.LastBootUpTime
    if (Test-Path -LiteralPath $journalPath) {
        $journal = Import-Clixml -Path $journalPath
        Assert-MoxpackLegacyResume $journal $manifestHash $scriptHash (Get-MoxpackLegacySha256 $localScript) $boot
        $journal.reboot.boot_after = $boot
        $journal.reboot.observed_at = [DateTime]::UtcNow.ToString('o')
        $journal.reboots += $journal.reboot
        $journal.reboot = $null
        $journal.status = 'ready'
        Save-MoxpackLegacyJournal $journal $journalPath
    } else {
        if (Test-Path -LiteralPath $localScript) { throw 'Legacy bootstrap has unjournaled local state' }
        Copy-Item -LiteralPath $seedScript -Destination $localScript
        Copy-Item -LiteralPath $manifestPath -Destination (Join-Path $destination 'manifest.xml')
        $journal = @{schema_version=1; profile_id='server2008r2'; manifest_sha256=$manifestHash; script_sha256=$scriptHash; status='ready'; packages=@(); reboots=@(); reboot=$null; started_at=[DateTime]::UtcNow.ToString('o')}
        Save-MoxpackLegacyJournal $journal $journalPath
        Register-MoxpackLegacyBootstrapTask $localScript
        Enable-MoxpackLegacyTls12
    }
    for ($index=0; $index -lt $packages.Count; $index++) {
        $package = $packages[$index]
        if ($index -lt $journal.packages.Count) {
            $completed = $journal.packages[$index]
            if ($completed.id -ne $package.id -or $completed.sha256 -ne $package.sha256 -or $completed.status -ne 'installed') { throw 'Legacy package journal does not match its manifest' }
            continue
        }
        $localPackage = Join-Path $destination ($package.id + '.' + $package.kind)
        Copy-Item -LiteralPath $package.path -Destination $localPackage
        if ((Get-MoxpackLegacySha256 $localPackage) -ne $package.sha256) { throw 'Copied legacy installer hash differs' }
        $receipt = @{id=$package.id; sha256=$package.sha256; kind=$package.kind; started_at=[DateTime]::UtcNow.ToString('o'); status='installing'}
        $journal.packages += $receipt
        $journal.status = 'installing'
        Save-MoxpackLegacyJournal $journal $journalPath
        if ($package.kind -eq 'msu') {
            $process = Start-Process -FilePath "$env:SystemRoot\System32\wusa.exe" -ArgumentList @(('"' + $localPackage + '"'), '/quiet', '/norestart') -PassThru -Wait
        } else {
            $process = Start-Process -FilePath $localPackage -ArgumentList @('/q','/norestart') -PassThru -Wait
        }
        $receipt.exit_code = $process.ExitCode
        if ($process.ExitCode -ne 0 -and $process.ExitCode -ne 3010 -and -not ($package.kind -eq 'msu' -and $process.ExitCode -eq 2359302)) { throw ('Legacy package installation failed: ' + $package.id + ' (' + $process.ExitCode + ')') }
        $receipt.status = 'installed'
        $receipt.completed_at = [DateTime]::UtcNow.ToString('o')
        $journal.status = 'ready'
        Save-MoxpackLegacyJournal $journal $journalPath
        Remove-Item -LiteralPath $localPackage -Force
        if ($package.reboot_after -or $process.ExitCode -eq 3010) {
            $journal.reboot = @{package_id=$package.id; boot_before=$boot; requested_at=[DateTime]::UtcNow.ToString('o')}
            $journal.status = 'reboot_pending'
            Save-MoxpackLegacyJournal $journal $journalPath
            & shutdown.exe /r /t 10 /f
            if ($LASTEXITCODE -ne 0) { throw 'Legacy bootstrap could not request a normal reboot' }
            exit 0
        }
    }
    $release = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -Name Release).Release
    if ([int]$release -lt 528040 -or $PSVersionTable.PSVersion -lt [version]'5.1') { throw 'Legacy bootstrap did not install .NET 4.8 and WMF 5.1' }
    $journal.status = 'handoff'
    $journal.dotnet_release = [int]$release
    $journal.powershell_version = $PSVersionTable.PSVersion.ToString()
    Save-MoxpackLegacyJournal $journal $journalPath
    Stop-Transcript | Out-Null
    $transcribing = $false
    $global:LASTEXITCODE = 0
    & (Join-Path $seedRoot 'Bootstrap.ps1')
    if ($LASTEXITCODE -ne 0) { throw ('Modern bootstrap failed after legacy prerequisites: ' + $LASTEXITCODE) }
    $result = Get-Content -LiteralPath 'C:\ProgramData\Moxpack\bootstrap-result.json' -Raw | ConvertFrom-Json
    if (-not $result.complete -or $result.profile_id -ne 'server2008r2') { throw 'Modern bootstrap did not produce a matching successful receipt' }
    Remove-MoxpackLegacyBootstrapTask $localScript
    $journal.status = 'complete'
    $journal.completed_at = [DateTime]::UtcNow.ToString('o')
    Save-MoxpackLegacyJournal $journal $journalPath
} catch {
    if ($journal) {
        $journal.status = 'failed'
        $journal.error = $_.Exception.Message
        $journal.failed_at = [DateTime]::UtcNow.ToString('o')
        Save-MoxpackLegacyJournal $journal $journalPath
    }
    throw
} finally {
    if ($transcribing) { Stop-Transcript | Out-Null }
}
