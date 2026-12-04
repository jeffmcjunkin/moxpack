# The short FirstLogon RunOnce command calls this from the seed CD.
# Log before media discovery so early failures survive the console closing.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$result = 1
$logPath = Join-Path $env:SystemRoot 'Temp\Moxpack-bootstrap-launch.log'
function Write-LauncherLog([string]$Message) {
    $line = [DateTime]::UtcNow.ToString('o') + ' ' + $Message
    Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8
    Write-Output $line
}
try {
    Write-LauncherLog 'Bootstrap launcher started'
    $deadline = (Get-Date).AddMinutes(2)
    $seed = $null
    do {
        $disks = if ($PSVersionTable.PSVersion.Major -lt 3) { Get-WmiObject Win32_LogicalDisk -Filter 'DriveType=5' } else { Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=5' }
        $media = @($disks | Where-Object { $_.VolumeName -eq 'MOXPACK' })
        if ($media.Count -gt 1) { throw 'Multiple MOXPACK CDs found; refusing ambiguous bootstrap' }
        if ($media.Count -eq 1) {
            $candidate = $media[0].DeviceID + '\'
            if (Test-Path -LiteralPath (Join-Path $candidate 'Bootstrap.ps1')) { $seed = $candidate; break }
        }
        Write-LauncherLog 'Waiting for the MOXPACK CD and Bootstrap.ps1'
        Start-Sleep -Seconds 2
    } while ((Get-Date) -lt $deadline)
    if (-not $seed) { throw 'MOXPACK CD with Bootstrap.ps1 was not available within two minutes' }
    $scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
    $launcherRoot = [IO.Path]::GetFullPath((Split-Path -Parent $scriptRoot)).TrimEnd('\')
    if ($launcherRoot -ne $seed.TrimEnd('\')) { throw 'Launcher did not originate on the unique MOXPACK CD' }
    Write-LauncherLog ('Verified bootstrap media: ' + $seed)
    $global:LASTEXITCODE = 0
    $os = if ($PSVersionTable.PSVersion.Major -lt 3) { Get-WmiObject Win32_OperatingSystem } else { Get-CimInstance Win32_OperatingSystem }
    if ([string]$os.Version -match '^6\.1\.' -and [int]$os.ProductType -ge 2 -and [int]$os.ProductType -le 3) {
        & (Join-Path $seed 'Bootstrap-Server2008R2.ps1')
    } else {
        & (Join-Path $seed 'Bootstrap.ps1')
    }
    $result = $LASTEXITCODE
    Write-LauncherLog ('Bootstrap exited with code ' + $result)
} catch {
    Write-LauncherLog ('Bootstrap failed: ' + $_.Exception.Message)
    Write-Error -Message $_.Exception.Message -ErrorAction Continue
}
exit $result
