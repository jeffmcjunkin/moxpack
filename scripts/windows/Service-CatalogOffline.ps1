#Requires -RunAsAdministrator
# A narrow Server 2016 servicing control path. QGA invokes these actions as
# SYSTEM; WinRM stays stopped across normal servicing reboots.
param(
    [Parameter(Mandatory=$true)][ValidateSet('Prepare','Install','Verify','Restore')][string]$Action,
    [Parameter(Mandatory=$true)][ValidateSet('preconversion','final')][string]$Stage,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')][string]$OperationId,
    [Parameter(Mandatory=$true)][string]$ManifestPath,
    [ValidateRange(1,300)][int]$ProfileUnloadTimeoutSeconds = 180
)
. (Join-Path $PSScriptRoot 'Common.ps1')
# QGA consumes one JSON result; service wait warnings must not corrupt stdout.
$WarningPreference = 'SilentlyContinue'

function Initialize-MoxpackServiceApi {
    if ('MoxpackCatalogServiceConfiguration' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class MoxpackCatalogServiceConfiguration {
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern IntPtr OpenSCManager(string machine, string database, uint access);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern IntPtr OpenService(IntPtr manager, string name, uint access);
    [DllImport("advapi32.dll", SetLastError=true)]
    [return: MarshalAs(UnmanagedType.Bool)] static extern bool CloseServiceHandle(IntPtr handle);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool QueryServiceConfig2(IntPtr service, uint level, IntPtr buffer, uint length, out uint needed);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool ChangeServiceConfig2(IntPtr service, uint level, IntPtr information);
    static bool Access(bool write, bool delayed) {
        IntPtr manager=IntPtr.Zero, service=IntPtr.Zero, buffer=IntPtr.Zero;
        try {
            manager=OpenSCManager(null,null,1);
            if(manager==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            service=OpenService(manager,"WinRM",write ? 2u : 1u);
            if(service==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            buffer=Marshal.AllocHGlobal(4); Marshal.WriteInt32(buffer,delayed ? 1 : 0);
            if(write) {
                if(!ChangeServiceConfig2(service,3,buffer)) throw new Win32Exception(Marshal.GetLastWin32Error());
            } else {
                uint needed;
                if(!QueryServiceConfig2(service,3,buffer,4,out needed)) throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            return Marshal.ReadInt32(buffer)!=0;
        } finally {
            if(buffer!=IntPtr.Zero) Marshal.FreeHGlobal(buffer);
            if(service!=IntPtr.Zero) CloseServiceHandle(service);
            if(manager!=IntPtr.Zero) CloseServiceHandle(manager);
        }
    }
    public static bool GetDelayedAutoStart() { return Access(false,false); }
    public static void SetDelayedAutoStart(bool delayed) { Access(true,delayed); }
}
'@ | Out-Null
}

function Get-MoxpackWinRmState {
    Initialize-MoxpackServiceApi
    $services = @(Get-CimInstance Win32_Service -Filter "Name='WinRM'")
    if ($services.Count -ne 1 -or $services[0].StartMode -notin @('Auto','Manual','Disabled') -or
        $services[0].State -notin @('Running','Stopped')) { throw 'WinRM service is missing or not in a settled state' }
    return @{start_mode=[string]$services[0].StartMode; delayed_auto_start=[MoxpackCatalogServiceConfiguration]::GetDelayedAutoStart(); running=($services[0].State -eq 'Running')}
}

function Assert-MoxpackServiceSnapshot($Snapshot) {
    if ($null -eq $Snapshot -or $Snapshot.start_mode -notin @('Auto','Manual','Disabled') -or
        $Snapshot.delayed_auto_start -isnot [bool] -or $Snapshot.running -isnot [bool]) {
        throw 'Invalid captured WinRM service configuration'
    }
}

function Test-MoxpackSameServiceState($Left, $Right) {
    return ($Left.start_mode -eq $Right.start_mode -and $Left.delayed_auto_start -eq $Right.delayed_auto_start -and $Left.running -eq $Right.running)
}

function Test-MoxpackOwnedProcess([int]$ProcessId, [string]$StartedTicks) {
    if ($ProcessId -le 0 -or $StartedTicks -notmatch '^\d+$') { return $false }
    $process = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    if (-not $process) { return $false }
    return ([string]$process.StartTime.ToUniversalTime().Ticks -eq $StartedTicks)
}

function Assert-MoxpackRestoreSafe($State) {
    if ($State.running_action -eq 'Install' -and (Test-MoxpackOwnedProcess $State.action_pid $State.action_started_ticks)) {
        throw 'The same-operation Install action is still running; WinRM must remain disabled'
    }
    if ($State.install_started -and -not $State.install_complete) {
        if (-not $State.install_process_id -or -not $State.install_process_started_ticks) {
            throw 'Installation outcome is ambiguous; cannot safely restore WinRM without process identity'
        }
        if (Test-MoxpackOwnedProcess $State.install_process_id $State.install_process_started_ticks) {
            throw 'The same-operation Catalog installer is still running; WinRM must remain disabled'
        }
    }
}

function Assert-MoxpackCatalogAction([string]$RequestedAction, $State) {
    switch ($RequestedAction) {
        'Install' {
            if (-not $State.prepare_complete -or $State.install_started -or $State.restored) {
                throw 'Install requires a prepared, never-started operation with WinRM still isolated'
            }
        }
        'Verify' {
            if (-not $State.prepare_complete -or -not $State.install_complete -or $State.install_exit_code -notin @(0,3010) -or $State.restored) {
                throw 'Verify requires a completed isolated installation'
            }
        }
        'Restore' { Assert-MoxpackRestoreSafe $State }
        default { throw 'Unknown existing-operation action' }
    }
}

function Assert-MoxpackOperationOwner($Pointer, $State, [string]$StatePath, [bool]$AllowInactive) {
    if ($null -eq $Pointer) {
        if ($AllowInactive -and ($State.restored -or -not $State.isolation_started)) { return }
        throw 'The active offline Catalog operation pointer is missing'
    }
    if ($Pointer.schema_version -ne 1 -or $Pointer.operation_id -cne $State.operation_id -or
        $Pointer.stage -cne $State.stage -or $Pointer.state_path -ne $StatePath) {
        throw 'A different offline Catalog operation owns the WinRM service state'
    }
}

function Restore-MoxpackWinRmState($Snapshot) {
    Assert-MoxpackServiceSnapshot $Snapshot
    Initialize-MoxpackServiceApi
    $startup = switch ($Snapshot.start_mode) { 'Auto' { 'Automatic' }; 'Manual' { 'Manual' }; 'Disabled' { 'Disabled' } }
    # Service Control Manager APIs preserve delayed-auto semantics, including
    # an inactive delayed-auto flag on a Manual/Disabled service. No registry edits.
    Set-Service -Name WinRM -StartupType $startup
    [MoxpackCatalogServiceConfiguration]::SetDelayedAutoStart($Snapshot.delayed_auto_start)
    if ($Snapshot.running) {
        if ($Snapshot.start_mode -eq 'Disabled') {
            # A running, disabled service is a valid captured SCM state.
            Set-Service -Name WinRM -StartupType Manual
            Start-Service -Name WinRM
            Set-Service -Name WinRM -StartupType Disabled
            [MoxpackCatalogServiceConfiguration]::SetDelayedAutoStart($Snapshot.delayed_auto_start)
        } else { Start-Service -Name WinRM }
        (Get-Service WinRM).WaitForStatus('Running',[TimeSpan]::FromSeconds(60))
    } else {
        Stop-Service -Name WinRM
        (Get-Service WinRM).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(60))
    }
    $actual = Get-MoxpackWinRmState
    if (-not (Test-MoxpackSameServiceState $actual $Snapshot)) { throw 'Restored WinRM configuration does not match the captured state' }
    return $actual
}

function Get-MoxpackAdministratorProfileState([string]$Sid) {
    $profiles = @(Get-CimInstance Win32_UserProfile -Filter ("SID='" + $Sid + "'"))
    if ($profiles.Count -ne 1 -or $profiles[0].Loaded -isnot [bool]) { throw 'Cannot identify the built-in Administrator profile state' }
    return @{sid=$Sid; loaded=[bool]$profiles[0].Loaded}
}

function Assert-MoxpackOfflineControl($State) {
    $service = Get-MoxpackWinRmState
    if ($service.start_mode -ne 'Disabled' -or $service.running) { throw 'WinRM is not disabled and stopped for isolated servicing' }
    $profile = Get-MoxpackAdministratorProfileState $State.administrator_sid
    if ($profile.loaded) { throw 'The built-in Administrator profile is still loaded' }
}

function Save-MoxpackOfflineState($State, [string]$Path) {
    $State.updated_at = [DateTime]::UtcNow.ToString('o')
    Write-MoxpackJson $State $Path
}

function Read-MoxpackOfflineState([string]$Path, [string]$Nonce, [string]$RequestedStage, [string]$Manifest) {
    $record = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    if ($record.schema_version -ne 1 -or $record.operation_id -cne $Nonce -or $record.stage -cne $RequestedStage -or
        $record.profile_id -cne 'server2016' -or $record.manifest_path -ne $Manifest) { throw 'Offline Catalog operation identity does not match the receipt' }
    Assert-MoxpackServiceSnapshot $record.original_winrm
    $result = @{}
    foreach ($property in $record.PSObject.Properties) { $result[$property.Name] = $property.Value }
    return $result
}

$operation = $OperationId.ToLowerInvariant()
$manifestFullPath = [IO.Path]::GetFullPath($ManifestPath)
if ($manifestFullPath.Contains('"')) { throw 'Invalid manifest path' }
if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18') { throw 'Offline Catalog actions require the local SYSTEM account' }
$private = Join-Path $MoxpackRoot 'private'
New-Item -ItemType Directory -Path $private -Force | Out-Null
& icacls.exe $private /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Cannot protect offline Catalog operation evidence' }
$statePath = Join-Path $private ('catalog-offline-' + $Stage + '-' + $operation + '.json')
$pointerPath = Join-Path $private 'catalog-offline-active.json'
$state = $null
$lock = $null
$actionExitCode = 0
try {
    # A global lock serializes actions across GUIDs. The durable pointer retains
    # ownership across servicing boots; neither mechanism touches user hives.
    $lock = [IO.File]::Open((Join-Path $private 'catalog-offline-active.lock'), [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    $pointer = $null
    if (Test-Path -LiteralPath $pointerPath) { $pointer = Get-Content -LiteralPath $pointerPath -Raw | ConvertFrom-Json }
    if ($Action -eq 'Prepare') {
        if ($pointer) { throw 'Another offline Catalog operation must be restored before Prepare' }
        if (Test-Path -LiteralPath $statePath) { throw 'This offline Catalog operation already exists; Prepare cannot be replayed' }
        $manifest = Read-MoxpackManifest $manifestFullPath
        if ($manifest.profile_id -ne 'server2016' -or (Get-MoxpackBuild).Split('.')[0] -ne '14393') { throw 'Isolated Catalog servicing is restricted to Server 2016' }
        $state = @{schema_version=1; operation_id=$operation; profile_id='server2016'; stage=$Stage; manifest_path=$manifestFullPath;
            manifest_sha256=(Get-FileHash -LiteralPath $manifestFullPath -Algorithm SHA256).Hash.ToLowerInvariant();
            original_winrm=(Get-MoxpackWinRmState); administrator_sid=((Get-MoxpackMachineSid) + '-500');
            isolation_started=$false; prepare_complete=$false; install_started=$false; install_complete=$false; install_exit_code=$null;
            install_process_id=$null; install_process_started_ticks=$null; verified=$false; restored=$false;
            running_action=$null; action_pid=$null; action_started_ticks=$null; last_error=$null; restoration_error=$null; errors=@();
            created_at=[DateTime]::UtcNow.ToString('o')}
    } else {
        $state = Read-MoxpackOfflineState $statePath $operation $Stage $manifestFullPath
        Assert-MoxpackOperationOwner $pointer $state $statePath ($Action -eq 'Restore')
        if ($Action -eq 'Restore' -and -not $pointer -and -not (Test-MoxpackSameServiceState (Get-MoxpackWinRmState) $state.original_winrm)) {
            throw 'WinRM changed without this operation owning its state; refusing restoration'
        }
    }
    if ($Action -ne 'Prepare') { Assert-MoxpackCatalogAction $Action $state }
    if ($Action -ne 'Restore' -and (Get-FileHash -LiteralPath $manifestFullPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $state.manifest_sha256) {
        throw 'Catalog manifest changed during the operation'
    }
    $state.running_action = $Action
    $state.action_pid = $PID
    $state.action_started_ticks = [string](Get-Process -Id $PID).StartTime.ToUniversalTime().Ticks
    Save-MoxpackOfflineState $state $statePath
    switch ($Action) {
        'Prepare' {
            Write-MoxpackJson @{schema_version=1;operation_id=$operation;stage=$Stage;state_path=$statePath} $pointerPath
            $state.isolation_started = $true
            Save-MoxpackOfflineState $state $statePath
            Set-Service -Name WinRM -StartupType Disabled
            Stop-Service -Name WinRM
            (Get-Service WinRM).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(60))
            $timer = [Diagnostics.Stopwatch]::StartNew()
            do {
                $profile = Get-MoxpackAdministratorProfileState $state.administrator_sid
                if (-not $profile.loaded) { break }
                if ($timer.Elapsed.TotalSeconds -ge $ProfileUnloadTimeoutSeconds) { throw 'Administrator profile did not unload after WinRM stopped; no user hive was changed' }
                Start-Sleep -Seconds 2
            } while ($true)
            Assert-MoxpackOfflineControl $state
            $state.administrator_profile = $profile
            $state.prepare_complete = $true
        }
        'Install' {
            Assert-MoxpackOfflineControl $state
            $state.install_started = $true
            $state.install_stdout = $statePath + '.install.stdout'
            $state.install_stderr = $statePath + '.install.stderr'
            Save-MoxpackOfflineState $state $statePath
            $installer = Join-Path $PSScriptRoot 'Install-CatalogUpdates.ps1'
            $arguments = @('-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',('"' + $installer + '"'),'-ManifestPath',('"' + $manifestFullPath + '"'),'-Stage',$Stage)
            $process = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList $arguments -PassThru -RedirectStandardOutput $state.install_stdout -RedirectStandardError $state.install_stderr
            $state.install_process_id = $process.Id
            $state.install_process_started_ticks = [string]$process.StartTime.ToUniversalTime().Ticks
            $handle = $process.Handle
            Save-MoxpackOfflineState $state $statePath
            $process.WaitForExit()
            $state.install_exit_code = [int]$process.ExitCode
            Save-MoxpackOfflineState $state $statePath
            if ($state.install_exit_code -notin @(0,3010)) { throw ('Catalog installer failed with exit code ' + $state.install_exit_code + '; inspect the private operation logs') }
            $receiptPath = Join-Path $MoxpackRoot ('catalog-' + $Stage + '-receipt.json')
            $receipt = Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json
            if ($receipt.profile_id -ne 'server2016' -or $receipt.stage -ne $Stage) { throw 'Catalog installation receipt does not match this stage' }
            $state.install_receipt = $receipt
            $state.install_receipt_sha256 = (Get-FileHash -LiteralPath $receiptPath -Algorithm SHA256).Hash.ToLowerInvariant()
            $state.install_complete = $true
            $actionExitCode = $state.install_exit_code
        }
        'Verify' {
            Assert-MoxpackOfflineControl $state
            $installer = Join-Path $PSScriptRoot 'Install-CatalogUpdates.ps1'
            $stdout = $statePath + '.verify.stdout'; $stderr = $statePath + '.verify.stderr'
            $arguments = @('-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',('"' + $installer + '"'),'-ManifestPath',('"' + $manifestFullPath + '"'),'-Stage',$Stage,'-VerifyOnly')
            $process = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList $arguments -PassThru -Wait -RedirectStandardOutput $stdout -RedirectStandardError $stderr
            if ($process.ExitCode -ne 0) { throw ('Post-reboot Catalog verification failed with exit code ' + $process.ExitCode + '; inspect the private operation logs') }
            $receiptPath = Join-Path $MoxpackRoot ('catalog-' + $Stage + '-verification.json')
            $receipt = Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json
            if ($receipt.passed -ne $true -or $receipt.profile_id -ne 'server2016' -or $receipt.stage -ne $Stage) { throw 'Catalog verification receipt does not match this stage' }
            $state.verification = $receipt
            $state.verification_receipt_sha256 = (Get-FileHash -LiteralPath $receiptPath -Algorithm SHA256).Hash.ToLowerInvariant()
            $state.verified = $true
        }
        'Restore' {
            if ($state.restored -or -not $state.isolation_started) {
                if (-not (Test-MoxpackSameServiceState (Get-MoxpackWinRmState) $state.original_winrm)) { throw 'WinRM changed after this operation was restored; refusing to overwrite a later configuration' }
                $state.restored = $true
                $state.restored_at = [DateTime]::UtcNow.ToString('o')
            } else {
                $state.restored_winrm = Restore-MoxpackWinRmState $state.original_winrm
                $state.restored = $true
                $state.restored_at = [DateTime]::UtcNow.ToString('o')
            }
        }
    }
    $state.running_action = $null
    $state.last_completed_action = $Action
    Save-MoxpackOfflineState $state $statePath
    if ($Action -eq 'Restore' -and (Test-Path -LiteralPath $pointerPath)) {
        $pointer = Get-Content -LiteralPath $pointerPath -Raw | ConvertFrom-Json
        Assert-MoxpackOperationOwner $pointer $state $statePath $false
        Remove-Item -LiteralPath $pointerPath -Force
    }
    $state | ConvertTo-Json -Depth 12 -Compress
} catch {
    $failure = $_.Exception.Message
    if ($state) {
        $message = $failure
        if ($Action -eq 'Restore') { $state.restoration_error = $message } else { $state.last_error = $message }
        $state.errors = @($state.errors) + @(@{action=$Action; at=[DateTime]::UtcNow.ToString('o'); message=$message})
        $state.running_action = $null
        Save-MoxpackOfflineState $state $statePath
        $state | ConvertTo-Json -Depth 12 -Compress
    }
    Write-Error -Message $failure -ErrorAction Continue
    $actionExitCode = 1
} finally {
    if ($lock) { $lock.Dispose() }
}
exit $actionExitCode
