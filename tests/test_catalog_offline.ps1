$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'scripts/windows/Service-CatalogOffline.ps1'),[ref]$tokens,[ref]$errors)
if ($errors.Count) { throw ($errors -join '; ') }
foreach ($function in $ast.FindAll({param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst]},$true)) {
    . ([scriptblock]::Create($function.Extent.Text))
}
# Mock only the operating-system boundary; exercise the real lifecycle guards,
# process ownership checks, snapshot validation, and restoration sequence.
Add-Type @'
public static class MoxpackCatalogServiceConfiguration {
    public static bool Delayed;
    public static bool GetDelayedAutoStart() { return Delayed; }
    public static void SetDelayedAutoStart(bool value) { Delayed=value; }
}
'@
function Initialize-MoxpackServiceApi {}
$script:service = @{StartMode='Disabled';State='Stopped'}
$script:profileLoaded = $false
$script:processes = @{}
$script:changes = 0
function Get-CimInstance { param($ClassName,$Filter)
    if ($ClassName -eq 'Win32_Service' -and $Filter -eq "Name='WinRM'") { return [pscustomobject]$script:service }
    if ($ClassName -eq 'Win32_UserProfile') { return [pscustomobject]@{Loaded=$script:profileLoaded} }
    throw 'Unexpected CIM query'
}
function Set-Service { param($Name,$StartupType)
    if ($Name -ne 'WinRM') { throw 'Changed an unrelated service' }
    $script:changes++
    $script:service.StartMode = switch ($StartupType) {'Automatic' {'Auto'};'Manual' {'Manual'};'Disabled' {'Disabled'};default {throw 'Invalid startup mode'}}
}
function Start-Service { param($Name)
    if ($Name -ne 'WinRM' -or $script:service.StartMode -eq 'Disabled') { throw 'Invalid service start' }
    $script:changes++; $script:service.State='Running'
}
function Stop-Service { param($Name)
    if ($Name -ne 'WinRM') { throw 'Stopped an unrelated service' }
    $script:changes++; $script:service.State='Stopped'
}
function Get-Service { param($Name)
    if ($Name -ne 'WinRM') { throw 'Queried an unrelated service' }
    $controller = [pscustomobject]@{}
    $controller | Add-Member -MemberType ScriptMethod -Name WaitForStatus -Value {
        param($Status,$Timeout)
        if ($script:service.State -ne [string]$Status) { throw 'Service did not reach requested state' }
    }
    return $controller
}
function Get-Process { param($Id,$ErrorAction)
    if ($script:processes.ContainsKey([int]$Id)) { return $script:processes[[int]$Id] }
    return $null
}
function New-Operation {
    return @{schema_version=1;operation_id='11111111-2222-4333-8444-555555555555';stage='preconversion';profile_id='server2016';manifest_path='C:\bundle.json';
        original_winrm=@{start_mode='Auto';delayed_auto_start=$true;running=$true};administrator_sid='S-1-5-21-1-2-3-500';
        isolation_started=$true;prepare_complete=$true;install_started=$false;install_complete=$false;install_exit_code=$null;restored=$false;
        running_action=$null;action_pid=0;action_started_ticks=$null;install_process_id=0;install_process_started_ticks=$null}
}
$script:rejections=0
function Assert-Rejected([scriptblock]$Action) {
    $before=$script:changes; $rejected=$false
    try { & $Action | Out-Null } catch { $rejected=$true }
    if (-not $rejected -or $script:changes -ne $before) { throw 'Unsafe action accepted or mutated a service before rejection' }
    $script:rejections++
}

$state=New-Operation
Assert-MoxpackCatalogAction Install $state
foreach ($case in @('unprepared','already_started','completed','restored')) {
    $state=New-Operation
    switch($case) {
        unprepared {$state.prepare_complete=$false}
        already_started {$state.install_started=$true}
        completed {$state.install_started=$true;$state.install_complete=$true}
        restored {$state.restored=$true}
    }
    Assert-Rejected {Assert-MoxpackCatalogAction Install $state}
}
$state=New-Operation
Assert-Rejected {Assert-MoxpackCatalogAction Verify $state}
$state.install_started=$true;$state.install_complete=$true;$state.install_exit_code=3010
Assert-MoxpackCatalogAction Verify $state
$state.install_exit_code=1168
Assert-Rejected {Assert-MoxpackCatalogAction Verify $state}
$state.install_exit_code=0;$state.restored=$true
Assert-Rejected {Assert-MoxpackCatalogAction Verify $state}

$time=[DateTime]::SpecifyKind([DateTime]'2026-01-01',[DateTimeKind]::Utc)
$script:processes[100]=[pscustomobject]@{StartTime=$time}
$state=New-Operation;$state.install_started=$true;$state.running_action='Install';$state.action_pid=100;$state.action_started_ticks=[string]$time.Ticks
Assert-Rejected {Assert-MoxpackCatalogAction Restore $state}
$state.running_action=$null;$state.install_process_id=100;$state.install_process_started_ticks=[string]$time.Ticks
Assert-Rejected {Assert-MoxpackCatalogAction Restore $state}
# A reused PID is not the owned installer; an unrecorded PID remains ambiguous.
$state.install_process_started_ticks=[string]$time.AddSeconds(-1).Ticks
Assert-MoxpackCatalogAction Restore $state
$state.install_process_started_ticks=$null
Assert-Rejected {Assert-MoxpackCatalogAction Restore $state}

$state=New-Operation;$statePath='C:\private\operation.json'
$pointer=@{schema_version=1;operation_id=$state.operation_id;stage=$state.stage;state_path=$statePath}
Assert-MoxpackOperationOwner $pointer $state $statePath $false
Assert-Rejected {Assert-MoxpackOperationOwner $null $state $statePath $false}
Assert-Rejected {Assert-MoxpackOperationOwner $null $state $statePath $true}
foreach ($field in @('operation_id','stage','state_path')) {
    $bad=@{schema_version=1;operation_id=$state.operation_id;stage=$state.stage;state_path=$statePath};$bad[$field]='other'
    Assert-Rejected {Assert-MoxpackOperationOwner $bad $state $statePath $true}
}
$state.restored=$true
Assert-MoxpackOperationOwner $null $state $statePath $true
Assert-Rejected {Assert-MoxpackOperationOwner $bad $state $statePath $true}
$state.restored=$false;$state.isolation_started=$false
Assert-MoxpackOperationOwner $null $state $statePath $true

$restores=0
foreach ($mode in @('Auto','Manual','Disabled')) {
    foreach ($delayed in @($false,$true)) {
        foreach ($running in @($false,$true)) {
            $script:service=@{StartMode='Disabled';State='Stopped'}
            [MoxpackCatalogServiceConfiguration]::Delayed=-not $delayed
            $snapshot=@{start_mode=$mode;delayed_auto_start=$delayed;running=$running}
            $actual=Restore-MoxpackWinRmState $snapshot
            if (-not (Test-MoxpackSameServiceState $actual $snapshot)) { throw 'Captured service state was not restored exactly' }
            $restores++
        }
    }
}
Assert-Rejected {Assert-MoxpackServiceSnapshot @{start_mode='Auto';delayed_auto_start='false';running=$true}}
Assert-Rejected {Assert-MoxpackServiceSnapshot @{start_mode='Unknown';delayed_auto_start=$false;running=$true}}

$state=New-Operation;$script:service=@{StartMode='Disabled';State='Stopped'};$script:profileLoaded=$false
Assert-MoxpackOfflineControl $state
$script:profileLoaded=$true
Assert-Rejected {Assert-MoxpackOfflineControl $state}
$script:profileLoaded=$false;$script:service.State='Running'
Assert-Rejected {Assert-MoxpackOfflineControl $state}
$script:service.State='Stopped';$script:service.StartMode='Auto'
Assert-Rejected {Assert-MoxpackOfflineControl $state}

$fixture=Join-Path ([IO.Path]::GetTempPath()) ('moxpack-offline-'+[Guid]::NewGuid().ToString()+'.json')
try {
    $state=New-Operation
    $state|ConvertTo-Json -Depth 5|Set-Content -LiteralPath $fixture
    $read=Read-MoxpackOfflineState $fixture $state.operation_id $state.stage $state.manifest_path
    if ($read.operation_id -ne $state.operation_id) { throw 'Operation identity was lost' }
    Assert-Rejected {Read-MoxpackOfflineState $fixture 'aaaaaaaa-2222-4333-8444-555555555555' $state.stage $state.manifest_path}
    Assert-Rejected {Read-MoxpackOfflineState $fixture $state.operation_id 'final' $state.manifest_path}
    Assert-Rejected {Read-MoxpackOfflineState $fixture $state.operation_id $state.stage 'C:\other.json'}
    $state.profile_id='server2025';$state|ConvertTo-Json -Depth 5|Set-Content -LiteralPath $fixture
    Assert-Rejected {Read-MoxpackOfflineState $fixture $state.operation_id $state.stage $state.manifest_path}
} finally { Remove-Item -LiteralPath $fixture -Force -ErrorAction SilentlyContinue }
Write-Output ('Passed '+$restores+' exact service restoration cases and '+$script:rejections+' lifecycle/identity/control-path rejection cases.')
