# CPL exit codes are not locale evidence. Exercise actual values and fresh copies.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'scripts/windows/LegacyServer2008R2.ps1')
$MoxpackRoot = Join-Path ([IO.Path]::GetTempPath()) ('moxpack-regional-' + [Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($MoxpackRoot) | Out-Null
function Reset-RegionalCase {
    $script:regional = @{system_locale='en-US';culture='en-US';keyboard_layouts=@('00000409');timezone='Pacific Standard Time'}
    $script:currentLocale='00000409';$script:logonLocale='00000409';$script:uiCulture='en-US'
    $script:exitCode=1;$script:copyIds=@(13009,13010);$script:copyRecord=101;$script:provider='Microsoft-Windows-International';$script:level=4
    $script:sleeps=0;$script:copyReads=0;$script:copyDelay=0;$script:launches=0
    $script:preloads=@{'HKCU:\Keyboard Layout\Preload'=@{'1'='00000409';'2'='0000040c'};'Registry::HKEY_USERS\.DEFAULT\Keyboard Layout\Preload'=@{'1'='00000409';'2'='0000040c'}}
}
function Get-CimInstance { param($ClassName) return @{Version='6.1.7601';ProductType=3;OSArchitecture='64-bit'} }
function Get-MoxpackRegionalSettings { param($ProfileId) return $script:regional }
function Get-UICulture { return [Globalization.CultureInfo]::GetCultureInfo($script:uiCulture) }
function Get-Item { param($LiteralPath)
    switch ($LiteralPath) {
        'HKCU:\Control Panel\International' { $values=@{Locale=$script:currentLocale} }
        'Registry::HKEY_USERS\.DEFAULT\Control Panel\International' { $values=@{Locale=$script:logonLocale} }
        default {
            if (-not $script:preloads.ContainsKey($LiteralPath)) { throw 'Unexpected registry read' }
            $values=$script:preloads[$LiteralPath]
        }
    }
    $item=[pscustomobject]@{Values=$values}
    $item|Add-Member ScriptMethod GetValue {param($Name) return $this.Values[$Name]}
    $item|Add-Member ScriptMethod GetValueNames {return @($this.Values.Keys)}
    return $item
}
function New-Item { param($Path,[switch]$Force)
    if (-not $script:preloads.ContainsKey($Path)) { throw 'Unexpected registry creation' }
}
function Remove-ItemProperty { param($Path,$Name) $script:preloads[$Path].Remove($Name) }
function New-ItemProperty { param($Path,$Name,$Value,$PropertyType,[switch]$Force) $script:preloads[$Path][$Name]=$Value }
function Start-Process { param($FilePath,$ArgumentList,[switch]$PassThru,[switch]$Wait)
    if ($FilePath -notlike '*\System32\control.exe' -or $ArgumentList -ne ('intl.cpl,,/f:"'+(Join-Path $MoxpackRoot 'legacy-regional.xml')+'"') -or -not $Wait -or -not $PassThru) { throw 'Unexpected CPL invocation' }
    foreach($preload in $script:preloads.Values){if($preload.Count -ne 1 -or $preload['1'] -ne '00000409'){throw 'Copying settings before pruning non-US keyboard entries'}}
    $script:launches++;return @{ExitCode=$script:exitCode}
}
function Get-WinEvent { param($LogName,$FilterHashtable,$MaxEvents,$ErrorAction)
    if ($LogName) { return [pscustomobject]@{RecordId=100} }
    if ($FilterHashtable.LogName -ne 'Microsoft-Windows-International/Operational') { throw 'Unexpected copy-event log' }
    $script:copyReads++
    if ($script:copyReads -le $script:copyDelay) { return @() }
    return @($script:copyIds|ForEach-Object {[pscustomobject]@{Id=$_;RecordId=$script:copyRecord;ProviderName=$script:provider;Level=$script:level;Message=('Successful copy event '+$_);TimeCreated=[DateTime]::UtcNow}})
}
function Start-Sleep { param($Seconds) if($Seconds -ne 2){throw 'Unbounded locale wait'};$script:sleeps++ }
function Reject-Regional([scriptblock]$Action) {
    $failed=$false;try{& $Action|Out-Null}catch{$failed=$true};if(-not $failed){throw 'Unproved regional settings were accepted'}
}
try {
    foreach($code in @(0,1)) {
        Reset-RegionalCase;$script:exitCode=$code;$script:copyDelay=2
        $result=Set-MoxpackServer2008R2Locale server2008r2 '0409:00000409'
        if(-not $result.passed -or $result.launcher_exit_code -ne $code -or $result.copy_events.Count -ne 2 -or $script:sleeps -ne 2 -or $result.event_record_before -ne 100){throw 'Measured CPL completion/copy evidence was lost'}
        if(-not (Test-MoxpackServer2008R2RegionalInitialization $result)){throw 'Native initialization receipt was rejected'}
        $saved = $result | ConvertTo-Json -Depth 8 | ConvertFrom-Json
        if(-not (Test-MoxpackServer2008R2RegionalInitialization $saved)){throw 'Saved initialization receipt was rejected'}
        foreach($preload in $script:preloads.Values){if($preload.Count -ne 1 -or $preload['1'] -ne '00000409'){throw 'Non-US keyboard entries survived pruning'}}
    }
    foreach($failure in @('missing-copy','stale-copy','error-event','empty-message','wrong-provider','wrong-regional','missing-regional','failed','bad-launcher')) {
        $saved = $result | ConvertTo-Json -Depth 8 | ConvertFrom-Json
        switch($failure) {
            'missing-copy' {$saved.copy_events=@($saved.copy_events[0])}
            'stale-copy' {$saved.copy_events[0].record_id=99}
            'error-event' {$saved.copy_events[0].level=2}
            'empty-message' {$saved.copy_events[0].message=''}
            'wrong-provider' {$saved.copy_events[0].provider='Unrelated provider'}
            'wrong-regional' {$saved.regional.logon_culture='fr-FR'}
            'missing-regional' {$saved.PSObject.Properties.Remove('regional')}
            'failed' {$saved.passed=$false}
            'bad-launcher' {$saved.launcher_exit_code=5}
        }
        if(Test-MoxpackServer2008R2RegionalInitialization $saved){throw ('Unproved saved regional initialization was accepted: '+$failure)}
    }
    Reset-RegionalCase
    $evidence=Get-MoxpackServer2008R2RegionalEvidence server2008r2
    $evidence.logon_keyboard_layouts=@('00000409')
    if(-not (Test-MoxpackServer2008R2RegionalEvidence $evidence)){throw 'Correct measured settings were rejected'}
    foreach($field in @('system_locale','culture','ui_culture','current_user_culture','logon_culture','timezone','keyboard_layouts','logon_keyboard_layouts')) {
        $wrong=@{};foreach($key in $evidence.Keys){$wrong[$key]=$evidence[$key]}
        $wrong[$field]=if($field -like '*keyboard*'){@('00000409','0000040c')}else{'fr-FR'}
        if(Test-MoxpackServer2008R2RegionalEvidence $wrong){throw ('Incorrect regional evidence accepted: '+$field)}
        $wrong.Remove($field);if(Test-MoxpackServer2008R2RegionalEvidence $wrong){throw ('Missing regional evidence accepted: '+$field)}
    }
    foreach($code in @(0,1)) {
        Reset-RegionalCase;$script:exitCode=$code;$script:logonLocale='0000040c'
        Reject-Regional {Set-MoxpackServer2008R2Locale server2008r2 '0409:00000409'}
        if($script:copyReads -ne 15 -or $script:sleeps -ne 14){throw 'Incorrect settings did not fail within the bounded wait'}
    }
    foreach($failure in @('missing-default-copy','missing-system-copy','stale-copies','wrong-provider','error-event','bad-launcher','malformed-locale')) {
        Reset-RegionalCase
        switch($failure){
            'missing-default-copy' {$script:copyIds=@(13010)}
            'missing-system-copy' {$script:copyIds=@(13009)}
            'stale-copies' {$script:copyRecord=99}
            'wrong-provider' {$script:provider='Unrelated provider'}
            'error-event' {$script:level=2}
            'bad-launcher' {$script:exitCode=5}
            'malformed-locale' {$script:currentLocale='not-a-locale'}
        }
        Reject-Regional {Set-MoxpackServer2008R2Locale server2008r2 '0409:00000409'}
    }
    Reset-RegionalCase
    Reject-Regional {Set-MoxpackServer2008R2Locale server2012r2 '0409:00000409'}
    Reject-Regional {Set-MoxpackServer2008R2Locale server2008r2 '040c:0000040c'}
    if($script:launches){throw 'Unsupported OS/keyboard reached the CPL launcher'}
} finally { [IO.Directory]::Delete($MoxpackRoot,$true) }
Write-Output 'Passed measured legacy locale, launcher handoff, bounded wait and fresh default-user/system copy checks.'
