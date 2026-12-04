#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory=$true)][string]$ProfileId,
    [string]$TimeZone = 'Pacific Standard Time',
    [string]$Keyboard = '0409:00000409'
)
. (Join-Path $PSScriptRoot 'Common.ps1')
Start-Transcript -Path (Join-Path $MoxpackRoot 'initialize.log') -Append | Out-Null
try {
    $bootstrapPath = Join-Path $MoxpackRoot 'bootstrap.json'
    if (Test-Path -LiteralPath $bootstrapPath) {
        $bootstrap = Get-Content -LiteralPath $bootstrapPath -Raw | ConvertFrom-Json
        if ($bootstrap.conversion) {
            if (-not $bootstrap.conversion.accept_eula) { throw 'Server edition conversion lacks explicit license-terms acceptance' }
            & (Join-Path $PSScriptRoot 'Convert-ServerEdition.ps1') -TargetEdition $bootstrap.conversion.target_edition -ProductKeyFile (Join-Path $PSScriptRoot 'edition-product-key.txt') -AcceptEula -Execute
            if ($LASTEXITCODE -notin @(0,3010)) { throw 'Server edition conversion did not succeed' }
        }
    }
    if ($ProfileId -eq 'server2012r2') {
        if ('KB2919355' -notin @(Get-MoxpackInstalledKbs)) {
            throw 'Server 2012 R2 requires installation media with the April 2014 Update (KB2919355). Use refreshed non-evaluation media containing that prerequisite.'
        }
    }
    $inboxApps = Join-Path $MoxpackRoot 'patches\inbox-apps.json'
    if (Test-Path -LiteralPath $inboxApps) {
        & (Join-Path $PSScriptRoot 'Install-InboxApps.ps1') -ManifestPath $inboxApps -ProfileId $ProfileId
    }
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    & tzutil.exe /s $TimeZone
    if ($LASTEXITCODE -ne 0) { throw 'Failed to configure Windows timezone' }
    $legacyRegional = $null
    if ($ProfileId -eq 'server2008r2') {
        $legacyRegional = Set-MoxpackServer2008R2Locale -ProfileId $ProfileId -Keyboard $Keyboard -TimeZone $TimeZone
    } else {
        Set-Culture -CultureInfo 'en-US'
        Set-WinSystemLocale -SystemLocale 'en-US'
        Set-WinHomeLocation -GeoId 244
        $language = New-WinUserLanguageList -Language 'en-US'
        $language[0].InputMethodTips.Clear()
        $language[0].InputMethodTips.Add($Keyboard)
        Set-WinUserLanguageList -LanguageList $language -Force
        Set-WinUILanguageOverride -Language 'en-US'
        Set-WinDefaultInputMethodOverride -InputTip $Keyboard
    }
    # The default profile and logon desktop also need the US keyboard.
    New-Item 'Registry::HKEY_USERS\.DEFAULT\Keyboard Layout\Preload' -Force | Out-Null
    $preload = 'Registry::HKEY_USERS\.DEFAULT\Keyboard Layout\Preload'
    foreach ($name in (Get-Item $preload).GetValueNames()) { Remove-ItemProperty $preload -Name $name }
    New-ItemProperty $preload -Name '1' -Value ($Keyboard.Split(':')[-1]) -PropertyType String -Force | Out-Null
    foreach ($name in @('wuauserv', 'bits')) {
        Set-Service -Name $name -StartupType Manual
        Start-Service -Name $name
    }
    # Register Microsoft Update so installed Microsoft components are scanned too.
    $manager = New-Object -ComObject Microsoft.Update.ServiceManager
    $manager.ClientApplicationID = 'Moxpack'
    $serviceId = '7971f918-a847-4430-9279-4a52d1efe18d'
    $found = @($manager.Services | Where-Object { $_.ServiceID -eq $serviceId })
    if ($found.Count -eq 0) { $manager.AddService2($serviceId, 7, '') | Out-Null }
    & powercfg.exe /hibernate off
    & powercfg.exe /change standby-timeout-ac 0
    $configuration = @{
        profile_id=$ProfileId; time_zone=$TimeZone; keyboard=$Keyboard;
        initialized_at=[DateTime]::UtcNow.ToString('o'); initial_build=(Get-MoxpackBuild)
    }
    if ($ProfileId -eq 'server2008r2') { $configuration.legacy_regional=$legacyRegional }
    Write-MoxpackJson $configuration (Join-Path $MoxpackRoot 'configuration.json')
} finally {
    Stop-Transcript | Out-Null
}
