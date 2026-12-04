# Windows Server 2008 R2 compatibility after the offline WMF 5.1 bootstrap.
# Callers must opt in with the profile; the runtime check also rejects clients.
function Assert-MoxpackServer2008R2([string]$ProfileId) {
    if ($ProfileId -ne 'server2008r2') { throw 'Legacy helper requires the Server 2008 R2 profile' }
    $os = Get-CimInstance Win32_OperatingSystem
    if ([string]$os.Version -notmatch '^6\.1\.7601(?:\.|$)' -or [int]$os.ProductType -notin @(2,3) -or [string]$os.OSArchitecture -notmatch '64') {
        throw 'Legacy helper requires Windows Server 2008 R2 SP1 x64'
    }
}

function Get-MoxpackServer2008R2Runtime {
    Assert-MoxpackServer2008R2 'server2008r2'
    $release = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction Stop).Release
    return @{powershell_version=[string]$PSVersionTable.PSVersion; dotnet_release=$release}
}

function Initialize-MoxpackServer2008R2Sysprep([string]$ProfileId) {
    Assert-MoxpackServer2008R2 $ProfileId
    if (-not [Environment]::Is64BitProcess -or $PSVersionTable.PSVersion -lt [version]'5.1') {
        throw 'Legacy Sysprep preparation requires native x64 PowerShell 5.1 or later'
    }
    # WMF 5.1's MiStreamProv generalize provider fails with ERROR_FILE_NOT_FOUND
    # when this value is absent. Initialize the documented value, then let the
    # unchanged provider perform its cleanup during actual Sysprep.
    # https://learn.microsoft.com/en-us/archive/blogs/brandonlinton/sysprep-fails-if-installing-windows-management-framework-5-1
    $path = 'HKLM:\SOFTWARE\Microsoft\Windows\StreamProvider'
    $name = 'LastFullPayloadTime'
    $present = $false
    $previous = $null
    if (Test-Path -LiteralPath $path) {
        $key = Get-Item -LiteralPath $path -ErrorAction Stop
        $present = @($key.GetValueNames()) -contains $name
        if ($present) {
            if ($key.GetValueKind($name) -ne [Microsoft.Win32.RegistryValueKind]::DWord) {
                throw 'Unexpected legacy StreamProvider payload-time registry type'
            }
            $previous = $key.GetValue($name)
        }
    } else {
        New-Item -Path $path -Force -ErrorAction Stop | Out-Null
    }
    New-ItemProperty -LiteralPath $path -Name $name -PropertyType DWord -Value 0 -Force -ErrorAction Stop | Out-Null
    $key = Get-Item -LiteralPath $path -ErrorAction Stop
    if (@($key.GetValueNames()) -notcontains $name -or
        $key.GetValueKind($name) -ne [Microsoft.Win32.RegistryValueKind]::DWord -or $key.GetValue($name) -ne 0) {
        throw 'Legacy StreamProvider Sysprep preparation did not persist DWORD zero'
    }
    return @{schema_version=1; profile_id=$ProfileId; passed=$true; registry_path=$path; value_name=$name;
        value_kind='DWord'; value=0; previously_present=$present; previous_value=$previous;
        completed_at=[DateTime]::UtcNow.ToString('o')}
}

function Get-MoxpackWindowsEdition([string]$ProfileId) {
    if ($ProfileId -ne 'server2008r2') { return (Get-WindowsEdition -Online).Edition }
    Assert-MoxpackServer2008R2 $ProfileId
    $output = @(& "$env:SystemRoot\System32\dism.exe" /Online /Get-CurrentEdition /English)
    if ($LASTEXITCODE -ne 0) { throw 'Unable to inspect the Windows edition with DISM' }
    $editions = @($output | ForEach-Object { if ($_ -match '^\s*Current Edition\s*:\s*(\S+)\s*$') { $Matches[1] } })
    if ($editions.Count -ne 1) { throw 'DISM did not return exactly one Windows edition' }
    return $editions[0]
}

function Get-MoxpackRegionalSettings([string]$ProfileId) {
    $timezone = (& tzutil.exe /g | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) { throw 'Cannot inspect the Windows timezone' }
    if ($ProfileId -eq 'server2008r2') {
        Assert-MoxpackServer2008R2 $ProfileId
        $language = [string](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Nls\Language').Default
        if ($language -notmatch '^[0-9a-fA-F]{4}$') { throw 'Invalid Windows system locale identifier' }
        $systemLocale = [Globalization.CultureInfo]::GetCultureInfo([int]::Parse($language, [Globalization.NumberStyles]::HexNumber)).Name
        $preload = Get-Item 'HKCU:\Keyboard Layout\Preload'
        $layouts = @($preload.GetValueNames() | Sort-Object | ForEach-Object { [string]$preload.GetValue($_) })
        $tips = @($layouts | ForEach-Object {
            if ($_ -notmatch '^[0-9a-fA-F]{8}$') { throw 'Invalid loaded keyboard layout' }
            $_.Substring(4,4) + ':' + $_
        })
    } else {
        $systemLocale = (Get-WinSystemLocale).Name
        $tips = @(Get-WinUserLanguageList | ForEach-Object { $_.InputMethodTips })
        $layouts = @($tips | ForEach-Object { $_.Split(':')[-1] })
    }
    return @{timezone=$timezone; system_locale=$systemLocale; keyboard=$tips; keyboard_layouts=$layouts; culture=(Get-Culture).Name}
}

function Get-MoxpackServer2008R2RegionalEvidence([string]$ProfileId) {
    Assert-MoxpackServer2008R2 $ProfileId
    $regional = Get-MoxpackRegionalSettings $ProfileId
    $cultures = @{}
    foreach ($entry in @(
        @{name='current_user_culture'; path='HKCU:\Control Panel\International'},
        @{name='logon_culture'; path='Registry::HKEY_USERS\.DEFAULT\Control Panel\International'}
    )) {
        $locale = [string](Get-Item -LiteralPath $entry.path).GetValue('Locale')
        if ($locale -notmatch '^[0-9a-fA-F]{4,8}$') { throw 'Invalid legacy user locale identifier' }
        $cultures[$entry.name] = [Globalization.CultureInfo]::GetCultureInfo([int]::Parse($locale, [Globalization.NumberStyles]::HexNumber)).Name
    }
    $preload = Get-Item -LiteralPath 'Registry::HKEY_USERS\.DEFAULT\Keyboard Layout\Preload'
    $defaults = @($preload.GetValueNames() | Sort-Object | ForEach-Object { [string]$preload.GetValue($_) })
    return @{
        system_locale=$regional.system_locale; culture=$regional.culture; ui_culture=(Get-UICulture).Name;
        current_user_culture=$cultures.current_user_culture; logon_culture=$cultures.logon_culture;
        keyboard_layouts=@($regional.keyboard_layouts); logon_keyboard_layouts=$defaults; timezone=$regional.timezone
    }
}

function Test-MoxpackServer2008R2RegionalEvidence($Evidence, [string]$TimeZone = 'Pacific Standard Time') {
    if ($Evidence -isnot [Collections.IDictionary]) { return $false }
    foreach ($name in @('system_locale','culture','ui_culture','current_user_culture','logon_culture')) {
        if ($Evidence[$name] -ne 'en-US') { return $false }
    }
    foreach ($name in @('keyboard_layouts','logon_keyboard_layouts')) {
        if (@($Evidence[$name]).Count -ne 1 -or @($Evidence[$name])[0] -ne '00000409') { return $false }
    }
    return $Evidence['timezone'] -eq $TimeZone
}

function Test-MoxpackServer2008R2RegionalInitialization($Initialization, [string]$TimeZone = 'Pacific Standard Time') {
    try {
        if ($Initialization.passed -isnot [bool] -or -not $Initialization.passed -or $Initialization.launcher_exit_code -notin @(0,1)) { return $false }
        $regional = @{}
        if ($Initialization.regional -is [Collections.IDictionary]) { $regional = $Initialization.regional }
        else { foreach ($property in $Initialization.regional.PSObject.Properties) { $regional[$property.Name] = $property.Value } }
        if (-not (Test-MoxpackServer2008R2RegionalEvidence $regional $TimeZone)) { return $false }
        if ([long]$Initialization.event_record_before -lt 0) { return $false }
        foreach ($id in @(13009,13010)) {
            $copies = @($Initialization.copy_events | Where-Object {
                $_.id -eq $id -and [long]$_.record_id -gt [long]$Initialization.event_record_before -and
                $_.provider -eq 'Microsoft-Windows-International' -and $_.level -eq 4 -and -not [string]::IsNullOrWhiteSpace($_.message)
            })
            if ($copies.Count -eq 0) { return $false }
        }
        return $true
    } catch { return $false }
}

function Set-MoxpackServer2008R2Locale([string]$ProfileId, [string]$Keyboard, [string]$TimeZone = 'Pacific Standard Time') {
    Assert-MoxpackServer2008R2 $ProfileId
    if ($Keyboard -ne '0409:00000409') { throw 'Server 2008 R2 requires the US keyboard profile' }
    $path = Join-Path $MoxpackRoot 'legacy-regional.xml'
    @'
<gs:GlobalizationServices xmlns:gs="urn:longhornGlobalizationUnattend">
  <gs:UserList><gs:User UserID="Current" CopySettingsToDefaultUserAcct="true" CopySettingsToSystemAcct="true" /></gs:UserList>
  <gs:UserLocale><gs:Locale Name="en-US" SetAsCurrent="true" /></gs:UserLocale>
  <gs:SystemLocale Name="en-US" />
  <gs:LocationPreferences><gs:GeoID Value="244" /></gs:LocationPreferences>
  <gs:InputPreferences><gs:InputLanguageID Action="add" ID="0409:00000409" Default="true" /></gs:InputPreferences>
</gs:GlobalizationServices>
'@ | Set-Content -LiteralPath $path -Encoding UTF8
    $log = 'Microsoft-Windows-International/Operational'
    $previous = @(Get-WinEvent -LogName $log -MaxEvents 1 -ErrorAction SilentlyContinue)
    $recordBefore = if ($previous.Count) { [long]$previous[0].RecordId } else { [long]0 }
    # Copy only the required keyboard to the default user and system accounts.
    foreach ($preload in @('HKCU:\Keyboard Layout\Preload', 'Registry::HKEY_USERS\.DEFAULT\Keyboard Layout\Preload')) {
        New-Item -Path $preload -Force | Out-Null
        foreach ($name in (Get-Item $preload).GetValueNames()) { Remove-ItemProperty -Path $preload -Name $name }
        New-ItemProperty -Path $preload -Name '1' -Value '00000409' -PropertyType String -Force | Out-Null
    }
    $process = Start-Process -FilePath "$env:SystemRoot\System32\control.exe" -ArgumentList ('intl.cpl,,/f:"' + $path + '"') -PassThru -Wait
    # The original 2008 R2 CPL launcher returns 1 while rundll32 successfully
    # applies the XML. Neither candidate launcher result proves completion:
    # require actual settings and fresh default-user/system copy events.
    if ($process.ExitCode -notin @(0,1)) { throw ('Legacy regional settings launcher failed: ' + $process.ExitCode) }
    for ($attempt=0; $attempt -lt 15; $attempt++) {
        $evidence = Get-MoxpackServer2008R2RegionalEvidence $ProfileId
        $copies = @(Get-WinEvent -FilterHashtable @{LogName=$log; Id=@(13009,13010)} -MaxEvents 32 -ErrorAction SilentlyContinue |
            Where-Object { $_.ProviderName -eq 'Microsoft-Windows-International' -and $_.Level -eq 4 -and $_.RecordId -gt $recordBefore } |
            ForEach-Object { @{id=[int]$_.Id; record_id=[long]$_.RecordId; provider=$_.ProviderName; level=[int]$_.Level; message=$_.Message; time_created=$_.TimeCreated.ToUniversalTime().ToString('o')} })
        $ids = @($copies | ForEach-Object { $_.id })
        if ((Test-MoxpackServer2008R2RegionalEvidence $evidence $TimeZone) -and 13009 -in $ids -and 13010 -in $ids) {
            return @{passed=$true; launcher_exit_code=$process.ExitCode; observed_at=[DateTime]::UtcNow.ToString('o'); regional=$evidence; copy_events=$copies; event_record_before=$recordBefore}
        }
        if ($attempt -lt 14) { Start-Sleep -Seconds 2 }
    }
    throw ('Legacy regional settings or default-user/system copies were not verified after CPL launch (exit ' + $process.ExitCode + ')')
}

function ConvertFrom-MoxpackDismPackages([string[]]$Lines) {
    $name = $null
    foreach ($line in $Lines) {
        if ($line -match '^\s*Package Identity\s*:\s*(.+?)\s*$') { $name = $Matches[1] }
        elseif ($line -match '^\s*State\s*:\s*(.+?)\s*$') {
            if (-not $name) { throw 'DISM package state has no package identity' }
            [pscustomobject]@{PackageName=$name; PackageState=$Matches[1]}
            $name = $null
        }
    }
    if ($name) { throw 'DISM package identity has no package state' }
}

function Get-MoxpackServer2008R2Packages {
    Assert-MoxpackServer2008R2 'server2008r2'
    $output = @(& "$env:SystemRoot\System32\dism.exe" /Online /Get-Packages /English)
    if ($LASTEXITCODE -ne 0) { throw 'Unable to inspect Windows packages with DISM' }
    $packages = @(ConvertFrom-MoxpackDismPackages $output)
    if (-not $packages.Count) { throw 'DISM returned no Windows packages' }
    return $packages
}

function Get-MoxpackServer2008R2DotNetKbs {
    Assert-MoxpackServer2008R2 'server2008r2'
    # .NET EXE/MSP updates need not appear in Win32_QuickFixEngineering or CBS.
    # Microsoft documents these version-scoped registry keys as installed
    # Framework hotfix evidence; never infer installation from a build receipt.
    $kbs = @()
    foreach ($path in @('HKLM:\SOFTWARE\Wow6432Node\Microsoft\Updates', 'HKLM:\SOFTWARE\Microsoft\Updates')) {
        if (-not (Test-Path -LiteralPath $path)) { continue }
        foreach ($version in @(Get-ChildItem -LiteralPath $path | Where-Object { $_.PSChildName -like '*.NET Framework*' })) {
            foreach ($update in @(Get-ChildItem -LiteralPath $version.PSPath)) {
                if ($update.PSChildName -match '^(KB[0-9]+)(?:v[0-9]+)?$') { $kbs += $Matches[1].ToUpperInvariant() }
            }
        }
    }
    return @($kbs | Sort-Object -Unique)
}

function New-MoxpackServer2008R2Certificate([string]$ProfileId, [string]$ComputerName) {
    Assert-MoxpackServer2008R2 $ProfileId
    if ($ComputerName -notmatch '^[A-Za-z0-9][A-Za-z0-9-]{0,14}$') { throw 'Invalid build computer name' }
    $key = New-Object -ComObject X509Enrollment.CX509PrivateKey
    $key.ProviderName = 'Microsoft Enhanced RSA and AES Cryptographic Provider'
    $key.MachineContext = $true
    $key.KeySpec = 1
    $key.Length = 2048
    $key.ExportPolicy = 0
    $key.Create()
    $subject = New-Object -ComObject X509Enrollment.CX500DistinguishedName
    $subject.Encode(('CN=' + $ComputerName), 0)
    $request = New-Object -ComObject X509Enrollment.CX509CertificateRequestCertificate
    $request.InitializeFromPrivateKey(2, $key, '')
    $request.Subject = $subject
    $request.Issuer = $subject
    $request.NotBefore = (Get-Date).AddMinutes(-5)
    $request.NotAfter = (Get-Date).AddDays(30)
    $hash = New-Object -ComObject X509Enrollment.CObjectId
    $hash.InitializeFromValue('2.16.840.1.101.3.4.2.1')
    $request.HashAlgorithm = $hash
    $eku = New-Object -ComObject X509Enrollment.CX509ExtensionEnhancedKeyUsage
    $oids = New-Object -ComObject X509Enrollment.CObjectIds
    $serverAuthentication = New-Object -ComObject X509Enrollment.CObjectId
    $serverAuthentication.InitializeFromValue('1.3.6.1.5.5.7.3.1')
    $oids.Add($serverAuthentication)
    $eku.InitializeEncode($oids)
    $request.X509Extensions.Add($eku)
    $request.Encode()
    $enrollment = New-Object -ComObject X509Enrollment.CX509Enrollment
    $enrollment.InitializeFromRequest($request)
    $response = $enrollment.CreateRequest(1)
    $enrollment.InstallResponse(2, $response, 1, '')
    $certificate = New-Object Security.Cryptography.X509Certificates.X509Certificate2
    $certificate.Import([Convert]::FromBase64String($enrollment.Certificate(1)))
    return Get-Item ('Cert:\LocalMachine\My\' + $certificate.Thumbprint)
}

function Get-MoxpackLegacyFirewallPolicy { return New-Object -ComObject HNetCfg.FwPolicy2 }

function Get-MoxpackLegacyBuildFirewallRule($Policy) {
    return @($Policy.Rules | Where-Object { $_.Name -eq 'Moxpack-WinRM-HTTPS' })
}

function Assert-MoxpackLegacyBuildFirewallRule($Rule) {
    if (@($Rule).Count -ne 1 -or $Rule.Name -ne 'Moxpack-WinRM-HTTPS' -or $Rule.Description -ne 'Moxpack WinRM HTTPS' -or
        [int]$Rule.Direction -ne 1 -or [int]$Rule.Action -ne 1 -or [int]$Rule.Protocol -ne 6 -or [string]$Rule.LocalPorts -ne '5986' -or
        -not $Rule.Enabled -or [int]$Rule.Profiles -ne 2147483647 -or $Rule.ApplicationName -or $Rule.ServiceName -or
        [string]$Rule.LocalAddresses -ne '*' -or [string]$Rule.RemoteAddresses -ne '*') { throw 'Legacy build WinRM firewall rule identity differs' }
}

function Add-MoxpackLegacyBuildFirewallRule([string]$ProfileId) {
    Assert-MoxpackServer2008R2 $ProfileId
    $policy = Get-MoxpackLegacyFirewallPolicy
    if (@(Get-MoxpackLegacyBuildFirewallRule $policy).Count) { throw 'Build WinRM firewall rule already exists' }
    $rule = New-Object -ComObject HNetCfg.FWRule
    $rule.Name = 'Moxpack-WinRM-HTTPS'
    $rule.Description = 'Moxpack WinRM HTTPS'
    $rule.Protocol = 6
    $rule.LocalPorts = '5986'
    $rule.LocalAddresses = '*'
    $rule.RemoteAddresses = '*'
    $rule.Direction = 1
    $rule.Action = 1
    $rule.Enabled = $true
    $rule.Profiles = 2147483647
    $policy.Rules.Add($rule)
    Assert-MoxpackLegacyBuildFirewallRule @(Get-MoxpackLegacyBuildFirewallRule $policy)
}

function Register-MoxpackLegacySystemTask([string]$Name, [string]$Arguments, [switch]$AtStartup, [int]$DelaySeconds=15) {
    Assert-MoxpackServer2008R2 'server2008r2'
    if ($Name -notin @('Moxpack-Seal','Moxpack-CompleteFirstBoot')) { throw 'Unexpected legacy scheduled task name' }
    $service = New-Object -ComObject Schedule.Service
    $service.Connect()
    $folder = $service.GetFolder('\')
    $existing = @($folder.GetTasks(0) | Where-Object { $_.Name -eq $Name })
    if ($existing.Count) { throw 'Legacy image lifecycle task already exists' }
    $task = $service.NewTask(0)
    $task.RegistrationInfo.Description = 'Moxpack owned image lifecycle task'
    $task.Principal.UserId = 'SYSTEM'
    $task.Principal.LogonType = 5
    $task.Principal.RunLevel = 1
    $task.Settings.Enabled = $true
    $task.Settings.StartWhenAvailable = $true
    $task.Settings.ExecutionTimeLimit = 'PT45M'
    $task.Settings.DisallowStartIfOnBatteries = $false
    $task.Settings.StopIfGoingOnBatteries = $false
    $trigger = $task.Triggers.Create($(if ($AtStartup) { 8 } else { 1 }))
    if (-not $AtStartup) { $trigger.StartBoundary = (Get-Date).AddSeconds($DelaySeconds).ToString('yyyy-MM-ddTHH:mm:ss') }
    $trigger.Enabled = $true
    $action = $task.Actions.Create(0)
    $action.Path = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $action.Arguments = $Arguments
    $folder.RegisterTaskDefinition($Name, $task, 2, 'SYSTEM', $null, 5) | Out-Null
}

function Unregister-MoxpackLegacySystemTask([string]$Name) {
    Assert-MoxpackServer2008R2 'server2008r2'
    if ($Name -notin @('Moxpack-Seal','Moxpack-CompleteFirstBoot')) { throw 'Unexpected legacy scheduled task name' }
    $service = New-Object -ComObject Schedule.Service
    $service.Connect()
    $folder = $service.GetFolder('\')
    $tasks = @($folder.GetTasks(0) | Where-Object { $_.Name -eq $Name })
    if ($tasks.Count -gt 1) { throw 'Ambiguous legacy scheduled task ownership' }
    if ($tasks.Count) {
        if ($tasks[0].Definition.RegistrationInfo.Description -ne 'Moxpack owned image lifecycle task') { throw 'Legacy scheduled task ownership differs' }
        $folder.DeleteTask($Name, 0)
    }
}
