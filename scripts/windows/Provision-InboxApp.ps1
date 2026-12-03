# Native provisioning stages signed packages for the system, without registering
# a package for the build user. DISM remains the Server 2025 implementation.
. (Join-Path $PSScriptRoot 'InboxAppVersions.ps1')
function Assert-MoxpackStagedAppFamily {
    param($App, [object[]]$Packages = @())
    $pattern = '^' + [regex]::Escape([string]$App.name) + '_[a-z0-9]{13}$'
    if ([string]$App.package_family_name -cnotmatch $pattern) { throw ('Invalid expected app package family: ' + $App.name) }
    if ([string]$App.main_version -notmatch '^\d+\.\d+\.\d+\.\d+$' -or $App.main_architecture -notin @('x64','x86','neutral')) { throw ('Invalid expected staged app identity: ' + $App.name) }
    $matches = @($Packages | Where-Object { [bool](Get-MoxpackMainIdentityMatch $App $_) })
    if (-not $matches.Count -or @($Packages | Where-Object { $_.Name -ceq $App.name -and $_.PackageFamilyName -cne $App.package_family_name }).Count) {
        throw ('Staged signed package family/version/architecture does not match metadata: ' + $App.name)
    }
    return [string]$App.package_family_name
}

function Wait-MoxpackWinRtOperation {
    param($Operation, [switch]$Action, [int]$TimeoutSeconds = 1800, [string]$Context = 'Inbox package operation')
    if ($TimeoutSeconds -lt 1 -or $TimeoutSeconds -gt 3600) { throw 'Invalid inbox operation timeout' }
    if ($Action) {
        $method = [System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
            $_.Name -eq 'AsTask' -and $_.GetGenericArguments().Count -eq 0 -and $_.GetParameters().Count -eq 1 -and
            $_.GetParameters()[0].ParameterType.FullName -eq 'Windows.Foundation.IAsyncAction'
        } | Select-Object -First 1
    } else {
        $method = [System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
            $_.Name -eq 'AsTask' -and $_.GetGenericArguments().Count -eq 2 -and $_.GetParameters().Count -eq 1
        } | Select-Object -First 1
        $method = $method.MakeGenericMethod([Windows.Management.Deployment.DeploymentResult], [Windows.Management.Deployment.DeploymentProgress])
    }
    $task = $method.Invoke($null, @($Operation))
    try { $completed = $task.Wait([TimeSpan]::FromSeconds($TimeoutSeconds)) } catch {
        throw ($Context + ' failed: ' + $_.Exception.GetBaseException().Message)
    }
    if (-not $completed) {
        [Windows.Foundation.IAsyncInfo].GetMethod('Cancel').Invoke($Operation, @()) | Out-Null
        throw ($Context + ' timed out; cancellation requested')
    }
    if (-not $Action) {
        $result = $task.Result
        if ($result.ExtendedErrorCode) { throw ('Inbox package deployment failed: ' + $result.ErrorText) }
        return $result
    }
}

function Get-MoxpackNativeStagePolicy([string]$PackageKind) {
    if ($PackageKind -notin @('bundle','main')) { throw ('Unsupported native package kind: ' + $PackageKind) }
    # AllResources is invalid for standalone APPX/MSIX packages. A standalone
    # application is already full and has no bundle stub-selection policy.
    return @{all_resources=($PackageKind -eq 'bundle'); full_bundle=($PackageKind -eq 'bundle')}
}

function Invoke-MoxpackNativeInboxProvision {
    param($App, [string]$PackagePath, [string[]]$DependencyPaths = @(), [string]$LicensePath)
    if ([string]$App.package_family_name -cnotmatch ('^' + [regex]::Escape([string]$App.name) + '_[a-z0-9]{13}$')) { throw ('Missing signed CompDB package family: ' + $App.name) }
    if (([bool]$LicensePath) -eq ([bool]$App.skip_license)) { throw ('Specify a verified license or explicit skip_license for ' + $App.name) }
    $policy = Get-MoxpackNativeStagePolicy $App.package_kind
    Add-Type -AssemblyName System.Runtime.WindowsRuntime
    [Windows.Management.Deployment.PackageManager,Windows.Management.Deployment,ContentType=WindowsRuntime] | Out-Null
    [Windows.Management.Deployment.StagePackageOptions,Windows.Management.Deployment,ContentType=WindowsRuntime] | Out-Null
    [Windows.Management.Deployment.StubPackageOption,Windows.Management.Deployment,ContentType=WindowsRuntime] | Out-Null
    [Windows.Management.Deployment.DeploymentResult,Windows.Management.Deployment,ContentType=WindowsRuntime] | Out-Null
    [Windows.Management.Deployment.DeploymentProgress,Windows.Management.Deployment,ContentType=WindowsRuntime] | Out-Null
    [Windows.Foundation.IAsyncInfo,Windows.Foundation,ContentType=WindowsRuntime] | Out-Null
    if ($LicensePath) {
        [Windows.ApplicationModel.Store.LicenseManagement.LicenseManager,Windows.ApplicationModel.Store.LicenseManagement,ContentType=WindowsRuntime] | Out-Null
        [Windows.Security.Cryptography.CryptographicBuffer,Windows.Security.Cryptography,ContentType=WindowsRuntime] | Out-Null
        $bytes = [IO.File]::ReadAllBytes($LicensePath)
        $buffer = [Windows.Security.Cryptography.CryptographicBuffer]::CreateFromByteArray($bytes)
        # Reflection projects WinRT IBuffer correctly in Windows PowerShell 5.1.
        $action = [Windows.ApplicationModel.Store.LicenseManagement.LicenseManager].GetMethod('AddLicenseAsync').Invoke($null, @($buffer))
        Wait-MoxpackWinRtOperation -Operation $action -Action -Context ('License import for ' + $App.name)
    }
    $manager = New-Object Windows.Management.Deployment.PackageManager
    $options = New-Object Windows.Management.Deployment.StagePackageOptions
    $options.InstallAllResources = $policy.all_resources
    if ($policy.full_bundle) { $options.StubPackageOption = [Windows.Management.Deployment.StubPackageOption]::InstallFull }
    foreach ($dependency in $DependencyPaths) {
        [System.Collections.Generic.ICollection[uri]].GetMethod('Add').Invoke($options.DependencyPackageUris, @([uri]$dependency)) | Out-Null
    }
    $staged = Wait-MoxpackWinRtOperation ($manager.StagePackageByUriAsync([uri]$PackagePath, $options)) -Context ('Staging ' + $App.name)
    $packages = @(Get-AppxPackage -AllUsers -Name $App.name -PackageTypeFilter Main)
    $family = Assert-MoxpackStagedAppFamily -App $App -Packages $packages
    $provisioned = Wait-MoxpackWinRtOperation ($manager.ProvisionPackageForAllUsersAsync($family)) -Context ('Provisioning ' + $App.name)
    return @{
        method='winrt_all_users'; package_family_name=$family; license_imported=[bool]$LicensePath;
        stage_activity_id=[string]$staged.ActivityId; provision_activity_id=[string]$provisioned.ActivityId
    }
}
