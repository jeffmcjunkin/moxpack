#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory=$true)][string]$ManifestPath,
    [Parameter(Mandatory=$true)][ValidateSet('windows11-insider','server2025')][string]$ProfileId
)
. (Join-Path $PSScriptRoot 'Common.ps1')
. (Join-Path $PSScriptRoot 'InboxAppVersions.ps1')
. (Join-Path $PSScriptRoot 'Provision-InboxApp.ps1')
$manifest = Read-MoxpackManifest $ManifestPath
if ($manifest.profile_id -ne $ProfileId -or -not $manifest.apps) { throw 'Inbox-app manifest is empty or belongs to a different Windows profile' }
$bundleRoot = (Resolve-Path (Split-Path -Parent $ManifestPath)).Path.TrimEnd('\') + '\'

function Get-VerifiedAppPayload($Payload) {
    $candidate = [IO.Path]::GetFullPath((Join-Path $bundleRoot $Payload.path))
    if (-not $candidate.StartsWith($bundleRoot, [StringComparison]::OrdinalIgnoreCase)) { throw 'Inbox-app payload escapes its bundle' }
    if ($Payload.sha256 -notmatch '^[a-fA-F0-9]{64}$') { throw 'Inbox-app payload lacks SHA256' }
    if ((Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash -ne $Payload.sha256) { throw ('Inbox-app payload hash mismatch: ' + $Payload.path) }
    if ($Payload.bytes -and (Get-Item -LiteralPath $candidate).Length -ne $Payload.bytes) { throw ('Inbox-app payload size mismatch: ' + $Payload.path) }
    return $candidate
}

$receipt = @{schema_version=1; profile_id=$manifest.profile_id; packages=@(); passed=$false}
$receiptPath = Join-Path $MoxpackRoot 'inbox-apps-receipt.json'
# Initialize-Windows already owns the transcript for this nested provisioning step.
try {
    $lockPath = Join-Path $bundleRoot 'inbox-apps.lock.json'
    $lock = Read-MoxpackManifest $lockPath
    if (-not $lock.files -or $lock.update_id -ne $manifest.update_id) { throw 'Inbox-app payload lock is empty or belongs to another UUP release' }
    foreach ($file in @($lock.files)) {
        # Main/resource sidecars remain next to the sparse bundle, with the exact
        # original names. They are not framework DependencyPackagePath arguments.
        Get-VerifiedAppPayload @{path=('apps\' + $file.name);sha256=$file.sha256;bytes=$file.size} | Out-Null
    }
    $receipt.payload_lock_sha256 = (Get-FileHash -LiteralPath $lockPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $receipt.verified_payload_count = @($lock.files).Count
    foreach ($app in @($manifest.apps)) {
        if (([bool]$app.license) -eq ([bool]$app.skip_license)) { throw ('Specify a license or explicit skip_license for ' + $app.name) }
        if ($app.framework) {
            # DISM only stages framework/dependency packages as dependencies of
            # an application, not as standalone provisioned applications.
            Get-VerifiedAppPayload $app.package | Out-Null
            $receipt.packages += @{name=$app.name; package_sha256=$app.package.sha256; result='dependency_payload_verified'}
            continue
        }
        $arguments = @{Online=$true; PackagePath=(Get-VerifiedAppPayload $app.package); StubPackageOption='InstallFull'; ErrorAction='Stop'}
        $dependencies = @($app.dependencies | ForEach-Object { Get-VerifiedAppPayload $_ })
        if ($dependencies.Count) { $arguments.DependencyPackagePath = $dependencies }
        if ($app.license) { $arguments.LicensePath = Get-VerifiedAppPayload $app.license } else { $arguments.SkipLicense = $true }
        # Provision for every user's first sign-in. Avoid Store per-user installs,
        # which can leave packages that prevent Sysprep from generalizing Windows.
        $provisioning = @{method='dism'}
        if ($ProfileId -eq 'windows11-insider') {
            # Insider DISM re-staging can discard scale resources that its
            # provisioner subsequently requires. Native staging preserves the
            # complete signed resource set before all-user provisioning.
            $provisioning = Invoke-MoxpackNativeInboxProvision -App $app -PackagePath $arguments.PackagePath -DependencyPaths $dependencies -LicensePath $arguments.LicensePath
        } else {
            Add-AppxProvisionedPackage @arguments | Out-Null
        }
        $versions = Get-MoxpackInboxAppVersions $app
        $receipt.packages += @{name=$app.name; package_sha256=$app.package.sha256; provisioned=$versions.provisioned; versions=$versions; provisioning=$provisioning}
        Write-MoxpackJson $receipt $receiptPath
    }
    $receipt.passed = $true
    $receipt.completed_at = [DateTime]::UtcNow.ToString('o')
    Write-MoxpackJson $receipt $receiptPath
} catch {
    $receipt.error = $_.Exception.Message
    Write-MoxpackJson $receipt $receiptPath
    throw
}
