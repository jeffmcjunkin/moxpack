# Called locally as SYSTEM during asynchronous sealing, after Packer has stopped
# using WinRM. QGA, unrelated listeners, certificates and services are retained.
function Invoke-MoxpackWinRmCommand([string[]]$Arguments) {
    & "$env:SystemRoot\System32\winrm.cmd" @Arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw ('Native WinRM configuration failed with exit code ' + $LASTEXITCODE) }
}

function Get-MoxpackOwnedWinRmThumbprint($Bootstrap, [string]$ProfileId, $Certificate, [string]$ComputerName) {
    if ($Bootstrap.complete -ne $true -or $Bootstrap.profile_id -ne $ProfileId) { throw 'Bootstrap receipt does not match the verified image' }
    $thumbprint = [string]$Bootstrap.winrm_certificate_thumbprint
    if ($thumbprint -notmatch '^[A-Fa-f0-9]{40}$') { throw 'Bootstrap receipt lacks an exact WinRM certificate thumbprint' }
    if (-not $Certificate -or $Certificate.Thumbprint -ne $thumbprint) { throw 'Owned build WinRM certificate is missing or mismatched' }
    if ($Certificate.Subject -ne ('CN=' + $ComputerName) -or $Certificate.Issuer -ne $Certificate.Subject -or -not $Certificate.HasPrivateKey) {
        throw 'Build WinRM certificate identity or private key differs from bootstrap expectations'
    }
    return $thumbprint.ToUpperInvariant()
}

function Remove-MoxpackBuildWinRM([string]$BootstrapPath, [string]$ProfileId) {
    $bootstrap = Get-Content -LiteralPath $BootstrapPath -Raw | ConvertFrom-Json
    $thumbprint = [string]$bootstrap.winrm_certificate_thumbprint
    if ($thumbprint -notmatch '^[A-Fa-f0-9]{40}$') { throw 'Bootstrap receipt lacks an exact WinRM certificate thumbprint' }
    $certificatePath = 'Cert:\LocalMachine\My\' + $thumbprint
    $certificate = Get-Item -Path $certificatePath -ErrorAction Stop
    $thumbprint = Get-MoxpackOwnedWinRmThumbprint $bootstrap $ProfileId $certificate $env:COMPUTERNAME
    $owned = @()
    foreach ($listener in @(Get-ChildItem 'WSMan:\Localhost\Listener')) {
        if ($listener.Keys -notcontains 'Transport=HTTPS') { continue }
        $bound = [string](Get-Item -Path ($listener.PSPath + '\CertificateThumbprint')).Value
        if ($bound -ne $thumbprint) { continue }
        $port = [string](Get-Item -Path ($listener.PSPath + '\Port')).Value
        if ($listener.Keys -notcontains 'Address=*' -or $port -ne '5986') { throw 'Owned build certificate is bound to an unexpected listener' }
        $owned += $listener
    }
    if ($owned.Count -ne 1) { throw 'Expected exactly one owned build HTTPS listener' }
    if ($ProfileId -eq 'server2008r2') {
        Assert-MoxpackServer2008R2 $ProfileId
        $legacyFirewall = Get-MoxpackLegacyFirewallPolicy
        Assert-MoxpackLegacyBuildFirewallRule @(Get-MoxpackLegacyBuildFirewallRule $legacyFirewall)
    } else {
        $firewall = @(Get-NetFirewallRule -Name 'Moxpack-WinRM-HTTPS' -ErrorAction Stop)
        if ($firewall.Count -ne 1 -or $firewall[0].DisplayName -ne 'Moxpack WinRM HTTPS' -or [string]$firewall[0].Direction -ne 'Inbound' -or [string]$firewall[0].Action -ne 'Allow') { throw 'Build WinRM firewall rule identity differs' }
        $ports = @($firewall[0] | Get-NetFirewallPortFilter)
        if ($ports.Count -ne 1 -or [string]$ports[0].Protocol -notin @('TCP','6') -or @($ports[0].LocalPort).Count -ne 1 -or [string]$ports[0].LocalPort -ne '5986') { throw 'Build WinRM firewall port differs' }
    }
    # Validate every owned resource before changing any state. The asynchronous
    # SYSTEM task continues after this deliberately disconnects build transport.
    if ($ProfileId -eq 'windows11-insider') {
        # This Insider's provider writes trigger Public-network quick-config.
        # Its native authentication resource supports the scoped change.
        Invoke-MoxpackWinRmCommand @('set','winrm/config/service/auth','@{Basic="false"}')
    } else {
        Set-Item 'WSMan:\Localhost\Service\Auth\Basic' -Value $false
    }
    Remove-Item -Path $owned[0].PSPath -Recurse -Force
    if ($ProfileId -eq 'server2008r2') { $legacyFirewall.Rules.Remove('Moxpack-WinRM-HTTPS') }
    else { Remove-NetFirewallRule -Name 'Moxpack-WinRM-HTTPS' }
    # DeleteKey is supported by the Certificate provider since PowerShell 3.0.
    Remove-Item -Path $certificatePath -DeleteKey -Force
    if (Test-Path -Path $certificatePath) { throw 'Build WinRM certificate remains after private-key deletion' }
    return @{
        passed=$true; certificate_thumbprint=$thumbprint; certificate_private_key_deleted=$true;
        removed_listener=$owned[0].Name; removed_firewall_rule='Moxpack-WinRM-HTTPS';
        basic_authentication=$false; completed_at=[DateTime]::UtcNow.ToString('o')
    }
}
