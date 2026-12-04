#!/usr/bin/env python3
"""Boot a disposable clone and verify its generalization and unattended first boot."""
import argparse
import base64
import errno
import gzip
import hashlib
import json
from pathlib import Path
import re
import secrets
import time
import urllib.parse
import urllib.error

from build import api_request as request, private_json, reserved_vmids, STATE

SUPPORTED_PROFILES = {'server2008r2', 'server2012r2', 'server2016', 'server2019', 'server2022',
                      'server2025', 'windows11-insider'}
GUEST_DIAGNOSTIC_BYTES = 65536
WINRM_STARTUP_TIMEOUT = 180
LEGACY_CAPTURE_BYTES = 262144


class GuestAuditError(RuntimeError):
    """Keep failed QGA evidence private without putting guest output in logs."""

    def __init__(self, message, report):
        super().__init__(message)
        self.execution = {key: report[key] for key in
                          ('exited', 'exitcode', 'signal', 'out-truncated', 'err-truncated')
                          if key in report and isinstance(report[key], (int, bool))}
        for key in ('out-data', 'err-data'):
            value = report.get(key)
            if isinstance(value, str):
                raw = value.encode('utf-8', errors='replace')
                self.execution[key] = raw[:GUEST_DIAGNOSTIC_BYTES].decode('utf-8', errors='ignore')
                self.execution[key + '-bytes'] = len(raw)
                self.execution[key + '-sha256'] = hashlib.sha256(raw).hexdigest()
                self.execution[key + '-capture-truncated'] = len(raw) > GUEST_DIAGNOSTIC_BYTES


# QGA runs this as SYSTEM, so inspect the logon desktop's keyboard rather than
# mistaking SYSTEM's current-user language settings for Administrator's settings.
GUEST_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
. 'C:\ProgramData\Moxpack\scripts\Common.ps1'
$setup = Get-ItemProperty 'HKLM:\SYSTEM\Setup'
$imageState = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Setup\State').ImageState
$auditPath = Join-Path $MoxpackRoot 'audit.json'
$audit = Get-Content -LiteralPath $auditPath -Raw | ConvertFrom-Json
$seal = Get-Content -LiteralPath (Join-Path $MoxpackRoot 'seal.json') -Raw | ConvertFrom-Json
$firstBoot = $null
$firstBootPath = Join-Path $MoxpackRoot 'first-boot.json'
if (Test-Path -LiteralPath $firstBootPath) {
    $firstBoot = Get-Content -LiteralPath $firstBootPath -Raw | ConvertFrom-Json
}
$result = @{
    profile_id = $audit.profile_id
    preseal_client_policy = $audit.client_policy
    image_state = $imageState
    setup_in_progress = $setup.SystemSetupInProgress
    oobe_in_progress = $setup.OOBEInProgress
    preseal_audit_passed = $audit.passed
    preseal_build = $audit.os.build
    preseal_edition = $audit.os.edition
    preseal_machine_sid = $audit.os.machine_sid
    audit_sha256 = (Get-FileHash -LiteralPath $auditPath -Algorithm SHA256).Hash.ToLowerInvariant()
    seal = $seal
    first_boot = $firstBoot
}
if ($audit.profile_id -eq 'server2008r2') {
    $result.preseal_legacy_runtime = $audit.legacy_runtime
    $result.preseal_legacy_components = @($audit.legacy_components)
    $result.preseal_legacy_regional = $audit.legacy_regional
}
if ($imageState -eq 'IMAGE_STATE_COMPLETE' -and -not $setup.SystemSetupInProgress -and -not $setup.OOBEInProgress -and $firstBoot.passed) {
    if ($audit.profile_id -eq 'windows11-insider') {
        # Client OOBE can finish before SCM starts delayed automatic services.
        # Report concrete readiness evidence; the host bounds any waiting and
        # requires a new, complete audit after WinRM is actually running.
        $winrm = @(Get-CimInstance Win32_Service -Filter "Name='WinRM'" -ErrorAction Stop)
        if ($winrm.Count -ne 1) { throw 'Expected exactly one WinRM service' }
        $delayed = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\WinRM' -Name DelayedAutoStart -ErrorAction Stop
        $result.winrm_startup = @{
            schema_version = 1
            service_name = [string]$winrm[0].Name
            state = [string]$winrm[0].State
            start_mode = [string]$winrm[0].StartMode
            process_id = [int]$winrm[0].ProcessId
            exit_code = [int]$winrm[0].ExitCode
            delayed_auto_start = $delayed.DelayedAutoStart
            boot_time = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')
            observed_at = [DateTime]::UtcNow.ToString('o')
        }
        if ($winrm[0].State -ne 'Running') {
            $result | ConvertTo-Json -Depth 8 -Compress
            return
        }
        . 'C:\ProgramData\Moxpack\scripts\ClientPolicy.ps1'
        $result.client_policy = Get-MoxpackClientPolicy
        Assert-MoxpackClientPolicy -Policy $result.client_policy -RequireDecrypted
    }
    $keyboard = Get-Item 'Registry::HKEY_USERS\.DEFAULT\Keyboard Layout\Preload'
    $admin = @(Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' | Where-Object { $_.SID -match '^S-1-5-21-\d+-\d+-\d+-500$' })
    if ($audit.profile_id -eq 'server2008r2') {
        . 'C:\ProgramData\Moxpack\scripts\LegacyServer2008R2.ps1'
        . 'C:\ProgramData\Moxpack\scripts\LegacyCatalogComponents.ps1'
        Assert-MoxpackServer2008R2 'server2008r2'
        $result.legacy_runtime = Get-MoxpackServer2008R2Runtime
        $result.legacy_ie11 = Get-MoxpackIe11Evidence
        $result.edition = Get-MoxpackWindowsEdition -ProfileId 'server2008r2'
        $regional = Get-MoxpackServer2008R2RegionalEvidence -ProfileId 'server2008r2'
        if (-not (Test-MoxpackServer2008R2RegionalEvidence $regional)) { throw 'Legacy clone regional settings differ from the required values' }
        $result.legacy_regional = $regional
        $result.timezone = $regional.timezone
        $result.system_locale = $regional.system_locale
    } else {
        # Existing templates do not necessarily contain the newer helpers.
        $result.edition = (Get-WindowsEdition -Online).Edition
        $result.timezone = (& tzutil.exe /g | Out-String).Trim()
        $result.system_locale = (Get-WinSystemLocale).Name
    }
    $result.build = Get-MoxpackBuild
    $result.machine_sid = Get-MoxpackMachineSid
    $result.administrator_enabled = ($admin.Count -eq 1 -and -not $admin[0].Disabled)
    $result.temporary_oobe_account_present = (@(Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True AND Name='moxpack-oobe'").Count -ne 0)
    $result.pending_reboot = @(Get-MoxpackPendingReboot)
    $result.boot_time = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')
    $renames = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
    $result.pending_file_renames = @($renames.PendingFileRenameOperations | Where-Object { $null -ne $_ })
    $result.keyboard = $keyboard.GetValue('1')
    $result.keyboard_layouts = @($keyboard.GetValueNames() | ForEach-Object { $keyboard.GetValue($_) })
    $result.autologon = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon').AutoAdminLogon
    $result.build_management = $null
    $thumbprint = [string]$seal.build_management.certificate_thumbprint
    if ($thumbprint -match '^[A-Fa-f0-9]{40}$') {
        # A generalized Windows client can leave WinRM stopped. The WSMan
        # drive then loses its Listener/Auth paths; query local configuration
        # resources directly without starting the service or changing policy.
        $listeners = @(Get-WSManInstance -ResourceURI winrm/config/Listener -Enumerate -ErrorAction Stop)
        $bindings = @($listeners | Where-Object {
            [string]$_.Transport -eq 'HTTPS' -and
            [string]$_.CertificateThumbprint -eq $thumbprint
        })
        $authentication = @(Get-WSManInstance -ResourceURI winrm/config/service/auth -ErrorAction Stop)
        if ($authentication.Count -ne 1) { throw 'Expected exactly one local WinRM authentication configuration' }
        $basicAuthentication = [bool]::Parse([string]$authentication[0].Basic)
        if ($audit.profile_id -eq 'server2008r2') {
            $firewallPresent = (@(Get-MoxpackLegacyBuildFirewallRule (Get-MoxpackLegacyFirewallPolicy)).Count -ne 0)
        } else {
            $firewallPresent = (@(Get-NetFirewallRule -Name 'Moxpack-WinRM-HTTPS' -ErrorAction SilentlyContinue).Count -ne 0)
        }
        $result.build_management = @{
            certificate_thumbprint = $thumbprint
            certificate_present = (Test-Path -LiteralPath ('Cert:\LocalMachine\My\' + $thumbprint))
            https_listener_present = ($bindings.Count -ne 0)
            listener_count = $listeners.Count
            firewall_rule_present = $firewallPresent
            basic_authentication = $basicAuthentication
        }
    }
    $result.secret_files_present = @(@(
        (Join-Path $MoxpackRoot 'final-unattend.xml'),
        (Join-Path $MoxpackRoot 'scripts\edition-product-key.txt'),
        "$env:SystemRoot\Panther\unattend.xml",
        "$env:SystemRoot\Panther\Unattend\unattend.xml"
    ) | Where-Object { Test-Path -LiteralPath $_ })
}
$result | ConvertTo-Json -Depth 8 -Compress
"""


def wait_task(config, node, upid, timeout=900):
    if not isinstance(upid, str) or not upid.startswith('UPID:'):
        raise RuntimeError('Proxmox did not return a task identifier')
    end = time.monotonic() + timeout
    path = '/nodes/' + node + '/tasks/' + urllib.parse.quote(upid, safe='') + '/status'
    while time.monotonic() < end:
        state = request(config, 'GET', path)
        if state.get('status') == 'stopped':
            if state.get('exitstatus') != 'OK':
                raise RuntimeError('Proxmox task failed: ' + state.get('exitstatus', 'unknown'))
            return
        time.sleep(3)
    raise TimeoutError('Proxmox task is still running: ' + upid)


def require_identity(config, prefix, name, description):
    identity = request(config, 'GET', prefix + '/config')
    if (identity.get('name') != name or identity.get('description') != description or
            identity.get('template') or identity.get('lock')):
        raise RuntimeError('Disposable clone identity changed or is locked; refusing to modify it')
    return identity


def transient_guest_agent_error(error):
    """Recognize agent loss during reboot without hiding API/guest failures."""
    status = getattr(error, 'code', None) or getattr(error.__cause__, 'code', None)
    if status is None:
        match = re.search(r'failed \((\d{3})\):', str(error))
        status = int(match.group(1)) if match else None
    if status is not None and status not in (500, 502, 503, 504):
        return False
    if isinstance(error, urllib.error.URLError) and not isinstance(error, urllib.error.HTTPError):
        return isinstance(error.reason, OSError) and transient_guest_agent_error(error.reason)
    if isinstance(error, (TimeoutError, ConnectionError)):
        return True
    if isinstance(error, OSError) and error.errno in {
            errno.ECONNRESET, errno.ECONNABORTED, errno.ECONNREFUSED,
            errno.EHOSTUNREACH, errno.ENETUNREACH, errno.ETIMEDOUT}:
        return True
    message = str(error).lower()
    return bool(
        'qemu guest agent is not running' in message or
        re.search(r'agent error: pid \S+ does not exist', message) or
        re.search(r'vm \d+ is not running', message) or
        re.search(r"(?:qmp|qga) command ['\"]guest-(?:exec(?:-status)?|ping)['\"] failed.*(?:timeout|timed out)", message)
    )


def legacy_capture_command(script, nonce):
    """Start the NT 6.1 console host with a bounded, protected result file."""
    if not isinstance(nonce, str) or not re.fullmatch(r'[a-f0-9]{32}', nonce):
        raise ValueError('Invalid legacy audit nonce')
    path = 'C:\\ProgramData\\Moxpack\\clone-audit-' + nonce + '.json'
    wrapper = r"""
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$record=@{schema_version=1;nonce='@NONCE@';complete=$true;identity=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value}
try {
    if ($record.identity -ne 'S-1-5-18') { throw 'Expected SYSTEM audit process' }
    $lines=@(& {
@SCRIPT@
    })
    if ($lines.Count -ne 1 -or $lines[0] -isnot [string]) { throw 'Expected one JSON audit string' }
    $record.passed=$true; $record.output=[string]$lines[0]; $code=0
} catch {
    $message=($_ | Out-String)
    $record.passed=$false; $record.error=$message.Substring(0,[Math]::Min(8192,$message.Length)); $code=1
}
$record.exit_code=$code
$bytes=[Text.UTF8Encoding]::new($false).GetBytes(($record | ConvertTo-Json -Depth 5 -Compress))
if ($bytes.Length -ge @LIMIT@) { exit 85 }
$acl=[Security.AccessControl.FileSecurity]::new()
$acl.SetAccessRuleProtection($true,$false)
foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),[Security.AccessControl.FileSystemRights]::FullControl,[Security.AccessControl.AccessControlType]::Allow))
}
$stream=[IO.FileStream]::new('@PATH@',[IO.FileMode]::CreateNew,[Security.AccessControl.FileSystemRights]::Write,[IO.FileShare]::None,4096,[IO.FileOptions]::None,$acl)
try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush() } finally { $stream.Dispose() }
exit $code
"""
    wrapper = wrapper.replace('@SCRIPT@', script).replace('@NONCE@', nonce).replace('@PATH@', path)
    wrapper = wrapper.replace('@LIMIT@', str(LEGACY_CAPTURE_BYTES))
    payload = base64.b64encode(gzip.compress(wrapper.encode('utf-8'), mtime=0)).decode('ascii')
    # Only the fixed loader is shell text; the complete audit is compressed and
    # encoded. This stays below cmd.exe's 8 KiB limit without changing its body.
    loader = ("& ([scriptblock]::Create(([IO.StreamReader]::new([IO.Compression.GZipStream]::new("
              "[IO.MemoryStream]::new([Convert]::FromBase64String('" + payload +
              "')),[IO.Compression.CompressionMode]::Decompress))).ReadToEnd()))")
    command = ['cmd.exe', '/d', '/c', 'start', '/wait', '/min', 'powershell.exe',
               '-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
               '-Command', loader, '&', 'exit', '/b']
    # The explicit exit is necessary: plain start /wait masks the child status
    # on the pinned Windows 2008 R2 command interpreter.
    if len(' '.join(command)) + 2 >= 8000:
        raise ValueError('Legacy audit exceeds the Windows command-line bound')
    return path, command


def legacy_guest_snapshot(config, prefix, deadline, identity_check):
    """Collect one fresh NT 6.1 audit without trusting stale or partial files."""
    if not callable(identity_check):
        raise ValueError('Legacy snapshot requires a disposable clone ownership check')
    nonce = secrets.token_hex(16)
    path, command = legacy_capture_command(GUEST_SCRIPT, nonce)

    def call(method, suffix, body=None):
        if time.monotonic() >= deadline:
            raise TimeoutError('Clone audit reached its verification deadline')
        identity_check()
        if time.monotonic() >= deadline:
            raise TimeoutError('Clone audit reached its verification deadline')
        return request(config, method, prefix + suffix, body) if body is not None else request(config, method, prefix + suffix)

    def execute(arguments):
        execution = call('POST', '/agent/exec', {'command': arguments})
        pid = execution.get('pid')
        if type(pid) is not int or pid < 1:
            raise RuntimeError('Guest agent did not return a process ID')
        while time.monotonic() < deadline:
            report = call('GET', '/agent/exec-status?pid=' + str(pid))
            if report.get('exited'):
                return report
            time.sleep(min(2, max(0, deadline - time.monotonic())))
        raise TimeoutError('Clone audit command did not finish before the verification deadline')

    report = execute(command)
    owned_capture = False
    failure = None
    try:
        query = urllib.parse.urlencode({'file': path, 'decode': 0, 'count': LEGACY_CAPTURE_BYTES})
        try:
            value = call('GET', '/agent/file-read?' + query)
        except Exception as error:
            if report.get('signal') or report.get('exitcode') != 0:
                raise GuestAuditError('Legacy clone audit failed without a complete capture', report) from error
            raise
        if not isinstance(value, dict) or value.get('truncated'):
            raise GuestAuditError('Legacy clone audit capture was truncated', report)
        try:
            raw = base64.b64decode(value.get('content', ''), validate=True)
            if not 0 < len(raw) < LEGACY_CAPTURE_BYTES:
                raise ValueError('Capture exceeds its bound')
            capture = json.loads(raw.decode('utf-8'))
        except (TypeError, ValueError, UnicodeError):
            raise GuestAuditError('Legacy clone audit capture is invalid', report) from None
        if not (isinstance(capture, dict) and type(capture.get('schema_version')) is int and
                capture['schema_version'] == 1 and capture.get('nonce') == nonce and
                capture.get('complete') is True and capture.get('identity') == 'S-1-5-18'):
            raise GuestAuditError('Legacy clone audit capture is stale or incomplete', report)
        owned_capture = True
        evidence = dict(report, **{'out-data': raw.decode('utf-8')})
        if (report.get('signal') or type(report.get('exitcode')) is not int or report['exitcode'] != 0 or
                report.get('out-truncated') or report.get('err-truncated') or
                capture.get('passed') is not True or type(capture.get('exit_code')) is not int or
                capture['exit_code'] != 0):
            raise GuestAuditError('Legacy clone audit command failed or its status disagrees with the capture', evidence)
        try:
            guest = json.loads(capture.get('output', ''))
        except (TypeError, ValueError):
            raise GuestAuditError('Legacy clone audit returned invalid JSON', evidence) from None
        if not isinstance(guest, dict):
            raise GuestAuditError('Legacy clone audit returned an invalid snapshot', evidence)
        guest['legacy_audit_transport'] = {'method': 'new-console', 'nonce': nonce,
                                            'capture_sha256': hashlib.sha256(raw).hexdigest(),
                                            'capture_bytes': len(raw)}
    except Exception as error:
        failure = error
        raise
    finally:
        if owned_capture:
            # Never delete a guessed/stale filename. The complete SYSTEM receipt
            # must first prove this invocation's unpredictable nonce.
            try:
                cleanup = execute(['cmd.exe', '/d', '/c', 'del', '/f', '/q', path, '&',
                                   'if', 'exist', path, '(exit', '/b', '1)', 'else', '(exit', '/b', '0)'])
                if cleanup.get('signal') or type(cleanup.get('exitcode')) is not int or cleanup['exitcode'] != 0:
                    raise GuestAuditError('Legacy audit capture cleanup failed', cleanup)
            except Exception as cleanup_error:
                # Cleanup transport loss must never turn a completed audit
                # failure into a retryable reboot. Retain both private facts.
                fatal = failure or GuestAuditError('Legacy audit capture cleanup failed', report)
                if isinstance(fatal, GuestAuditError):
                    fatal.execution['capture_cleanup_error'] = str(cleanup_error)
                raise fatal from cleanup_error
    guest['legacy_audit_transport']['capture_removed'] = True
    return guest


def guest_snapshot(config, prefix, deadline, *, profile=None, identity_check=None):
    if profile == 'server2008r2':
        # OOBE can reboot between readiness and execution. Retry only transport
        # loss, using a fresh nonce; completed audit failures remain fatal.
        while time.monotonic() < deadline:
            try:
                return legacy_guest_snapshot(config, prefix, deadline, identity_check)
            except (RuntimeError, OSError) as error:
                if not transient_guest_agent_error(error):
                    raise
                time.sleep(min(5, max(0, deadline - time.monotonic())))
        raise TimeoutError('Clone audit command did not finish before the verification deadline')
    encoded = base64.b64encode(GUEST_SCRIPT.encode('utf-16le')).decode('ascii')
    # The Proxmox API requires a JSON array, not a JSON string in form data.
    command = {
        # The audit dot-sources our local helper. Fresh Windows clients keep a
        # restrictive default execution policy; scope this allowance to the
        # audit process without changing machine or user policy.
        'command': ['powershell.exe', '-NoLogo', '-NoProfile', '-NonInteractive',
                    '-ExecutionPolicy', 'Bypass',
                    '-EncodedCommand', encoded],
    }
    pid = None
    last_transient = None
    while time.monotonic() < deadline:
        try:
            if pid is None:
                execution = request(config, 'POST', prefix + '/agent/exec', command)
                pid = execution.get('pid')
                if type(pid) is not int or pid < 1:
                    raise RuntimeError('Guest agent did not return a process ID')
            if time.monotonic() >= deadline:
                break
            report = request(config, 'GET', prefix + '/agent/exec-status?pid=' + str(pid))
        except (RuntimeError, OSError) as error:
            if not transient_guest_agent_error(error):
                raise
            # Specialize/OOBE may reboot after QGA has first appeared. Its old
            # process table is then lost. Restart this read-only snapshot under
            # the original deadline; never retry completed guest audit failures.
            last_transient = error
            pid = None
            time.sleep(min(5, max(0, deadline - time.monotonic())))
            continue
        if report.get('exited'):
            if report.get('signal'):
                raise GuestAuditError('Clone audit command terminated with signal ' + str(report['signal']), report)
            if report.get('exitcode') != 0:
                raise GuestAuditError('Clone audit command failed with exit code ' + str(report.get('exitcode')), report)
            if report.get('out-truncated') or report.get('err-truncated'):
                raise GuestAuditError('Guest agent truncated the clone audit output', report)
            try:
                guest = json.loads(report.get('out-data', '').lstrip('\ufeff'))
            except (AttributeError, TypeError, ValueError):
                raise GuestAuditError('Guest agent returned an invalid clone audit', report) from None
            if not isinstance(guest, dict):
                raise GuestAuditError('Guest agent returned an invalid clone audit', report)
            return guest
        time.sleep(min(2, max(0, deadline - time.monotonic())))
    raise TimeoutError('Clone audit command did not finish before the verification deadline') from last_transient


def oobe_complete(guest):
    return (guest.get('image_state') == 'IMAGE_STATE_COMPLETE' and
            guest.get('setup_in_progress') == 0 and guest.get('oobe_in_progress') == 0)


def valid_boot_time(value):
    return isinstance(value, str) and bool(re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z', value))


def winrm_startup_readiness(guest, expected_profile):
    """Recognize measured delayed startup, never retry a completed audit error."""
    if 'winrm_startup' not in guest:
        return None
    service = guest['winrm_startup']
    first_boot = guest.get('first_boot')
    if not (expected_profile == guest.get('profile_id') == 'windows11-insider' and
            oobe_complete(guest) and isinstance(first_boot, dict) and first_boot.get('passed') is True and
            isinstance(service, dict) and type(service.get('schema_version')) is int and service['schema_version'] == 1 and
            service.get('service_name') == 'WinRM' and service.get('start_mode') == 'Auto' and
            type(service.get('delayed_auto_start')) is int and service['delayed_auto_start'] == 1 and
            type(service.get('process_id')) is int and service['process_id'] >= 0 and
            type(service.get('exit_code')) is int and
            valid_boot_time(service.get('boot_time')) and valid_boot_time(service.get('observed_at'))):
        raise RuntimeError('Invalid WinRM delayed auto-start readiness evidence')
    if service.get('state') == 'Running' and service['process_id'] > 0 and service['exit_code'] == 0:
        return 'ready'
    if ((service.get('state') == 'Stopped' and service['process_id'] == 0 and service['exit_code'] == 1077) or
            (service.get('state') == 'Start Pending' and service['exit_code'] in (0, 1077))):
        return 'pending'
    raise RuntimeError('WinRM has an unexpected state or startup error')


def file_rename_reboot_evidence(guest):
    """Recognize a concrete first-boot rename queue, never a missing audit."""
    paths = guest.get('pending_file_renames')
    return (guest.get('pending_reboot') == ['PendingFileRenameOperations'] and
            isinstance(paths, list) and len(paths) >= 2 and len(paths) % 2 == 0 and
            all(isinstance(path, str) for path in paths) and
            all(paths[index] for index in range(0, len(paths), 2)) and
            valid_boot_time(guest.get('boot_time')))


def validate_client_policy(policy, *, require_decrypted=True):
    """Require measured Insider policy, including the decrypted operating volume."""
    if not isinstance(policy, dict) or not isinstance(policy.get('os_volume'), dict):
        raise RuntimeError('Post-Sysprep verification failed: missing Insider client policy evidence')
    volume = policy['os_volume']
    checks = [
        (type(policy.get('schema_version')) is int and policy['schema_version'] == 1, 'invalid client policy schema'),
        (policy.get('tpm_present') is False, 'a TPM is present or TPM evidence is missing'),
        (policy.get('secure_boot_enabled') is True, 'Secure Boot is disabled or its evidence is missing'),
        (type(policy.get('prevent_device_encryption')) is int and policy['prevent_device_encryption'] == 1, 'automatic device encryption is not disabled'),
        (volume.get('mount_point') == 'C:' and volume.get('volume_type') == 'OperatingSystem', 'encryption evidence is not for the operating-system volume'),
        (volume.get('lock_status') == 'Unlocked', 'operating-system volume is locked'),
        (volume.get('volume_status') in ('FullyDecrypted', 'FullyEncrypted', 'EncryptionInProgress', 'DecryptionInProgress', 'EncryptionPaused', 'DecryptionPaused') and type(volume.get('encryption_percentage')) is int and 0 <= volume['encryption_percentage'] <= 100 and volume.get('protection_status') in ('On', 'Off') and isinstance(volume.get('encryption_method'), str), 'invalid operating-system encryption evidence'),
    ]
    if require_decrypted:
        checks.extend([
            (volume.get('volume_status') == 'FullyDecrypted' and volume.get('encryption_percentage') == 0, 'operating-system volume is not fully decrypted'),
            (volume.get('protection_status') == 'Off' and volume.get('encryption_method') == 'None', 'unexpected operating-system encryption state'),
        ])
    failures = [message for passed, message in checks if not passed]
    if failures:
        raise RuntimeError('Post-Sysprep verification failed: ' + '; '.join(failures))


def require_client_hardware(identity, label):
    # Presence of even an empty key is invalid; Proxmox must omit this device.
    if 'tpmstate0' in identity:
        raise RuntimeError('Insider ' + label + ' has a virtual TPM; the requested profile requires no TPM')


def validate_server2008r2_runtime(guest):
    """Require the measured WMF/.NET baseline to survive generalization."""
    runtimes = []
    for key in ('preseal_legacy_runtime', 'legacy_runtime'):
        runtime = guest.get(key)
        if not isinstance(runtime, dict):
            raise RuntimeError('Post-Sysprep verification failed: missing Server 2008 R2 runtime evidence')
        version = runtime.get('powershell_version')
        release = runtime.get('dotnet_release')
        if not (isinstance(version, str) and re.fullmatch(r'\d+\.\d+(?:\.\d+){0,2}', version) and
                tuple(int(part) for part in version.split('.')) >= (5, 1) and
                type(release) is int and release >= 528040):
            raise RuntimeError('Post-Sysprep verification failed: Server 2008 R2 requires PowerShell 5.1 and .NET Framework 4.8')
        runtimes.append((version, release))
    if runtimes[0] != runtimes[1]:
        raise RuntimeError('Post-Sysprep verification failed: Server 2008 R2 runtime changed after the source audit')
    regional = []
    for key in ('preseal_legacy_regional', 'legacy_regional'):
        value = guest.get(key)
        if not (isinstance(value, dict) and all(value.get(name) == 'en-US' for name in
                ('system_locale', 'culture', 'ui_culture', 'current_user_culture', 'logon_culture')) and
                value.get('keyboard_layouts') == ['00000409'] and
                value.get('logon_keyboard_layouts') == ['00000409'] and
                value.get('timezone') == 'Pacific Standard Time'):
            raise RuntimeError('Post-Sysprep verification failed: Server 2008 R2 regional evidence is missing or incorrect')
        regional.append(value)
    if regional[0] != regional[1]:
        raise RuntimeError('Post-Sysprep verification failed: Server 2008 R2 regional settings changed after the source audit')


def validate_server2008r2_ie11(guest):
    components = guest.get('preseal_legacy_components')
    if not isinstance(components, list) or not all(isinstance(row, dict) for row in components):
        raise RuntimeError('Post-Sysprep verification failed: missing Server 2008 R2 component evidence')
    rows = [row for row in components if row.get('installation_kind') == 'ie11']
    if len(rows) != 1 or rows[0].get('kb') != 'KB2841134' or rows[0].get('installed') is not True:
        raise RuntimeError('Post-Sysprep verification failed: source audit lacks one installed IE11 component')
    versions = []
    for evidence in (rows[0].get('ie11'), guest.get('legacy_ie11')):
        if not isinstance(evidence, dict) or evidence.get('present') is not True or not all(
                isinstance(evidence.get(key), str) and re.fullmatch(r'11\.\d+\.\d+\.\d+', evidence[key])
                for key in ('registry_version', 'file_version')):
            raise RuntimeError('Post-Sysprep verification failed: missing or invalid actual IE11 version evidence')
        versions.append((evidence['registry_version'], evidence['file_version']))
    if versions[0] != versions[1]:
        raise RuntimeError('Post-Sysprep verification failed: IE11 version changed after the source audit')


def template_profile(identity):
    """Resolve one profile from a master or its renamed, tagged restore."""
    name = identity.get('name')
    raw_tags = identity.get('tags', '')
    if not identity.get('template') or not isinstance(name, str) or not isinstance(raw_tags, str):
        raise ValueError('Refusing to clone a non-Moxpack template')
    tags = set(raw_tags.split(';')) - {''}
    named = {profile for profile in SUPPORTED_PROFILES
             if name == 'moxpack-' + profile or name.startswith('moxpack-' + profile + '-')}
    tagged = tags & SUPPORTED_PROFILES
    # Backup/restore preserves tags. A human-friendly renamed template can use
    # those tags, while the documented PROFILE-BUILD-NODE name also stands alone.
    # An unrecognized Moxpack-prefixed name must not contradict the profile tags.
    if ((name.startswith('moxpack-') and not named) or
            (not named and not ('moxpack' in tags and tagged)) or
            len(named | tagged) != 1):
        raise ValueError('Moxpack template has an unknown or conflicting profile identity')
    return next(iter(named | tagged))


def validate_guest(guest, *, expected_profile, allow_pending_file_rename=False):
    """Fail closed when any required evidence is absent or contradictory."""
    if expected_profile not in SUPPORTED_PROFILES or guest.get('profile_id') != expected_profile:
        raise RuntimeError('Post-Sysprep verification failed: guest profile does not match the source template')
    if winrm_startup_readiness(guest, expected_profile) == 'pending':
        raise RuntimeError('Post-Sysprep verification failed: WinRM startup audit is incomplete')
    if expected_profile == 'server2008r2':
        validate_server2008r2_runtime(guest)
        validate_server2008r2_ie11(guest)
    if expected_profile == 'windows11-insider':
        # The seal may decrypt the OS volume after the source audit. Its TPM,
        # Secure Boot, and persistent Auto-DE policy must already be correct;
        # the actual clone must independently prove complete decryption.
        validate_client_policy(guest.get('preseal_client_policy'), require_decrypted=False)
        validate_client_policy(guest.get('client_policy'))
    seal = guest.get('seal') or {}
    first_boot = guest.get('first_boot') or {}
    if not isinstance(seal, dict) or not isinstance(first_boot, dict):
        raise RuntimeError('Post-Sysprep verification failed: invalid seal or first-boot record')
    sealed_management = seal.get('build_management') or {}
    management = guest.get('build_management') or {}
    if not isinstance(sealed_management, dict) or not isinstance(management, dict):
        raise RuntimeError('Post-Sysprep verification failed: invalid build-management cleanup evidence')
    thumbprint = sealed_management.get('certificate_thumbprint')
    sid = guest.get('machine_sid')
    old_sid = guest.get('preseal_machine_sid')
    valid_sid = lambda value: isinstance(value, str) and bool(re.fullmatch(r'S-1-5-21-\d+-\d+-\d+', value))
    audit_hash = guest.get('audit_sha256')
    edition = guest.get('edition')
    build = guest.get('build')
    checks = [
        (oobe_complete(guest), 'specialize/OOBE is incomplete'),
        (guest.get('preseal_audit_passed') is True, 'source image audit did not pass'),
        (seal.get('schema_version') == 1 and seal.get('passed') is True, 'Sysprep seal did not pass'),
        (seal.get('sysprep_exit_code') == 0 and seal.get('image_state') == 'IMAGE_STATE_GENERALIZE_RESEAL_TO_OOBE', 'Sysprep did not successfully generalize the source'),
        (isinstance(audit_hash, str) and bool(re.fullmatch(r'[0-9a-f]{64}', audit_hash)) and audit_hash == seal.get('audit_sha256'), 'source audit SHA-256 does not match the seal'),
        (isinstance(build, str) and bool(re.fullmatch(r'\d+\.\d+', build)) and build == guest.get('preseal_build') == seal.get('audited_build'), 'Windows build changed after the source audit'),
        (isinstance(edition, str) and bool(edition) and 'eval' not in edition.lower() and edition == guest.get('preseal_edition'), 'Windows edition is evaluation or differs from the source audit'),
        (valid_sid(sid) and valid_sid(old_sid) and old_sid == seal.get('preseal_machine_sid') and sid != old_sid, 'clone machine SID was not regenerated'),
        (first_boot.get('schema_version') == 1 and first_boot.get('passed') is True, 'first-boot cleanup did not pass'),
        (first_boot.get('machine_sid') == sid and first_boot.get('image_state') == 'IMAGE_STATE_COMPLETE', 'first-boot record does not match the running clone'),
        (sealed_management.get('passed') is True and sealed_management.get('certificate_private_key_deleted') is True and sealed_management.get('basic_authentication') is False, 'build-management cleanup did not pass'),
        (isinstance(thumbprint, str) and bool(re.fullmatch(r'[A-Fa-f0-9]{40}', thumbprint)) and thumbprint == management.get('certificate_thumbprint'), 'build certificate cleanup lacks a matching thumbprint'),
        (management.get('certificate_present') is False, 'build HTTPS certificate remains or certificate evidence is missing'),
        (management.get('https_listener_present') is False, 'build HTTPS listener remains or listener evidence is missing'),
        (management.get('firewall_rule_present') is False, 'build HTTPS firewall rule remains or firewall evidence is missing'),
        (management.get('basic_authentication') is False, 'WinRM Basic authentication remains enabled or authentication evidence is missing'),
        (guest.get('timezone') == 'Pacific Standard Time', 'wrong timezone'),
        (guest.get('system_locale') == 'en-US', 'wrong system locale'),
        (guest.get('keyboard') == '00000409' and guest.get('keyboard_layouts') == ['00000409'], 'expected only the US logon keyboard'),
        (guest.get('autologon') in (None, '', '0', 0), 'automatic logon is enabled'),
        (guest.get('administrator_enabled') is True, 'built-in Administrator is disabled'),
        (guest.get('temporary_oobe_account_present') is False, 'temporary OOBE account remains or account evidence is missing'),
        (guest.get('pending_reboot') == [] or (allow_pending_file_rename and file_rename_reboot_evidence(guest)), 'Windows requires a reboot or reboot evidence is missing'),
        (guest.get('secret_files_present') == [], 'cached answer files remain or cleanup evidence is missing'),
    ]
    failures = [message for passed, message in checks if not passed]
    if failures:
        raise RuntimeError('Post-Sysprep verification failed: ' + '; '.join(failures))


def verify(config, template, output, timeout=2700):
    node = config['proxmox_node']
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', node):
        raise ValueError('Invalid Proxmox node')
    if type(template) is not int or not 100 <= template <= 999999999:
        raise ValueError('Invalid template VMID')
    _, vmid = reserved_vmids(config)
    if vmid == template:
        raise ValueError('smoke_vmid must not refer to the source template')
    base = '/nodes/' + node + '/qemu/'
    master = request(config, 'GET', base + str(template) + '/config')
    profile = template_profile(master)
    if profile == 'windows11-insider':
        require_client_hardware(master, 'source template')
    resources = request(config, 'GET', '/cluster/resources?type=vm')
    if any(int(resource['vmid']) == vmid for resource in resources):
        raise RuntimeError('Reserved smoke-clone VMID ' + str(vmid) + ' is occupied; existing VMs are never reused or overwritten')
    nonce = secrets.token_hex(16)
    name = 'moxpack-smoke-' + str(template) + '-' + nonce
    description = 'Moxpack disposable clone verification; source VMID=' + str(template) + '; nonce=' + nonce
    prefix = base + str(vmid)
    attempted = False
    result = {'template_vmid': template, 'clone_vmid': vmid, 'clone_name': name,
              'clone_description': description, 'node': node, 'profile_id': profile, 'passed': False}
    try:
        # A lost HTTP response can still leave a clone. Its unguessable identity
        # allows conservative cleanup even when creation's outcome is ambiguous.
        attempted = True
        upid = request(config, 'POST', base + str(template) + '/clone', {
            'newid': vmid, 'name': name, 'description': description, 'full': 0,
            'pool': config.get('proxmox_pool') or 'moxpack',
        })
        wait_task(config, node, upid)
        clone_identity = require_identity(config, prefix, name, description)
        if profile == 'windows11-insider':
            require_client_hardware(clone_identity, 'clone')
        wait_task(config, node, request(config, 'POST', prefix + '/status/start', {}))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                request(config, 'POST', prefix + '/agent/ping', {})
                break
            except (RuntimeError, OSError) as error:
                if not transient_guest_agent_error(error):
                    raise
                time.sleep(min(10, max(0, deadline - time.monotonic())))
        else:
            raise TimeoutError('Cloned Windows guest agent did not become ready')
        startup_wait = None
        startup_deadline = None
        startup_started = None
        while time.monotonic() < deadline:
            if startup_deadline is not None and time.monotonic() >= startup_deadline:
                raise TimeoutError('WinRM delayed auto-start did not become ready within its verification deadline')
            guest = guest_snapshot(config, prefix, min(deadline, startup_deadline) if startup_deadline is not None else deadline,
                                   profile=profile,
                                   identity_check=lambda: require_identity(config, prefix, name, description))
            result['guest'] = guest
            if time.monotonic() >= deadline or (startup_deadline is not None and time.monotonic() >= startup_deadline):
                raise TimeoutError('Clone audit reached its verification deadline')
            first_boot = guest.get('first_boot')
            if isinstance(first_boot, dict) and first_boot.get('passed') is False:
                raise RuntimeError('Clone first-boot cleanup failed: ' + str(first_boot.get('error', 'unknown error')))
            readiness = winrm_startup_readiness(guest, profile)
            if readiness == 'pending':
                if startup_wait is None:
                    startup_started = time.monotonic()
                    startup_deadline = min(deadline, startup_started + WINRM_STARTUP_TIMEOUT)
                    startup_wait = {'timeout_seconds': WINRM_STARTUP_TIMEOUT, 'before': guest}
                    result.setdefault('winrm_startup_waits', []).append(startup_wait)
                elif guest['winrm_startup']['boot_time'] != startup_wait['before']['winrm_startup']['boot_time']:
                    raise RuntimeError('Clone rebooted while waiting for WinRM delayed auto-start')
                time.sleep(min(5, max(0, startup_deadline - time.monotonic())))
                continue
            if startup_wait is not None:
                if readiness != 'ready' or guest['winrm_startup']['boot_time'] != startup_wait['before']['winrm_startup']['boot_time']:
                    raise RuntimeError('Missing matching WinRM Running transition after delayed auto-start')
                startup_wait['after'] = guest
                startup_wait['elapsed_seconds'] = round(time.monotonic() - startup_started, 3)
                startup_wait = startup_deadline = startup_started = None
            if oobe_complete(guest) and isinstance(first_boot, dict) and first_boot.get('passed') is True:
                reboot = result.get('first_boot_reboot')
                if reboot:
                    if not valid_boot_time(guest.get('boot_time')):
                        raise RuntimeError('Clone lacks boot-time evidence after its first-boot servicing reboot')
                    if guest['boot_time'] == reboot['before']['boot_time']:
                        # The reboot task can finish before the old QGA session
                        # disappears. Wait for an observed new boot, not a delay.
                        time.sleep(min(5, max(0, deadline - time.monotonic())))
                        continue
                    reboot['after'] = guest
                    if guest.get('machine_sid') != reboot['before']['machine_sid']:
                        raise RuntimeError('Clone machine SID changed during its first-boot servicing reboot')
                elif file_rename_reboot_evidence(guest):
                    # Specialize can queue inbox driver replacements after the
                    # pristine source audit. Require every other proof before
                    # allowing one ordinary reboot of this disposable clone.
                    validate_guest(guest, expected_profile=profile, allow_pending_file_rename=True)
                    require_identity(config, prefix, name, description)
                    if time.monotonic() >= deadline:
                        raise TimeoutError('No time remains for first-boot driver servicing')
                    result['first_boot_reboot'] = {'reason': 'PendingFileRenameOperations', 'before': guest}
                    private_json(output, result)
                    upid = request(config, 'POST', prefix + '/status/reboot', {'timeout': 180})
                    wait_task(config, node, upid, timeout=min(300, max(0, deadline - time.monotonic())))
                    continue
                validate_guest(guest, expected_profile=profile)
                if profile == 'windows11-insider':
                    require_client_hardware(require_identity(config, prefix, name, description), 'clone')
                    current_master = request(config, 'GET', base + str(template) + '/config')
                    if current_master.get('name') != master['name'] or template_profile(current_master) != profile:
                        raise RuntimeError('Insider source template identity changed during clone verification')
                    require_client_hardware(current_master, 'source template')
                    result['client_hardware'] = {'source_tpm_present': False, 'clone_tpm_present': False}
                result['passed'] = True
                return result
            time.sleep(10)
        raise TimeoutError('Cloned Windows did not finish specialize/OOBE and first-boot cleanup')
    except Exception as exc:
        result['error'] = str(exc)
        if isinstance(exc, GuestAuditError):
            result['guest_execution_error'] = exc.execution
        raise
    finally:
        cleanup_error = None
        if attempted:
            try:
                require_identity(config, prefix, name, description)
                state = request(config, 'GET', prefix + '/status/current')
                if state.get('status') not in ('running', 'stopped'):
                    raise RuntimeError('Disposable clone status is unknown; refusing cleanup')
                if state['status'] != 'stopped':
                    require_identity(config, prefix, name, description)
                    wait_task(config, node, request(config, 'POST', prefix + '/status/stop', {}))
                require_identity(config, prefix, name, description)
                # Proxmox rejects request bodies for DELETE, including JSON.
                wait_task(config, node, request(config, 'DELETE', prefix + '?purge=1'))
                result['clone_removed'] = True
            except Exception as exc:
                cleanup_error = exc
                result['cleanup_error'] = str(exc)
        was_passed = result['passed']
        if cleanup_error:
            result['passed'] = False
        private_json(output, result)
        if cleanup_error and was_passed:
            raise RuntimeError('Clone verified but cleanup failed: ' + str(cleanup_error)) from cleanup_error


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, default=STATE / 'config.json')
    parser.add_argument('--template', type=int, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    config_path = args.config.expanduser().resolve()
    config = json.loads(config_path.read_text())
    if config.get('token_file'):
        token_path = Path(config['token_file']).expanduser()
        config['token_file'] = str(token_path if token_path.is_absolute() else (config_path.parent / token_path).resolve())
    result = verify(config, args.template, args.output)
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
