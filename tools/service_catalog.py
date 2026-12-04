#!/usr/bin/env python3
"""Service Server 2016 through QGA while its WinRM service is quiesced."""
import argparse
import base64
import json
from pathlib import Path
import re
import time
import urllib.parse
import uuid

from build import api_request as request, private_json
from verify_clone import transient_guest_agent_error


READINESS_SCRIPT = r"""
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
. 'C:\ProgramData\Moxpack\scripts\Common.ps1'
$service=Get-CimInstance Win32_Service -Filter "Name='WinRM'"
@{boot_time=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o');
  build=(Get-MoxpackBuild); pending=@(Get-MoxpackPendingReboot);
  winrm_start_mode=[string]$service.StartMode; winrm_state=[string]$service.State} |
  ConvertTo-Json -Depth 6 -Compress
"""


def pause(deadline, seconds=5):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError('QGA Catalog servicing deadline exceeded')
    time.sleep(min(seconds, remaining))


def guest_script(config, prefix, script, deadline, *, read_only=False, allowed_exit_codes=(0,)):
    """Mutating exec is submitted once; only read-only commands may be restarted."""
    encoded = base64.b64encode(script.encode('utf-16le')).decode()
    pid = None
    while time.monotonic() < deadline:
        try:
            if pid is None:
                result = request(config, 'POST', prefix + '/agent/exec', {'command': [
                    'powershell.exe', '-NoProfile', '-NonInteractive', '-ExecutionPolicy',
                    'Bypass', '-EncodedCommand', encoded]})
                pid = result.get('pid') if isinstance(result, dict) else None
                if type(pid) is not int or pid <= 0:
                    raise RuntimeError('QGA did not return an execution PID; execution outcome is ambiguous')
            if time.monotonic() >= deadline:
                break
            report = request(config, 'GET', prefix + '/agent/exec-status?pid=' + str(pid))
        except (RuntimeError, OSError) as error:
            if not read_only or not transient_guest_agent_error(error):
                raise
            # Replaying a snapshot is safe; replaying an installer is not.
            pid = None
            pause(deadline)
            continue
        if report.get('exited'):
            if report.get('exitcode') not in allowed_exit_codes or report.get('signal'):
                raise RuntimeError('QGA Catalog command failed with exit ' + str(report.get('exitcode')))
            if report.get('out-truncated') or report.get('err-truncated'):
                raise RuntimeError('QGA Catalog command output was truncated')
            try:
                value = json.loads(report.get('out-data', '').lstrip('\ufeff'))
            except (AttributeError, TypeError, ValueError):
                raise RuntimeError('QGA Catalog command returned invalid JSON') from None
            if not isinstance(value, dict):
                raise RuntimeError('QGA Catalog command did not return an object')
            return value
        pause(deadline, 2)
    raise TimeoutError('QGA Catalog command exceeded its deadline; it will not be replayed')


def identity(config, prefix, expected_name):
    vm = request(config, 'GET', prefix + '/config')
    if vm.get('name') != expected_name or vm.get('template') or vm.get('lock'):
        raise RuntimeError('Catalog target is not the expected unlocked build VM')
    if vm.get('description') != 'Packer ephemeral build VM':
        raise RuntimeError('Catalog target lacks its Packer build identity')
    if not re.search(r'(?:^|,)uuid=[0-9a-fA-F-]{36}(?:,|$)', vm.get('smbios1', '')):
        raise RuntimeError('Catalog target lacks a unique SMBIOS identity')
    if not vm.get('sata0'):
        raise RuntimeError('Catalog target lacks its expected system disk')
    return {key: vm.get(key) for key in (
        'name', 'description', 'smbios1', 'vmgenid', 'sata0', 'efidisk0', 'tpmstate0')}


def require_identity(config, prefix, captured):
    if identity(config, prefix, captured['name']) != captured:
        raise RuntimeError('Catalog VM identity changed; refusing mutation')


def action_script(action, stage, operation):
    return ("$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; "
            "& 'C:\\ProgramData\\Moxpack\\scripts\\Service-CatalogOffline.ps1' "
            "-Action '" + action + "' -Stage '" + stage + "' -OperationId '" + operation + "' "
            "-ManifestPath 'C:\\ProgramData\\Moxpack\\patches\\bundle.json'; exit $LASTEXITCODE")


def operation_snapshot(config, prefix, stage, operation, deadline):
    path = 'C:\\ProgramData\\Moxpack\\private\\catalog-offline-' + stage + '-' + operation + '.json'
    script = r"""
$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'
$path='RECEIPT_PATH'
if (-not (Test-Path -LiteralPath $path)) { @{exists=$false} | ConvertTo-Json -Compress; exit 0 }
$record=Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
$running=$false
if ($record.running_action -and $record.action_pid -and $record.action_started_ticks) {
    $process=Get-Process -Id ([int]$record.action_pid) -ErrorAction SilentlyContinue
    if ($process) { $running=([string]$process.StartTime.ToUniversalTime().Ticks -eq [string]$record.action_started_ticks) }
}
if ($record.install_started -and -not $record.install_complete -and $record.install_process_id -and $record.install_process_started_ticks) {
    $child=Get-Process -Id ([int]$record.install_process_id) -ErrorAction SilentlyContinue
    if ($child -and [string]$child.StartTime.ToUniversalTime().Ticks -eq [string]$record.install_process_started_ticks) { $running=$true }
}
@{exists=$true; action_running=$running; record=$record} | ConvertTo-Json -Depth 16 -Compress
""".replace('RECEIPT_PATH', path)
    snapshot = guest_script(config, prefix, script, deadline, read_only=True)
    if snapshot.get('exists') is True:
        record = snapshot.get('record')
        if not isinstance(record, dict) or record.get('operation_id') != operation or record.get('stage') != stage:
            raise RuntimeError('Failure recovery receipt identity does not match this operation')
    elif snapshot.get('exists') is not False:
        raise RuntimeError('Failure recovery lacks operation receipt evidence')
    return snapshot


def wait_task(config, node, upid, deadline):
    if not isinstance(upid, str) or not upid.startswith('UPID:'):
        raise RuntimeError('Proxmox reboot outcome is ambiguous; it will not be replayed')
    path = '/nodes/' + node + '/tasks/' + urllib.parse.quote(upid, safe='') + '/status'
    while time.monotonic() < deadline:
        state = request(config, 'GET', path)
        if state.get('status') == 'stopped':
            if state.get('exitstatus') != 'OK':
                raise RuntimeError('Ordinary Catalog reboot failed: ' + str(state.get('exitstatus')))
            return
        pause(deadline, 3)
    raise TimeoutError('Ordinary Catalog reboot exceeded its deadline')


def wait_settled(config, prefix, old_boot, deadline):
    stable = None
    since = None
    while time.monotonic() < deadline:
        snapshot = guest_script(config, prefix, READINESS_SCRIPT, deadline, read_only=True)
        boot = snapshot.get('boot_time')
        if not isinstance(boot, str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z', boot):
            raise RuntimeError('Catalog readiness lacks valid boot evidence')
        if snapshot.get('winrm_start_mode') != 'Disabled' or snapshot.get('winrm_state') != 'Stopped':
            raise RuntimeError('WinRM restarted during isolated Catalog servicing')
        if not isinstance(snapshot.get('pending'), list):
            raise RuntimeError('Catalog readiness lacks pending-reboot evidence')
        key = (boot, snapshot.get('build'))
        if boot != old_boot and snapshot['pending'] == []:
            if stable != key:
                stable, since = key, time.monotonic()
            elif time.monotonic() - since >= 30:
                return snapshot
        else:
            stable = since = None
        pause(deadline, 10)
    raise TimeoutError('Catalog servicing did not settle after its reboot')


def wait_restore_window(config, prefix, deadline):
    """Do not reintroduce WinRM while CBS is still processing a failed update."""
    stable = None
    since = None
    while time.monotonic() < deadline:
        snapshot = guest_script(config, prefix, READINESS_SCRIPT, deadline, read_only=True)
        if not isinstance(snapshot.get('pending'), list):
            raise RuntimeError('Failure recovery lacks pending-servicing evidence')
        key = (snapshot.get('boot_time'), snapshot.get('build'))
        if snapshot['pending'] == [] and all(isinstance(value, str) and value for value in key):
            if stable != key:
                stable, since = key, time.monotonic()
            elif time.monotonic() - since >= 30:
                return snapshot
        else:
            stable = since = None
        pause(deadline)
    raise TimeoutError('Servicing remains pending; WinRM cannot safely be restored yet')


def service(config, vmid, name, stage, output, *, timeout=5400, restore_timeout=180):
    node = config['proxmox_node']
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', node):
        raise ValueError('Invalid Proxmox node')
    if type(vmid) is not int or not 100 <= vmid <= 999999999:
        raise ValueError('Invalid build VMID')
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', name) or stage not in ('preconversion', 'final'):
        raise ValueError('Invalid Catalog target or stage')
    if timeout <= 0 or restore_timeout <= 0:
        raise ValueError('Servicing timeouts must be positive')
    prefix = '/nodes/' + node + '/qemu/' + str(vmid)
    captured = identity(config, prefix, name)
    operation = str(uuid.uuid4())
    result = {'schema_version': 1, 'passed': False, 'vmid': vmid, 'node': node,
              'stage': stage, 'operation_id': operation, 'identity': captured, 'actions': {}}
    deadline = time.monotonic() + timeout
    prepared_attempted = False
    restored = False

    def run_action(action, end):
        require_identity(config, prefix, captured)
        value = guest_script(config, prefix, action_script(action, stage, operation), end,
                             allowed_exit_codes=(0, 3010) if action == 'Install' else (0,))
        if value.get('operation_id') != operation or value.get('stage') != stage:
            raise RuntimeError('Catalog action returned a different operation identity')
        result['actions'][action] = value
        private_json(output, result)
        return value

    try:
        before = guest_script(config, prefix, READINESS_SCRIPT, deadline, read_only=True)
        if not isinstance(before.get('boot_time'), str) or not before['boot_time']:
            raise RuntimeError('Catalog target lacks initial boot evidence')
        result['before'] = before
        prepared_attempted = True
        prepared = run_action('Prepare', deadline)
        if prepared.get('prepare_complete') is not True:
            raise RuntimeError('WinRM quiescence was not confirmed')
        installed = run_action('Install', deadline)
        if installed.get('install_complete') is not True or installed.get('install_exit_code') not in (0, 3010):
            raise RuntimeError('Catalog installation did not complete successfully')
        require_identity(config, prefix, captured)
        # Proxmox performs a normal guest shutdown/start. Never force-reset it.
        result['reboot_upid'] = request(config, 'POST', prefix + '/status/reboot', {'timeout': 1800})
        private_json(output, result)
        wait_task(config, node, result['reboot_upid'], deadline)
        result['after_reboot'] = wait_settled(config, prefix, before['boot_time'], deadline)
        verified = run_action('Verify', deadline)
        if verified.get('verified') is not True:
            raise RuntimeError('Persisted Catalog prerequisites were not verified')
        state = run_action('Restore', deadline)
        if state.get('restored') is not True:
            raise RuntimeError('Original WinRM service settings were not restored')
        restored = True
        result['passed'] = True
        return result
    except Exception as error:
        result['error'] = str(error)
        raise
    finally:
        if prepared_attempted and not restored:
            try:
                # A separate bounded cleanup allowance cannot replay installation.
                recovery_deadline = time.monotonic() + restore_timeout
                require_identity(config, prefix, captured)
                while True:
                    snapshot = operation_snapshot(config, prefix, stage, operation, recovery_deadline)
                    result['failure_guest_receipt'] = snapshot
                    private_json(output, result)
                    if snapshot.get('action_running') is not True:
                        break
                    pause(recovery_deadline)
                result['failure_restore_window'] = wait_restore_window(config, prefix, recovery_deadline)
                state = run_action('Restore', recovery_deadline)
                if state.get('restored') is not True:
                    raise RuntimeError('Failure restoration was not confirmed')
                result['failure_restoration_passed'] = True
            except Exception as error:
                result['restoration_error'] = str(error)
        private_json(output, result)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--api-url', required=True)
    parser.add_argument('--token-id', required=True)
    parser.add_argument('--node', required=True)
    parser.add_argument('--vm-id', required=True, type=int)
    parser.add_argument('--vm-name', required=True)
    parser.add_argument('--stage', choices=('preconversion', 'final'), required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--insecure', action='store_true')
    parser.add_argument('--timeout', type=int, default=5400)
    args = parser.parse_args(argv)
    config = {'proxmox_api_url': args.api_url, 'proxmox_api_token_id': args.token_id,
              'proxmox_node': args.node, 'proxmox_skip_tls_verify': args.insecure}
    result = service(config, args.vm_id, args.vm_name, args.stage, args.output, timeout=args.timeout)
    print(json.dumps({'passed': result['passed'], 'vmid': args.vm_id, 'stage': args.stage}))


if __name__ == '__main__':
    main()
