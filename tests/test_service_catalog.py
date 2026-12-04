"""QGA servicing guards and failure recovery, without contacting a VM."""
import base64
import copy
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
try:
    spec = importlib.util.spec_from_file_location('moxpack_service_catalog', ROOT / 'tools/service_catalog.py')
    catalog = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(catalog)
finally:
    sys.path.pop(0)


class Clock:
    def __init__(self): self.now = 0
    def time(self): return self.now
    def sleep(self, duration): self.now += duration


class Fake:
    def __init__(self, fail_action=None, restore_fails=False, changed_identity=False, restart_winrm=False,
                 recovery_busy=0, recovery_pending=False):
        self.actions = []
        self.calls = []
        self.fail_action = fail_action
        self.restore_fails = restore_fails
        self.changed_identity = changed_identity
        self.restart_winrm = restart_winrm
        self.snapshots = 0
        self.recovery_busy = recovery_busy
        self.recovery_pending = recovery_pending
        self.operation = None
        self.stage = None
        self.vm = {'name': 'moxpack-server2016', 'description': 'Packer ephemeral build VM',
                   'smbios1': 'uuid=12345678-1234-1234-1234-123456789abc',
                   'vmgenid': 'one', 'sata0': 'local-lvm:vm-9201-disk-0'}

    def api(self, config, method, path, body=None):
        self.calls.append((method, path, body))
        if path.endswith('/config'):
            value = copy.deepcopy(self.vm)
            if self.changed_identity and 'Install' in self.actions:
                value['vmgenid'] = 'replacement-vm'
            return value
        if path.endswith('/status/reboot'):
            return 'UPID:node:ordinary-reboot'
        if '/tasks/' in path:
            return {'status': 'stopped', 'exitstatus': 'OK'}
        raise AssertionError((method, path, body))

    def guest(self, config, prefix, script, deadline, *, read_only=False, allowed_exit_codes=(0,)):
        if 'RECEIPT_PATH' not in script and '$record=Get-Content' in script:
            busy = self.recovery_busy > 0
            self.recovery_busy -= 1
            return {'exists': True, 'action_running': busy,
                    'record': {'operation_id': self.operation, 'stage': self.stage}}
        if script == catalog.READINESS_SCRIPT:
            self.snapshots += 1
            initial = self.snapshots == 1
            return {'boot_time': '2026-12-03T23:00:00.0000000Z' if initial else '2026-12-03T23:02:00.0000000Z',
                    'build': '14393.693' if initial else '14393.8246',
                    'pending': ['PackagesPending'] if self.recovery_pending and self.fail_action in self.actions else [],
                    'winrm_start_mode': 'Auto' if initial or self.restart_winrm else 'Disabled',
                    'winrm_state': 'Running' if initial or self.restart_winrm else 'Stopped'}
        action = re.search(r"-Action '([^']+)'", script)[1]
        operation = re.search(r"-OperationId '([^']+)'", script)[1]
        stage = re.search(r"-Stage '([^']+)'", script)[1]
        self.operation, self.stage = operation, stage
        if allowed_exit_codes != ((0, 3010) if action == 'Install' else (0,)):
            raise AssertionError('Unexpected native exit code policy')
        self.actions.append(action)
        if action == self.fail_action or (action == 'Restore' and self.restore_fails):
            raise RuntimeError('controlled ' + action + ' failure')
        return {'operation_id': operation, 'stage': stage, 'prepare_complete': True,
                'install_started': True, 'install_complete': True, 'install_exit_code': 3010,
                'verified': action in ('Verify', 'Restore'), 'restored': action == 'Restore'}


class ServiceCatalogTests(unittest.TestCase):
    def test_action_launcher_preserves_native_script_exit_code(self):
        runtime = shutil.which('pwsh') or str(ROOT / '.state/tools/powershell/pwsh')
        if not Path(runtime).is_file():
            self.skipTest('PowerShell is not available')
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory) / 'action.ps1'
            fixture.write_text('param($Action,$Stage,$OperationId,$ManifestPath)\nexit 7\n')
            code = catalog.action_script('Install', 'preconversion', '11111111-2222-4333-8444-555555555555')
            code = code.replace('C:\\ProgramData\\Moxpack\\scripts\\Service-CatalogOffline.ps1', str(fixture))
            process = subprocess.run([runtime, '-NoProfile', '-EncodedCommand',
                                      base64.b64encode(code.encode('utf-16le')).decode()], capture_output=True)
        self.assertEqual(process.returncode, 7, process.stderr.decode(errors='replace'))

    def test_recovery_snapshot_tracks_orphaned_installer_by_pid_and_start_time(self):
        runtime = shutil.which('pwsh') or str(ROOT / '.state/tools/powershell/pwsh')
        if not Path(runtime).is_file():
            self.skipTest('PowerShell is not available')
        operation = '11111111-2222-4333-8444-555555555555'
        with patch.object(catalog, 'guest_script', return_value={'exists': False}) as guest:
            catalog.operation_snapshot({}, '/vm', 'preconversion', operation, 60)
        script = guest.call_args.args[2]
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / 'operation.json').replace("'", "''")
            script = re.sub(r"\$path='[^']*'", lambda _: "$path='" + path + "'", script, count=1)
            for stale_identity in (False, True):
                with self.subTest(stale_identity=stale_identity):
                    ticks = "'1'" if stale_identity else '[string](Get-Process -Id $PID).StartTime.ToUniversalTime().Ticks'
                    setup = ("@{operation_id='" + operation + "'; stage='preconversion'; "
                             "running_action=$null; install_started=$true; install_complete=$false; "
                             "install_process_id=$PID; install_process_started_ticks=" + ticks +
                             "} | ConvertTo-Json | Set-Content -LiteralPath '" + path + "';\n")
                    process = subprocess.run([runtime, '-NoProfile', '-EncodedCommand',
                                              base64.b64encode((setup + script).encode('utf-16le')).decode()],
                                             capture_output=True, text=True)
                    self.assertEqual(process.returncode, 0, process.stderr)
                    self.assertEqual(json.loads(process.stdout)['action_running'], not stale_identity)

    def invoke(self, fake, output, timeout=120):
        clock = Clock()
        with patch.object(catalog, 'request', side_effect=fake.api), \
                patch.object(catalog, 'guest_script', side_effect=fake.guest), \
                patch.object(catalog.time, 'monotonic', side_effect=clock.time), \
                patch.object(catalog.time, 'sleep', side_effect=clock.sleep):
            return catalog.service({'proxmox_node': 'node'}, 9201, 'moxpack-server2016',
                                   'preconversion', output, timeout=timeout)

    def test_success_quiesces_services_then_verifies_before_restoring(self):
        fake = Fake()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'receipt.json'
            result = self.invoke(fake, path)
            self.assertTrue(result['passed'])
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(path.read_text())['operation_id'], result['operation_id'])
        self.assertEqual(fake.actions, ['Prepare', 'Install', 'Verify', 'Restore'])
        reboots = [call for call in fake.calls if call[1].endswith('/status/reboot')]
        self.assertEqual(reboots, [('POST', '/nodes/node/qemu/9201/status/reboot', {'timeout': 1800})])
        self.assertGreaterEqual(fake.snapshots, 5)  # old boot plus stable post-boot observations

    def test_install_failure_restores_but_never_replays(self):
        fake = Fake(fail_action='Install')
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'receipt.json'
            with self.assertRaisesRegex(RuntimeError, 'Install failure'):
                self.invoke(fake, path)
            result = json.loads(path.read_text())
        self.assertFalse(result['passed'])
        self.assertTrue(result['failure_restoration_passed'])
        self.assertEqual(fake.actions, ['Prepare', 'Install', 'Restore'])
        self.assertFalse(any(path.endswith('/status/reboot') for _, path, _ in fake.calls))

    def test_verification_failure_stays_failed_and_restoration_error_is_preserved(self):
        fake = Fake(fail_action='Verify', restore_fails=True)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'receipt.json'
            with self.assertRaisesRegex(RuntimeError, 'Verify failure'):
                self.invoke(fake, path)
            result = json.loads(path.read_text())
        self.assertIn('Verify failure', result['error'])
        self.assertIn('Restore failure', result['restoration_error'])
        self.assertFalse(result['passed'])

    def test_failure_recovery_waits_for_owned_action_without_replaying_it(self):
        fake = Fake(fail_action='Install', recovery_busy=2)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'receipt.json'
            with self.assertRaisesRegex(RuntimeError, 'Install failure'):
                self.invoke(fake, path)
            result = json.loads(path.read_text())
        self.assertTrue(result['failure_restoration_passed'])
        self.assertFalse(result['failure_guest_receipt']['action_running'])
        self.assertEqual(fake.actions, ['Prepare', 'Install', 'Restore'])

    def test_failure_recovery_refuses_to_restore_while_action_remains_running(self):
        fake = Fake(fail_action='Install', recovery_busy=999)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'receipt.json'
            with self.assertRaisesRegex(RuntimeError, 'Install failure'):
                self.invoke(fake, path)
            result = json.loads(path.read_text())
        self.assertIn('deadline', result['restoration_error'])
        self.assertEqual(fake.actions, ['Prepare', 'Install'])

    def test_failure_recovery_keeps_winrm_quiesced_while_servicing_remains_pending(self):
        fake = Fake(fail_action='Install', recovery_pending=True)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'receipt.json'
            with self.assertRaisesRegex(RuntimeError, 'Install failure'):
                self.invoke(fake, path)
            result = json.loads(path.read_text())
        self.assertIn('Servicing remains pending', result['restoration_error'])
        self.assertNotIn('Restore', fake.actions)

    def test_changed_vm_identity_prevents_reboot_and_restoration_mutations(self):
        fake = Fake(changed_identity=True)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'receipt.json'
            with self.assertRaisesRegex(RuntimeError, 'identity changed'):
                self.invoke(fake, path)
            result = json.loads(path.read_text())
        self.assertEqual(fake.actions, ['Prepare', 'Install'])
        self.assertIn('identity changed', result['restoration_error'])
        self.assertFalse(any(path.endswith('/status/reboot') for _, path, _ in fake.calls))

    def test_winrm_restarting_during_servicing_fails_closed(self):
        fake = Fake(restart_winrm=True)
        with tempfile.TemporaryDirectory() as directory, self.assertRaisesRegex(RuntimeError, 'WinRM restarted'):
            self.invoke(fake, Path(directory) / 'receipt.json')
        self.assertNotIn('Verify', fake.actions)
        self.assertEqual(fake.actions[-1], 'Restore')

    def test_readiness_timeout_restores_without_accepting_transient_clear_state(self):
        fake = Fake()
        with tempfile.TemporaryDirectory() as directory, self.assertRaises(TimeoutError):
            self.invoke(fake, Path(directory) / 'receipt.json', timeout=12)
        self.assertNotIn('Verify', fake.actions)
        self.assertEqual(fake.actions[-1], 'Restore')

    def test_mutating_exec_is_never_replayed_after_ambiguous_post(self):
        clock = Clock()
        with patch.object(catalog, 'request', side_effect=ConnectionResetError('lost response')) as request, \
                patch.object(catalog.time, 'monotonic', side_effect=clock.time):
            with self.assertRaises(ConnectionResetError):
                catalog.guest_script({}, '/vm', 'Install action', 60)
        self.assertEqual(request.call_count, 1)
        command = request.call_args.args[3]['command']
        self.assertIsInstance(command, list)
        self.assertEqual(base64.b64decode(command[-1]).decode('utf-16le'), 'Install action')

    def test_mutating_exec_is_not_replayed_after_lost_pid(self):
        with patch.object(catalog, 'request', side_effect=[{'pid': 1}, RuntimeError('Agent error: PID 1 does not exist')]) as request:
            with self.assertRaisesRegex(RuntimeError, 'does not exist'):
                catalog.guest_script({}, '/vm', 'Install action', catalog.time.monotonic() + 60)
        self.assertEqual(sum(call.args[1] == 'POST' for call in request.call_args_list), 1)

    def test_install_wrapper_can_report_success_with_reboot_required(self):
        replies = [{'pid': 1}, {'exited': True, 'exitcode': 3010, 'out-data': '{"install_complete":true}'}]
        with patch.object(catalog, 'request', side_effect=replies):
            self.assertEqual(catalog.guest_script({}, '/vm', 'Install action', catalog.time.monotonic() + 60,
                                                 allowed_exit_codes=(0, 3010)), {'install_complete': True})

    def test_readonly_snapshot_can_restart_after_expected_agent_loss(self):
        clock = Clock()
        replies = [{'pid': 1}, RuntimeError('QEMU guest agent is not running'), {'pid': 2},
                   {'exited': True, 'exitcode': 0, 'out-data': '{"ok":true}'}]
        with patch.object(catalog, 'request', side_effect=replies) as request, \
                patch.object(catalog.time, 'monotonic', side_effect=clock.time), \
                patch.object(catalog.time, 'sleep', side_effect=clock.sleep):
            self.assertEqual(catalog.guest_script({}, '/vm', 'read only', 60, read_only=True), {'ok': True})
        self.assertEqual(sum(call.args[1] == 'POST' for call in request.call_args_list), 2)

    def test_completed_command_failure_or_invalid_evidence_is_never_retried(self):
        for report in [{'exited': True, 'exitcode': 1},
                       {'exited': True, 'exitcode': 0, 'out-truncated': True},
                       {'exited': True, 'exitcode': 0, 'out-data': 'bad json'},
                       {'exited': True, 'exitcode': 0, 'out-data': '[]'}]:
            with self.subTest(report=report), patch.object(catalog, 'request', side_effect=[{'pid': 1}, report]) as request:
                with self.assertRaises(RuntimeError):
                    catalog.guest_script({}, '/vm', 'read only', catalog.time.monotonic() + 60, read_only=True)
                self.assertEqual(request.call_count, 2)


if __name__ == '__main__':
    unittest.main()
