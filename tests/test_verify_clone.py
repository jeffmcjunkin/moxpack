"""Clone proof and cleanup tests; no Proxmox or Windows guest is contacted."""
import base64
import contextlib
import copy
import gzip
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
import urllib.error
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
try:
    spec = importlib.util.spec_from_file_location('moxpack_verify_clone', ROOT / 'tools/verify_clone.py')
    clone = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(clone)
finally:
    sys.path.pop(0)


def good_guest():
    return {
        'profile_id': 'server2025',
        'image_state': 'IMAGE_STATE_COMPLETE', 'setup_in_progress': 0, 'oobe_in_progress': 0,
        'preseal_audit_passed': True, 'preseal_build': '26100.33828', 'build': '26100.33828',
        'preseal_edition': 'ServerDatacenter', 'edition': 'ServerDatacenter',
        'preseal_machine_sid': 'S-1-5-21-1-2-3', 'machine_sid': 'S-1-5-21-4-5-6',
        'audit_sha256': 'a' * 64,
        'seal': {'schema_version': 1, 'passed': True, 'sysprep_exit_code': 0,
                 'image_state': 'IMAGE_STATE_GENERALIZE_RESEAL_TO_OOBE',
                 'audit_sha256': 'a' * 64, 'audited_build': '26100.33828',
                 'preseal_machine_sid': 'S-1-5-21-1-2-3',
                 'build_management': {'passed': True, 'certificate_private_key_deleted': True,
                                      'certificate_thumbprint': 'A' * 40, 'basic_authentication': False}},
        'first_boot': {'schema_version': 1, 'passed': True, 'machine_sid': 'S-1-5-21-4-5-6',
                       'image_state': 'IMAGE_STATE_COMPLETE'},
        'timezone': 'Pacific Standard Time', 'system_locale': 'en-US',
        'keyboard': '00000409', 'keyboard_layouts': ['00000409'], 'autologon': '0',
        'pending_reboot': [], 'secret_files_present': [], 'administrator_enabled': True,
        'boot_time': '2026-12-03T21:00:00.0000000Z', 'pending_file_renames': [],
        'temporary_oobe_account_present': False,
        'build_management': {'certificate_thumbprint': 'A' * 40, 'certificate_present': False,
                             'https_listener_present': False, 'firewall_rule_present': False,
                             'basic_authentication': False},
    }


def good_insider_guest():
    guest = good_guest()
    guest.update(profile_id='windows11-insider', edition='Professional', preseal_edition='Professional',
                 build='29712.1013', preseal_build='29712.1013')
    guest['seal']['audited_build'] = '29712.1013'
    policy = {'schema_version': 1, 'tpm_present': False, 'secure_boot_enabled': True,
              'prevent_device_encryption': 1,
              'os_volume': {'mount_point': 'C:', 'volume_type': 'OperatingSystem',
                            'volume_status': 'FullyDecrypted', 'encryption_percentage': 0,
                            'protection_status': 'Off', 'lock_status': 'Unlocked',
                            'encryption_method': 'None'}}
    guest['preseal_client_policy'] = copy.deepcopy(policy)
    guest['client_policy'] = copy.deepcopy(policy)
    return guest


def insider_winrm_startup(state='Stopped'):
    guest = good_insider_guest()
    guest['winrm_startup'] = {
        'schema_version': 1, 'service_name': 'WinRM', 'state': state,
        'start_mode': 'Auto', 'delayed_auto_start': 1,
        'process_id': 7596 if state == 'Running' else 0,
        'exit_code': 0 if state == 'Running' else 1077,
        'boot_time': guest['boot_time'], 'observed_at': '2026-12-03T21:01:30.0000000Z',
    }
    return guest


def good_server2008r2_guest():
    guest = good_guest()
    guest.update(profile_id='server2008r2', edition='ServerStandard', preseal_edition='ServerStandard',
                 build='7601.24545', preseal_build='7601.24545')
    guest['seal']['audited_build'] = '7601.24545'
    runtime = {'powershell_version': '5.1.14409.1018', 'dotnet_release': 528049}
    guest['legacy_runtime'] = copy.deepcopy(runtime)
    guest['preseal_legacy_runtime'] = copy.deepcopy(runtime)
    regional = {key: 'en-US' for key in
                ('system_locale', 'culture', 'ui_culture', 'current_user_culture', 'logon_culture')}
    regional.update(keyboard_layouts=['00000409'], logon_keyboard_layouts=['00000409'],
                    timezone='Pacific Standard Time')
    guest['legacy_regional'] = copy.deepcopy(regional)
    guest['preseal_legacy_regional'] = copy.deepcopy(regional)
    ie11 = {'registry_version': '11.0.9600.19597', 'file_version': '11.0.9600.19596', 'present': True}
    guest['legacy_ie11'] = copy.deepcopy(ie11)
    guest['preseal_legacy_components'] = [
        {'kb': 'KB2841134', 'installation_kind': 'ie11', 'installed': True, 'ie11': copy.deepcopy(ie11)},
        {'kb': 'KB4532941', 'installation_kind': 'dotnet-update', 'installed': True},
    ]
    return guest


class FakeAPI:
    def __init__(self, snapshots=None, identity_change=None, lost_clone_response=False, smoke_vmid=100, occupied=False, master=None):
        self.master = master or {'template': 1, 'name': 'moxpack-server2025'}
        self.calls = []
        self.identity = None
        self.identity_reads = 0
        self.identity_change = identity_change
        self.snapshots = snapshots or [good_guest()]
        self.executions = 0
        self.running = False
        self.lost_clone_response = lost_clone_response
        self.smoke_vmid = smoke_vmid
        self.occupied = occupied
        self.commands = {}
        self.legacy_nonce = None

    def __call__(self, config, method, path, body=None):
        self.calls.append((method, path, copy.deepcopy(body)))
        if path == '/nodes/pve/qemu/9200/config':
            return dict(self.master)
        if path == '/cluster/resources?type=vm':
            return [{'vmid': self.smoke_vmid, 'type': 'lxc', 'node': 'other-node'}] if self.occupied else []
        if path.endswith('/clone'):
            self.identity = {'name': body['name'], 'description': body['description']}
            if self.lost_clone_response:
                raise OSError('Connection lost after clone creation')
            return 'UPID:pve:clone'
        if '/tasks/' in path:
            return {'status': 'stopped', 'exitstatus': 'OK'}
        if path == '/nodes/pve/qemu/' + str(self.smoke_vmid) + '/config':
            self.identity_reads += 1
            identity = dict(self.identity)
            if self.identity_change:
                self.identity_change(identity, self.identity_reads)
            return identity
        if path.endswith('/status/current'):
            return {'status': 'running' if self.running else 'stopped'}
        if path.endswith('/status/start'):
            self.running = True
            return 'UPID:pve:start'
        if path.endswith('/status/stop'):
            self.running = False
            return 'UPID:pve:stop'
        if path.endswith('/status/reboot'):
            return 'UPID:pve:reboot'
        if path.endswith('/agent/ping'):
            return {'result': {}}
        if path.endswith('/agent/exec'):
            self.executions += 1
            self.commands[self.executions] = body['command']
            if body['command'][:4] == ['cmd.exe', '/d', '/c', 'start']:
                loader = body['command'][body['command'].index('-Command') + 1]
                payload = re.search(r"FromBase64String\('([^']+)'\)", loader).group(1)
                script = gzip.decompress(base64.b64decode(payload)).decode()
                self.legacy_nonce = re.search(r"nonce='([a-f0-9]{32})'", script).group(1)
            return {'pid': self.executions}
        if '/agent/file-read?' in path:
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)
            assert query['file'] == ['C:\\ProgramData\\Moxpack\\clone-audit-' + self.legacy_nonce + '.json']
            guest = self.snapshots[min(self.executions - 1, len(self.snapshots) - 1)]
            capture = {'schema_version': 1, 'nonce': self.legacy_nonce, 'complete': True,
                       'identity': 'S-1-5-18', 'passed': True, 'exit_code': 0, 'output': json.dumps(guest)}
            return {'content': base64.b64encode(json.dumps(capture).encode()).decode()}
        if '/agent/exec-status?' in path:
            if self.commands[self.executions][0] == 'cmd.exe':
                return {'exited': 1, 'exitcode': 0}
            guest = self.snapshots[min(self.executions - 1, len(self.snapshots) - 1)]
            return {'exited': 1, 'exitcode': 0, 'out-data': json.dumps(guest)}
        if method == 'DELETE':
            return 'UPID:pve:delete'
        raise AssertionError((method, path, body))


class CloneVerificationTests(unittest.TestCase):
    def run_verify(self, remote, output):
        with patch.object(clone, 'request', side_effect=remote), patch.object(clone.time, 'sleep'):
            return clone.verify({'proxmox_node': 'pve', 'proxmox_pool': 'moxpack', 'smoke_vmid': remote.smoke_vmid}, 9200, output)

    def test_success_uses_array_arguments_unique_identity_and_private_evidence(self):
        remote = FakeAPI()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'audit.json'
            result = self.run_verify(remote, path)
            self.assertTrue(result['passed'])
            self.assertTrue(result['clone_removed'])
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertTrue(json.loads(path.read_text())['passed'])
        body = next(body for _, path, body in remote.calls if path.endswith('/clone'))
        self.assertRegex(body['name'], r'^moxpack-smoke-9200-[a-f0-9]{32}$')
        self.assertIn(body['name'].rsplit('-', 1)[1], body['description'])
        command = next(body['command'] for _, path, body in remote.calls if path.endswith('/agent/exec'))
        self.assertIsInstance(command, list)
        self.assertEqual(command[0], 'powershell.exe')
        self.assertEqual(command[command.index('-ExecutionPolicy') + 1], 'Bypass')
        self.assertEqual(base64.b64decode(command[-1]).decode('utf-16le'), clone.GUEST_SCRIPT)
        self.assertGreaterEqual(remote.identity_reads, 4)
        self.assertEqual([(path, body) for method, path, body in remote.calls if method == 'DELETE'],
                         [('/nodes/pve/qemu/100?purge=1', None)])
        self.assertFalse(any('/cluster/nextid' in path for _, path, _ in remote.calls))

    def test_insider_verifies_source_and_clone_hardware_and_live_policy(self):
        remote = FakeAPI([good_insider_guest()], master={'template': 1, 'name': 'moxpack-windows11-insider'})
        with tempfile.TemporaryDirectory() as tmp:
            report = self.run_verify(remote, Path(tmp) / 'audit.json')
        self.assertTrue(report['passed'])
        self.assertTrue(report['clone_removed'])
        self.assertEqual(report['profile_id'], 'windows11-insider')
        self.assertEqual(report['client_hardware'], {'source_tpm_present': False, 'clone_tpm_present': False})
        self.assertEqual(len([p for _, p, _ in remote.calls if p == '/nodes/pve/qemu/9200/config']), 2)

    def test_server2008r2_clone_requires_source_and_live_runtime_proof(self):
        remote = FakeAPI([good_server2008r2_guest()], master={'template': 1, 'name': 'moxpack-server2008r2'})
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_verify(remote, Path(tmp) / 'audit.json')
        self.assertTrue(result['passed'])
        self.assertTrue(result['clone_removed'])
        self.assertEqual(result['profile_id'], 'server2008r2')
        self.assertEqual(result['guest']['build'], '7601.24545')
        self.assertEqual(result['guest']['legacy_runtime'], result['guest']['preseal_legacy_runtime'])
        self.assertEqual(result['guest']['legacy_regional'], result['guest']['preseal_legacy_regional'])
        self.assertTrue(result['guest']['legacy_audit_transport']['capture_removed'])

    def test_server2008r2_requires_all_actual_and_source_regional_values(self):
        changes = {key: 'en-GB' for key in
                   ('system_locale', 'culture', 'ui_culture', 'current_user_culture', 'logon_culture')}
        changes.update(keyboard_layouts=['00000409', '00000809'], logon_keyboard_layouts=[],
                       timezone='UTC')
        for evidence in ('legacy_regional', 'preseal_legacy_regional'):
            guest = good_server2008r2_guest()
            guest.pop(evidence)
            with self.subTest(missing=evidence), self.assertRaisesRegex(RuntimeError, 'regional evidence'):
                clone.validate_guest(guest, expected_profile='server2008r2')
            for key, value in changes.items():
                guest = good_server2008r2_guest()
                guest[evidence][key] = value
                with self.subTest(evidence=evidence, key=key), self.assertRaisesRegex(RuntimeError, 'regional evidence'):
                    clone.validate_guest(guest, expected_profile='server2008r2')

    def test_server2008r2_missing_old_malformed_and_changed_runtime_fail(self):
        invalid = [None, {}, {'powershell_version': '5.0.10586.0', 'dotnet_release': 528049},
                   {'powershell_version': '5.1.14409.1018', 'dotnet_release': 461814},
                   {'powershell_version': '5.1-preview', 'dotnet_release': 528049},
                   {'powershell_version': '5.1.14409.1018', 'dotnet_release': '528049'},
                   {'powershell_version': '5.1.14409.1018', 'dotnet_release': True},
                   {'powershell_version': '5.1.14409.9999', 'dotnet_release': 528049},
                   {'powershell_version': '5.1.14409.1018', 'dotnet_release': 528040}]
        for key in ('preseal_legacy_runtime', 'legacy_runtime'):
            for runtime in invalid:
                guest = good_server2008r2_guest()
                guest[key] = runtime
                with self.subTest(key=key, runtime=runtime), self.assertRaises(RuntimeError):
                    clone.validate_guest(guest, expected_profile='server2008r2')
            guest = good_server2008r2_guest()
            del guest[key]
            with self.subTest(missing=key), self.assertRaisesRegex(RuntimeError, 'missing Server 2008 R2 runtime'):
                clone.validate_guest(guest, expected_profile='server2008r2')

    def test_server2008r2_runtime_never_replaces_cleanup_identity_or_seal_gates(self):
        changes = [('preseal_audit_passed', False), ('machine_sid', 'S-1-5-21-1-2-3'),
                   ('edition', 'ServerStandardEval'), ('build', '7601.1'), ('pending_reboot', ['RebootRequired']),
                   ('administrator_enabled', False), ('secret_files_present', ['C:\\Windows\\Panther\\unattend.xml'])]
        for key, value in changes:
            guest = good_server2008r2_guest()
            guest[key] = value
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                clone.validate_guest(guest, expected_profile='server2008r2')
        for field in ('certificate_present', 'https_listener_present', 'firewall_rule_present', 'basic_authentication'):
            guest = good_server2008r2_guest()
            guest['build_management'][field] = True
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                clone.validate_guest(guest, expected_profile='server2008r2')
        guest = good_server2008r2_guest()
        guest['seal']['passed'] = False
        with self.assertRaises(RuntimeError):
            clone.validate_guest(guest, expected_profile='server2008r2')

    def test_server2008r2_ie11_requires_actual_matching_source_and_clone_versions(self):
        for key, value in [('present', False), ('registry_version', '8.0.7601.1'),
                           ('file_version', '11.0.9600.1'), ('registry_version', None),
                           ('file_version', '11.x')]:
            for source in (False, True):
                guest = good_server2008r2_guest()
                evidence = guest['preseal_legacy_components'][0]['ie11'] if source else guest['legacy_ie11']
                evidence[key] = value
                with self.subTest(source=source, key=key, value=value), self.assertRaises(RuntimeError):
                    clone.validate_guest(guest, expected_profile='server2008r2')
        for field in ('legacy_ie11', 'preseal_legacy_components'):
            guest = good_server2008r2_guest()
            del guest[field]
            with self.subTest(missing=field), self.assertRaises(RuntimeError):
                clone.validate_guest(guest, expected_profile='server2008r2')

    def test_server2008r2_ie11_requires_one_exact_installed_source_component(self):
        original = good_server2008r2_guest()['preseal_legacy_components'][0]
        wrong_kb = dict(original, kb='KB0000000')
        absent = dict(original, installed=False)
        for rows in ([], [original, original], [wrong_kb], [absent], ['invalid']):
            guest = good_server2008r2_guest()
            guest['preseal_legacy_components'] = rows
            with self.subTest(rows=rows), self.assertRaises(RuntimeError):
                clone.validate_guest(guest, expected_profile='server2008r2')

    def test_delayed_winrm_startup_preserves_wait_and_running_transition(self):
        remote = FakeAPI([insider_winrm_startup(), insider_winrm_startup('Start Pending'),
                          insider_winrm_startup('Running')], master={'template': 1, 'name': 'moxpack-windows11-insider'})
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_verify(remote, Path(tmp) / 'audit.json')
        self.assertTrue(result['passed'])
        self.assertTrue(result['clone_removed'])
        self.assertEqual(remote.executions, 3)
        waits = result['winrm_startup_waits']
        self.assertEqual(len(waits), 1)
        self.assertEqual(waits[0]['before']['winrm_startup']['state'], 'Stopped')
        self.assertEqual(waits[0]['after']['winrm_startup']['state'], 'Running')
        self.assertEqual(waits[0]['timeout_seconds'], 180)
        with self.assertRaisesRegex(RuntimeError, 'startup audit is incomplete'):
            clone.validate_guest(insider_winrm_startup(), expected_profile='windows11-insider')

    def test_delayed_winrm_startup_cannot_bypass_final_policy_audit(self):
        ready = insider_winrm_startup('Running')
        ready['client_policy']['os_volume']['encryption_percentage'] = 1
        remote = FakeAPI([insider_winrm_startup(), ready], master={'template': 1, 'name': 'moxpack-windows11-insider'})
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / 'audit.json'
            with self.assertRaisesRegex(RuntimeError, 'not fully decrypted'):
                self.run_verify(remote, output)
            result = json.loads(output.read_text())
        self.assertFalse(result['passed'])
        self.assertTrue(result['clone_removed'])

    def test_delayed_winrm_startup_respects_180_seconds_and_original_deadline(self):
        for timeout in (600, 12):
            now = [0.0]
            remote = FakeAPI([insider_winrm_startup()], master={'template': 1, 'name': 'moxpack-windows11-insider'})
            def sleep(seconds):
                now[0] += seconds
            with self.subTest(timeout=timeout), tempfile.TemporaryDirectory() as tmp:
                output = Path(tmp) / 'audit.json'
                with patch.object(clone, 'request', side_effect=remote), \
                        patch.object(clone.time, 'monotonic', side_effect=lambda: now[0]), \
                        patch.object(clone.time, 'sleep', side_effect=sleep):
                    with self.assertRaises(TimeoutError):
                        clone.verify({'proxmox_node': 'pve', 'smoke_vmid': 100}, 9200, output, timeout=timeout)
                result = json.loads(output.read_text())
            self.assertEqual(now[0], min(timeout, 180))
            self.assertFalse(result['passed'])
            self.assertTrue(result['clone_removed'])
            self.assertNotIn('after', result['winrm_startup_waits'][0])

    def test_unrecognized_winrm_startup_states_fail_without_waiting(self):
        changes = [('state', 'Paused'), ('start_mode', 'Manual'), ('start_mode', 'Disabled'),
                   ('delayed_auto_start', 0), ('delayed_auto_start', True), ('exit_code', 5),
                   ('exit_code', 0), ('process_id', 10), ('boot_time', None), ('observed_at', None)]
        for key, value in changes:
            guest = insider_winrm_startup()
            guest['winrm_startup'][key] = value
            remote = FakeAPI([guest], master={'template': 1, 'name': 'moxpack-windows11-insider'})
            with self.subTest(key=key, value=value), tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(RuntimeError):
                    self.run_verify(remote, Path(tmp) / 'audit.json')
            self.assertEqual(remote.executions, 1)

    def test_winrm_wait_does_not_retry_a_later_guest_execution_failure(self):
        class FailedAfterWaitAPI(FakeAPI):
            def __call__(self, config, method, path, body=None):
                if '/agent/exec-status?' in path and self.executions == 2:
                    self.calls.append((method, path, copy.deepcopy(body)))
                    return {'exited': 1, 'exitcode': 1, 'err-data': 'Actual configuration query failure'}
                return super().__call__(config, method, path, body)
        remote = FailedAfterWaitAPI([insider_winrm_startup()], master={'template': 1, 'name': 'moxpack-windows11-insider'})
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / 'audit.json'
            with self.assertRaises(clone.GuestAuditError):
                self.run_verify(remote, output)
            result = json.loads(output.read_text())
        self.assertEqual(remote.executions, 2)
        self.assertFalse(result['passed'])
        self.assertTrue(result['clone_removed'])
        self.assertEqual(result['guest_execution_error']['err-data'], 'Actual configuration query failure')

    def test_winrm_wait_requires_matching_running_evidence(self):
        absent = good_insider_guest()
        rebooted = insider_winrm_startup('Running')
        rebooted['winrm_startup']['boot_time'] = '2026-12-03T21:02:00.0000000Z'
        for ready in (absent, rebooted):
            remote = FakeAPI([insider_winrm_startup(), ready], master={'template': 1, 'name': 'moxpack-windows11-insider'})
            with self.subTest(ready=ready.get('winrm_startup')), tempfile.TemporaryDirectory() as tmp:
                with self.assertRaisesRegex(RuntimeError, 'matching WinRM Running transition'):
                    self.run_verify(remote, Path(tmp) / 'audit.json')
            self.assertEqual(remote.executions, 2)

    def test_running_reply_arriving_after_startup_deadline_cannot_pass(self):
        now = [0.0]
        class LateReadyAPI(FakeAPI):
            def __call__(self, config, method, path, body=None):
                report = super().__call__(config, method, path, body)
                if '/agent/exec-status?' in path and self.executions == 2:
                    now[0] = 181
                return report
        remote = LateReadyAPI([insider_winrm_startup(), insider_winrm_startup('Running')],
                              master={'template': 1, 'name': 'moxpack-windows11-insider'})
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / 'audit.json'
            with patch.object(clone, 'request', side_effect=remote), \
                    patch.object(clone.time, 'monotonic', side_effect=lambda: now[0]), \
                    patch.object(clone.time, 'sleep', side_effect=lambda seconds: now.__setitem__(0, now[0] + seconds)):
                with self.assertRaisesRegex(TimeoutError, 'verification deadline'):
                    clone.verify({'proxmox_node': 'pve', 'smoke_vmid': 100}, 9200, output, timeout=600)
            result = json.loads(output.read_text())
        self.assertFalse(result['passed'])
        self.assertTrue(result['clone_removed'])
        self.assertNotIn('after', result['winrm_startup_waits'][0])

    def test_restored_versioned_template_names_preserve_profile_checks(self):
        cases = [
            ({'template': 1, 'name': 'moxpack-server2025-26100.33828-node-a',
              'tags': 'moxpack;server2025'}, good_guest()),
            ({'template': 1, 'name': 'moxpack-windows11-insider-29712.1013-node-b'}, good_insider_guest()),
            ({'template': 1, 'name': 'windows-template-on-node-c',
              'tags': 'retained;moxpack;windows11-insider'}, good_insider_guest()),
        ]
        for master, guest in cases:
            remote = FakeAPI([guest], master=master)
            with self.subTest(name=master['name']), tempfile.TemporaryDirectory() as tmp:
                report = self.run_verify(remote, Path(tmp) / 'audit.json')
                self.assertTrue(report['passed'])
                self.assertEqual(report['profile_id'], guest['profile_id'])
                if guest['profile_id'] == 'windows11-insider':
                    self.assertEqual(report['client_hardware']['clone_tpm_present'], False)

    def test_conflicting_or_unknown_template_profiles_never_mutate(self):
        identities = [
            {'name': 'moxpack-windows11-insider-29712.1013-node-a', 'tags': 'moxpack;server2025'},
            {'name': 'moxpack-server2025', 'tags': 'server2025;windows11-insider'},
            {'name': 'moxpack-server2025suffix', 'tags': 'moxpack;server2025'},
            {'name': 'moxpack-server9999', 'tags': 'moxpack;server2025'},
            {'name': 'unknown-template', 'tags': 'moxpack;server9999'},
            {'name': 'unknown-template', 'tags': 'server2025'},
            {'name': 'moxpack-server2025', 'tags': ['moxpack', 'server2025']},
        ]
        for identity in identities:
            remote = FakeAPI(master=dict(identity, template=1))
            with self.subTest(identity=identity), tempfile.TemporaryDirectory() as tmp, self.assertRaises(ValueError):
                self.run_verify(remote, Path(tmp) / 'audit.json')
            self.assertTrue(all(method == 'GET' for method, _, _ in remote.calls))

    def test_restored_insider_profile_still_requires_matching_guest_and_no_tpm(self):
        master = {'template': 1, 'name': 'moxpack-windows11-insider-29712.1013-node-b',
                  'tags': 'moxpack;windows11-insider'}
        remote = FakeAPI([good_guest()], master=master)
        with tempfile.TemporaryDirectory() as tmp, self.assertRaisesRegex(RuntimeError, 'profile does not match'):
            self.run_verify(remote, Path(tmp) / 'audit.json')
        master['tpmstate0'] = 'virtual-tpm'
        remote = FakeAPI([good_insider_guest()], master=master)
        with tempfile.TemporaryDirectory() as tmp, self.assertRaisesRegex(RuntimeError, 'virtual TPM'):
            self.run_verify(remote, Path(tmp) / 'audit.json')
        self.assertTrue(all(method == 'GET' for method, _, _ in remote.calls))

    def test_insider_master_with_any_tpm_device_is_rejected_before_mutation(self):
        for value in ('local-lvm:vm-9200-disk-1,version=v2.0', '', None, False):
            remote = FakeAPI(master={'template': 1, 'name': 'moxpack-windows11-insider', 'tpmstate0': value})
            with self.subTest(value=value), tempfile.TemporaryDirectory() as tmp, self.assertRaisesRegex(RuntimeError, 'virtual TPM'):
                self.run_verify(remote, Path(tmp) / 'audit.json')
            self.assertTrue(all(method == 'GET' for method, _, _ in remote.calls))

    def test_insider_clone_tpm_is_rejected_before_boot_or_final_acceptance(self):
        for changed_at in (1, 2):
            def change(identity, reads):
                if reads >= changed_at:
                    identity['tpmstate0'] = 'local-lvm:vm-100-disk-1,version=v2.0'
            remote = FakeAPI([good_insider_guest()], identity_change=change,
                             master={'template': 1, 'name': 'moxpack-windows11-insider'})
            with self.subTest(changed_at=changed_at), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / 'audit.json'
                with self.assertRaisesRegex(RuntimeError, 'virtual TPM'):
                    self.run_verify(remote, path)
                self.assertTrue(json.loads(path.read_text())['clone_removed'])
                self.assertFalse(json.loads(path.read_text())['passed'])
            if changed_at == 1:
                self.assertFalse(any(p.endswith('/status/start') for _, p, _ in remote.calls))

    def test_insider_source_tpm_added_during_clone_cannot_pass(self):
        class ChangedMasterAPI(FakeAPI):
            def __call__(self, config, method, path, body=None):
                result = super().__call__(config, method, path, body)
                if path == '/nodes/pve/qemu/9200/config' and self.executions:
                    result['tpmstate0'] = 'new-tpm'
                return result
        remote = ChangedMasterAPI([good_insider_guest()], master={'template': 1, 'name': 'moxpack-windows11-insider'})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'audit.json'
            with self.assertRaisesRegex(RuntimeError, 'virtual TPM'):
                self.run_verify(remote, path)
            self.assertTrue(json.loads(path.read_text())['clone_removed'])

    def test_insider_profile_cannot_skip_client_checks(self):
        for profile in (None, '', 'server2025', 'windows11', 'Windows11-Insider'):
            guest = good_guest()
            guest['profile_id'] = profile
            remote = FakeAPI([guest], master={'template': 1, 'name': 'moxpack-windows11-insider'})
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / 'audit.json'
                with self.assertRaisesRegex(RuntimeError, 'profile does not match'):
                    self.run_verify(remote, path)
                self.assertTrue(json.loads(path.read_text())['clone_removed'])

    def test_insider_each_client_policy_field_fails_closed(self):
        mutations = [('schema_version', True), ('schema_version', 2),
                     ('tpm_present', True), ('tpm_present', 0), ('tpm_present', None),
                     ('secure_boot_enabled', False), ('secure_boot_enabled', 1),
                     ('prevent_device_encryption', 0), ('prevent_device_encryption', True),
                     ('prevent_device_encryption', '1'), ('os_volume', None),
                     ('os_volume.mount_point', 'D:'), ('os_volume.volume_type', 'Data'),
                     ('os_volume.volume_status', 'FullyEncrypted'),
                     ('os_volume.encryption_percentage', 1), ('os_volume.encryption_percentage', False),
                     ('os_volume.protection_status', 'On'), ('os_volume.lock_status', 'Locked'),
                     ('os_volume.encryption_method', 'XtsAes128')]
        for field, value in mutations:
            guest = good_insider_guest()
            target = guest['client_policy']
            parts = field.split('.')
            for part in parts[:-1]:
                target = target[part]
            target[parts[-1]] = value
            with self.subTest(field=field, value=value), self.assertRaises(RuntimeError):
                clone.validate_guest(guest, expected_profile='windows11-insider')
        for missing in ('client_policy', 'preseal_client_policy'):
            guest = good_insider_guest()
            del guest[missing]
            with self.subTest(missing=missing), self.assertRaises(RuntimeError):
                clone.validate_guest(guest, expected_profile='windows11-insider')
        for missing in good_insider_guest()['client_policy']:
            guest = good_insider_guest()
            del guest['client_policy'][missing]
            with self.subTest(missing=missing), self.assertRaises(RuntimeError):
                clone.validate_guest(guest, expected_profile='windows11-insider')

    def test_insider_source_policy_cannot_be_repaired_only_after_audit(self):
        for field, value in [('tpm_present', True), ('secure_boot_enabled', False),
                             ('prevent_device_encryption', 0)]:
            guest = good_insider_guest()
            guest['preseal_client_policy'][field] = value
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                clone.validate_guest(guest, expected_profile='windows11-insider')

    def test_insider_can_decrypt_during_seal_but_clone_must_be_decrypted(self):
        guest = good_insider_guest()
        guest['preseal_client_policy']['os_volume'].update(volume_status='FullyEncrypted',
            encryption_percentage=100, encryption_method='XtsAes128')
        clone.validate_guest(guest, expected_profile='windows11-insider')
        guest['client_policy'] = copy.deepcopy(guest['preseal_client_policy'])
        with self.assertRaises(RuntimeError):
            clone.validate_guest(guest, expected_profile='windows11-insider')

    def test_server_profiles_remain_independent_of_insider_policy(self):
        for profile in ('server2012r2', 'server2016', 'server2019', 'server2022', 'server2025'):
            guest = good_guest()
            guest['profile_id'] = profile
            remote = FakeAPI([guest], master={'template': 1, 'name': 'moxpack-' + profile, 'tpmstate0': 'server-device'})
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as tmp:
                self.assertTrue(self.run_verify(remote, Path(tmp) / 'audit.json')['passed'])
            guest.pop('profile_id')
            with self.assertRaisesRegex(RuntimeError, 'profile does not match'):
                clone.validate_guest(guest, expected_profile=profile)

    def test_each_required_guest_proof_fails_closed(self):
        mutations = [
            ('seal.passed', False), ('seal.sysprep_exit_code', 1), ('seal.image_state', 'IMAGE_STATE_COMPLETE'),
            ('seal.audit_sha256', 'b' * 64), ('audit_sha256', ''), ('preseal_audit_passed', False),
            ('machine_sid', 'S-1-5-21-1-2-3'), ('machine_sid', None),
            ('seal.preseal_machine_sid', 'S-1-5-21-9-9-9'),
            ('build', '26100.1'), ('edition', 'ServerDatacenterEval'),
            ('first_boot.passed', False), ('first_boot.machine_sid', 'S-1-5-21-9-9-9'),
            ('first_boot.image_state', 'IMAGE_STATE_SPECIALIZE_RESEAL_TO_OOBE'),
            ('image_state', 'IMAGE_STATE_SPECIALIZE_RESEAL_TO_OOBE'),
            ('setup_in_progress', None), ('oobe_in_progress', 1),
            ('timezone', 'UTC'), ('system_locale', 'en-GB'),
            ('keyboard_layouts', ['00000409', '00000809']), ('autologon', '1'),
            ('pending_reboot', ['WindowsUpdate.RebootRequired']), ('pending_reboot', None),
            ('secret_files_present', ['C:\\Windows\\Panther\\unattend.xml']),
            ('administrator_enabled', False), ('temporary_oobe_account_present', True),
            ('seal.build_management.passed', False),
            ('seal.build_management.certificate_private_key_deleted', False),
            ('seal.build_management.certificate_thumbprint', '../Root'),
            ('seal.build_management.basic_authentication', True),
            ('build_management.certificate_thumbprint', 'B' * 40),
            ('build_management.certificate_present', True),
            ('build_management.https_listener_present', True),
            ('build_management.firewall_rule_present', True),
            ('build_management.basic_authentication', True),
            ('seal.build_management', None), ('build_management', None),
            ('seal.build_management', 'invalid'), ('build_management', 'invalid'),
        ]
        clone.validate_guest(good_guest(), expected_profile='server2025')
        for field, value in mutations:
            guest = good_guest()
            target = guest
            parts = field.split('.')
            for part in parts[:-1]:
                target = target[part]
            target[parts[-1]] = value
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                clone.validate_guest(guest, expected_profile='server2025')

    def test_old_seed_or_missing_cleanup_evidence_cannot_pass(self):
        for field in ('build_management', 'certificate_present', 'https_listener_present',
                      'firewall_rule_present', 'basic_authentication'):
            guest = good_guest()
            if field == 'build_management':
                del guest['seal'][field]
            else:
                del guest['build_management'][field]
            with self.subTest(missing=field), self.assertRaises(RuntimeError):
                clone.validate_guest(guest, expected_profile='server2025')

    def test_waits_for_oobe_and_delayed_first_boot_cleanup(self):
        pending = good_guest()
        pending.update(image_state='IMAGE_STATE_SPECIALIZE_RESEAL_TO_OOBE', setup_in_progress=1, first_boot=None)
        oobe_done = good_guest()
        oobe_done['first_boot'] = None
        remote = FakeAPI([pending, oobe_done, good_guest()])
        with tempfile.TemporaryDirectory() as tmp:
            self.assertTrue(self.run_verify(remote, Path(tmp) / 'audit.json')['passed'])
        self.assertEqual(remote.executions, 3)

    def test_first_boot_rename_queue_reboots_once_and_preserves_both_snapshots(self):
        before = good_guest()
        before.update(pending_reboot=['PendingFileRenameOperations'], pending_file_renames=['spool-driver-new', 'spool-driver'])
        after = good_guest()
        after['boot_time'] = '2026-12-03T21:02:00.0000000Z'
        remote = FakeAPI([before, before, after])
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_verify(remote, Path(tmp) / 'audit.json')
        self.assertTrue(result['passed'])
        self.assertTrue(result['clone_removed'])
        self.assertEqual(result['first_boot_reboot']['before'], before)
        self.assertEqual(result['first_boot_reboot']['after'], after)
        self.assertEqual(remote.executions, 3)
        self.assertEqual(len([p for _, p, _ in remote.calls if p.endswith('/status/reboot')]), 1)
        with self.assertRaises(RuntimeError):
            clone.validate_guest(before, expected_profile='server2025')

    def test_first_boot_reboot_never_hides_other_audit_failures(self):
        for field, value in [('edition', 'ServerDatacenterEval'), ('build', '26100.1'),
                             ('secret_files_present', ['secret']), ('timezone', 'UTC')]:
            before = good_guest()
            before.update(pending_reboot=['PendingFileRenameOperations'], pending_file_renames=['source', 'target'])
            before[field] = value
            remote = FakeAPI([before])
            with self.subTest(field=field), tempfile.TemporaryDirectory() as tmp, self.assertRaises(RuntimeError):
                self.run_verify(remote, Path(tmp) / 'audit.json')
            self.assertFalse(any(p.endswith('/status/reboot') for _, p, _ in remote.calls))

    def test_first_boot_reboot_requires_concrete_paired_queue_and_boot_evidence(self):
        cases = [dict(pending_file_renames=[]), dict(pending_file_renames=['source']),
                 dict(pending_file_renames=['', 'target']), dict(pending_file_renames=['source', None]),
                 dict(boot_time=None), dict(boot_time='unknown'),
                 dict(pending_reboot=['WindowsUpdate.RebootRequired']),
                 dict(pending_reboot=['PendingFileRenameOperations', 'unknown'])]
        for change in cases:
            before = good_guest()
            before.update(pending_reboot=['PendingFileRenameOperations'], pending_file_renames=['source', 'target'])
            before.update(change)
            remote = FakeAPI([before])
            with self.subTest(change=change), tempfile.TemporaryDirectory() as tmp, self.assertRaises(RuntimeError):
                self.run_verify(remote, Path(tmp) / 'audit.json')
            self.assertFalse(any(p.endswith('/status/reboot') for _, p, _ in remote.calls))

    def test_first_boot_reboot_does_not_repeat_if_pending_or_other_failure_remains(self):
        before = good_guest()
        before.update(pending_reboot=['PendingFileRenameOperations'], pending_file_renames=['source', 'target'])
        for change in [dict(pending_reboot=['PendingFileRenameOperations']), dict(build='26100.1'),
                       dict(boot_time='invalid'), dict(machine_sid='S-1-5-21-7-8-9',
                           first_boot={'schema_version': 1, 'passed': True, 'machine_sid': 'S-1-5-21-7-8-9', 'image_state': 'IMAGE_STATE_COMPLETE'})]:
            after = good_guest()
            after['boot_time'] = '2026-12-03T21:02:00.0000000Z'
            after.update(change)
            remote = FakeAPI([before, after])
            with self.subTest(change=change), tempfile.TemporaryDirectory() as tmp, self.assertRaises(RuntimeError):
                self.run_verify(remote, Path(tmp) / 'audit.json')
            self.assertEqual(len([p for _, p, _ in remote.calls if p.endswith('/status/reboot')]), 1)

    def test_first_boot_reboot_rechecks_owned_identity_before_mutation(self):
        before = good_guest()
        before.update(pending_reboot=['PendingFileRenameOperations'], pending_file_renames=['source', 'target'])
        def changed(identity, reads):
            if reads >= 2:
                identity['description'] = 'Another owner'
        remote = FakeAPI([before], identity_change=changed)
        with tempfile.TemporaryDirectory() as tmp, self.assertRaisesRegex(RuntimeError, 'identity changed'):
            self.run_verify(remote, Path(tmp) / 'audit.json')
        self.assertFalse(any(p.endswith('/status/reboot') for _, p, _ in remote.calls))
        self.assertFalse(any(method == 'DELETE' for method, _, _ in remote.calls))

    def test_first_boot_reboot_cannot_extend_original_deadline(self):
        before = good_guest()
        before.update(pending_reboot=['PendingFileRenameOperations'], pending_file_renames=['source', 'target'])
        remote = FakeAPI([before])
        now = [0.0]
        def sleep(duration): now[0] += duration
        with tempfile.TemporaryDirectory() as tmp, patch.object(clone, 'request', side_effect=remote), \
                patch.object(clone.time, 'monotonic', side_effect=lambda: now[0]), \
                patch.object(clone.time, 'sleep', side_effect=sleep):
            with self.assertRaises(TimeoutError):
                clone.verify({'proxmox_node': 'pve', 'smoke_vmid': 100}, 9200, Path(tmp) / 'audit.json', timeout=12)
        self.assertEqual(now[0], 12)
        self.assertEqual(len([p for _, p, _ in remote.calls if p.endswith('/status/reboot')]), 1)

    def test_oobe_reboot_restarts_snapshot_and_preserves_cleanup(self):
        pending = good_guest()
        pending.update(setup_in_progress=1, oobe_in_progress=1, first_boot=None)
        class RebootAPI(FakeAPI):
            def __call__(self, config, method, path, body=None):
                if '/agent/exec-status?' in path and self.executions == 2:
                    self.calls.append((method, path, copy.deepcopy(body)))
                    raise RuntimeError('Proxmox GET /agent/exec-status failed (500): QEMU guest agent is not running')
                return super().__call__(config, method, path, body)
        remote = RebootAPI([pending, pending, good_guest()])
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_verify(remote, Path(tmp) / 'audit.json')
        self.assertTrue(result['passed'])
        self.assertTrue(result['clone_removed'])
        self.assertEqual(remote.executions, 3)

    def test_agent_loss_old_pid_and_network_reset_retry_snapshot(self):
        failures = [
            RuntimeError('Proxmox GET /agent/exec-status failed (500): QEMU guest agent is not running'),
            RuntimeError('Proxmox GET /agent/exec-status failed (500): Agent error: PID lld does not exist'),
            RuntimeError('Proxmox GET /agent/exec-status failed (500): Agent error: PID 123 does not exist'),
            RuntimeError("Proxmox GET /agent/exec-status failed (500): VM 9253 qga command 'guest-exec-status' failed - got timeout"),
            ConnectionResetError('Connection reset by peer'),
            urllib.error.URLError(ConnectionResetError('Connection reset by peer')),
        ]
        for failure in failures:
            replies = [{'pid': 1}, failure, {'pid': 2}, {'exited': 1, 'exitcode': 0, 'out-data': '{}'}]
            with self.subTest(failure=str(failure)), patch.object(clone, 'request', side_effect=replies) as request, patch.object(clone.time, 'sleep'):
                self.assertEqual(clone.guest_snapshot({}, '/nodes/pve/qemu/100', clone.time.monotonic() + 10), {})
                self.assertEqual([call.args[1] for call in request.call_args_list], ['POST', 'GET', 'POST', 'GET'])

    def test_agent_loss_before_execution_is_retried(self):
        replies = [RuntimeError('QEMU guest agent is not running'), {'pid': 3},
                   {'exited': 1, 'exitcode': 0, 'out-data': '{}'}]
        with patch.object(clone, 'request', side_effect=replies), patch.object(clone.time, 'sleep'):
            self.assertEqual(clone.guest_snapshot({}, '/nodes/pve/qemu/100', clone.time.monotonic() + 10), {})

    def test_agent_retry_keeps_original_deadline(self):
        now = [0.0]
        error = RuntimeError('QEMU guest agent is not running')
        def sleep(duration):
            now[0] += duration
        with patch.object(clone, 'request', side_effect=error) as request, patch.object(clone.time, 'monotonic', side_effect=lambda: now[0]), patch.object(clone.time, 'sleep', side_effect=sleep):
            with self.assertRaisesRegex(TimeoutError, 'verification deadline'):
                clone.guest_snapshot({}, '/nodes/pve/qemu/100', 12)
        self.assertEqual(now[0], 12)
        self.assertEqual(request.call_count, 3)

    def test_auth_other_api_errors_and_missing_token_are_not_retried(self):
        failures = [RuntimeError('Proxmox GET /agent/exec-status failed (403): permission denied'),
                    RuntimeError("Proxmox GET /agent/exec-status failed (403): qga command 'guest-exec-status' failed - got timeout"),
                    RuntimeError('Proxmox GET /agent/exec-status failed (500): unexpected server failure'),
                    FileNotFoundError('Missing API token file')]
        forbidden = RuntimeError('QEMU guest agent is not running')
        forbidden.__cause__ = urllib.error.HTTPError('https://pve.invalid', 401, 'Unauthorized', {}, None)
        failures.append(forbidden)
        for failure in failures:
            with self.subTest(failure=str(failure)), patch.object(clone, 'request', side_effect=failure) as request, patch.object(clone.time, 'sleep') as sleep:
                with self.assertRaises(type(failure)):
                    clone.guest_snapshot({}, '/nodes/pve/qemu/100', clone.time.monotonic() + 10)
                self.assertEqual(request.call_count, 1)
                sleep.assert_not_called()

    def test_initial_ping_authorization_failure_fails_and_cleans_owned_clone(self):
        class DeniedPingAPI(FakeAPI):
            def __call__(self, config, method, path, body=None):
                if path.endswith('/agent/ping'):
                    raise RuntimeError('Proxmox POST /agent/ping failed (403): permission denied')
                return super().__call__(config, method, path, body)
        remote = DeniedPingAPI()
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / 'audit.json'
            with self.assertRaisesRegex(RuntimeError, 'permission denied'):
                self.run_verify(remote, output)
            self.assertTrue(json.loads(output.read_text())['clone_removed'])
        self.assertEqual(remote.executions, 0)

    def test_first_boot_failure_is_reported_and_clone_removed(self):
        guest = good_guest()
        guest['first_boot'].update(passed=False, error='answer cleanup failed')
        remote = FakeAPI([guest])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'audit.json'
            with self.assertRaisesRegex(RuntimeError, 'answer cleanup failed'):
                self.run_verify(remote, path)
            report = json.loads(path.read_text())
            self.assertFalse(report['passed'])
            self.assertTrue(report['clone_removed'])

    def test_rejects_changed_name_description_template_and_lock_before_cleanup(self):
        for changed in ({'name': 'another-vm'}, {'description': 'another owner'}, {'template': 1}, {'lock': 'clone'}):
            def change(identity, reads):
                if reads >= 2:
                    identity.update(changed)
            remote = FakeAPI(identity_change=change)
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / 'audit.json'
                with self.assertRaisesRegex(RuntimeError, 'cleanup failed'):
                    self.run_verify(remote, path)
                report = json.loads(path.read_text())
                self.assertFalse(report['passed'])
                self.assertIn('cleanup_error', report)
            self.assertFalse(any(method == 'DELETE' or path.endswith('/status/stop') for method, path, _ in remote.calls))

    def test_identity_is_rechecked_after_stop_before_delete(self):
        def change(identity, reads):
            if reads == 4:
                identity['description'] = 'ownership changed while stopping'
        remote = FakeAPI(identity_change=change)
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(RuntimeError, 'cleanup failed'):
                self.run_verify(remote, Path(tmp) / 'audit.json')
        self.assertTrue(any(path.endswith('/status/stop') for _, path, _ in remote.calls))
        self.assertFalse(any(method == 'DELETE' for method, _, _ in remote.calls))

    def test_lost_creation_response_only_cleans_up_exact_nonce_clone(self):
        remote = FakeAPI(lost_clone_response=True)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'audit.json'
            with self.assertRaisesRegex(OSError, 'Connection lost'):
                self.run_verify(remote, path)
            self.assertTrue(json.loads(path.read_text())['clone_removed'])
        self.assertFalse(any(path.endswith('/status/start') for _, path, _ in remote.calls))

    def test_creation_race_never_stops_or_deletes_another_vm(self):
        def change(identity, reads):
            identity['name'] = 'unrelated-workload'
            identity['description'] = 'belongs to another operation'
        remote = FakeAPI(lost_clone_response=True, identity_change=change)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'audit.json'
            with self.assertRaisesRegex(OSError, 'Connection lost'):
                self.run_verify(remote, path)
            self.assertIn('cleanup_error', json.loads(path.read_text()))
        self.assertFalse(any(method == 'DELETE' or path.endswith('/status/stop') for method, path, _ in remote.calls))

    def test_real_api_helper_sends_guest_command_as_json_array(self):
        api = sys.modules[clone.request.__module__]
        replies = [io.StringIO(json.dumps({'data': {'pid': 123}})),
                   io.StringIO(json.dumps({'data': {'exited': 1, 'exitcode': 0, 'out-data': '{}'}}))]
        config = {'proxmox_api_url': 'https://pve.example.test:8006/api2/json',
                  'proxmox_api_token_id': 'moxpack@pve!builder'}
        with patch.object(api, 'token_for', return_value='private-token'), patch.object(api.urllib.request, 'urlopen', side_effect=replies) as urlopen:
            clone.guest_snapshot(config, '/nodes/pve/qemu/100', clone.time.monotonic() + 10)
        outgoing = urlopen.call_args_list[0].args[0]
        self.assertEqual(outgoing.get_header('Content-type'), 'application/json')
        self.assertIsInstance(json.loads(outgoing.data)['command'], list)

    def test_real_api_delete_uses_query_parameters_without_a_body(self):
        api = sys.modules[clone.request.__module__]
        config = {'proxmox_api_url': 'https://pve.example.test:8006/api2/json',
                  'proxmox_api_token_id': 'moxpack@pve!builder'}
        with patch.object(api, 'token_for', return_value='private-token'), patch.object(api.urllib.request, 'urlopen', return_value=io.StringIO('{"data":"UPID:pve:delete"}')) as urlopen:
            clone.request(config, 'DELETE', '/nodes/pve/qemu/100?purge=1')
        outgoing = urlopen.call_args.args[0]
        self.assertEqual(outgoing.method, 'DELETE')
        self.assertEqual(outgoing.full_url, 'https://pve.example.test:8006/api2/json/nodes/pve/qemu/100?purge=1')
        self.assertIsNone(outgoing.data)

    def test_guest_output_must_be_complete_json_and_successful(self):
        reports = [
            {'exited': 1, 'exitcode': 1},
            {'exited': 1, 'exitcode': 0, 'out-truncated': 1, 'out-data': '{}'},
            {'exited': 1, 'exitcode': 0, 'out-data': 'not JSON'},
            {'exited': 1, 'exitcode': 0, 'out-data': '[]'},
        ]
        for report in reports:
            with self.subTest(report=report), patch.object(clone, 'request', side_effect=[{'pid': 1}, report]):
                with self.assertRaises(RuntimeError):
                    clone.guest_snapshot({}, '/nodes/pve/qemu/100', clone.time.monotonic() + 10)

    def test_failed_guest_execution_is_fatal_and_retains_private_diagnostics(self):
        report = {'exited': 1, 'exitcode': 1, 'signal': 0, 'out-data': 'partial audit',
                  'err-data': 'Private diagnostic: WinRM provider is unavailable',
                  'out-truncated': False, 'err-truncated': True}
        class FailedGuestAPI(FakeAPI):
            def __call__(self, config, method, path, body=None):
                if '/agent/exec-status?' in path:
                    self.calls.append((method, path, copy.deepcopy(body)))
                    return dict(report)
                return super().__call__(config, method, path, body)
        remote = FailedGuestAPI()
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / 'audit.json'
            with self.assertRaisesRegex(clone.GuestAuditError, 'exit code 1') as raised:
                self.run_verify(remote, output)
            receipt = json.loads(output.read_text())
            self.assertFalse(receipt['passed'])
            self.assertTrue(receipt['clone_removed'])
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            evidence = receipt['guest_execution_error']
            for key, value in report.items():
                self.assertEqual(evidence[key], value)
            self.assertFalse(evidence['err-data-capture-truncated'])
            self.assertNotIn('Private diagnostic', str(raised.exception))
        self.assertEqual(remote.executions, 1)

    def test_failed_guest_diagnostics_bound_bytes_and_preserve_full_hash(self):
        raw = ('\u20ac' * clone.GUEST_DIAGNOSTIC_BYTES).encode('utf-8')
        report = {'exited': 1, 'exitcode': 1, 'err-data': raw.decode('utf-8')}
        with patch.object(clone, 'request', side_effect=[{'pid': 1}, report]) as request:
            with self.assertRaises(clone.GuestAuditError) as raised:
                clone.guest_snapshot({}, '/nodes/pve/qemu/100', clone.time.monotonic() + 10)
        evidence = raised.exception.execution
        self.assertLessEqual(len(evidence['err-data'].encode('utf-8')), clone.GUEST_DIAGNOSTIC_BYTES)
        self.assertEqual(evidence['err-data-bytes'], len(raw))
        self.assertEqual(evidence['err-data-sha256'], hashlib.sha256(raw).hexdigest())
        self.assertTrue(evidence['err-data-capture-truncated'])
        self.assertNotIn('out-data', evidence)
        self.assertEqual(request.call_count, 2)

    def test_guest_signal_is_fatal_even_with_zero_exit_code(self):
        report = {'exited': 1, 'exitcode': 0, 'signal': 9, 'out-data': '{}'}
        with patch.object(clone, 'request', side_effect=[{'pid': 1}, report]) as request:
            with self.assertRaisesRegex(clone.GuestAuditError, 'terminated with signal 9') as raised:
                clone.guest_snapshot({}, '/nodes/pve/qemu/100', clone.time.monotonic() + 10)
        self.assertEqual(raised.exception.execution['signal'], 9)
        self.assertEqual(raised.exception.execution['exitcode'], 0)
        self.assertEqual(request.call_count, 2)

    def test_relative_token_path_uses_config_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'private/config.json'
            path.parent.mkdir()
            path.write_text(json.dumps({'token_file': 'api.token'}))
            with patch.object(clone, 'verify', return_value={'passed': True}) as verify, contextlib.redirect_stdout(io.StringIO()):
                clone.main(['--config', str(path), '--template', '9200', '--output', str(Path(tmp) / 'out.json')])
            self.assertEqual(verify.call_args[0][0]['token_file'], str((path.parent / 'api.token').resolve()))

    def test_non_template_never_mutates(self):
        for replies in ([{'template': 0, 'name': 'moxpack-test'}],
                        [{'template': 1, 'name': 'other-template'}]):
            with patch.object(clone, 'request', side_effect=replies) as request:
                with self.assertRaises((ValueError, RuntimeError)):
                    clone.verify({'proxmox_node': 'pve'}, 9200, Path('/unused'))
                self.assertTrue(all(call.args[1] == 'GET' for call in request.call_args_list))

    def test_reserved_smoke_id_rejects_any_cluster_guest_before_mutation(self):
        remote = FakeAPI(occupied=True)
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(RuntimeError, 'is occupied'):
                self.run_verify(remote, Path(tmp) / 'audit.json')
        self.assertTrue(all(method == 'GET' for method, _, _ in remote.calls))

    def test_invalid_or_overlapping_smoke_id_never_contacts_proxmox(self):
        for value in (99, 1000000000, 9200, 9205, True, '9206'):
            with self.subTest(value=value), patch.object(clone, 'request') as request:
                with self.assertRaises(ValueError):
                    clone.verify({'proxmox_node': 'pve', 'vmid_base': 9200, 'smoke_vmid': value}, 9200, Path('/unused'))
                request.assert_not_called()

    def test_default_smoke_id_uses_the_seventh_configured_id(self):
        remote = FakeAPI(smoke_vmid=9206)
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(clone, 'request', side_effect=remote), patch.object(clone.time, 'sleep'):
                report = clone.verify({'proxmox_node': 'pve', 'vmid_base': 9200}, 9200, Path(tmp) / 'audit.json')
        self.assertEqual(report['clone_vmid'], 9206)
        self.assertEqual(next(body['newid'] for _, path, body in remote.calls if path.endswith('/clone')), 9206)


class LegacySnapshotTests(unittest.TestCase):
    nonce = 'a' * 32
    prefix = '/nodes/pve/qemu/100'

    def capture(self, **changes):
        value = {'schema_version': 1, 'nonce': self.nonce, 'complete': True,
                 'identity': 'S-1-5-18', 'passed': True, 'exit_code': 0, 'output': '{"measured":true}'}
        value.update(changes)
        return {'content': base64.b64encode(json.dumps(value).encode()).decode()}

    def execute(self, response=None, report=None, cleanup=None, owner=None):
        replies = [{'pid': 11}, report or {'exited': 1, 'exitcode': 0},
                   response if response is not None else self.capture(),
                   {'pid': 12}, cleanup or {'exited': 1, 'exitcode': 0}]
        with patch.object(clone, 'request', side_effect=replies) as api, \
             patch.object(clone.secrets, 'token_hex', return_value=self.nonce):
            self.api = api
            self.owner = owner or Mock()
            return clone.guest_snapshot({}, self.prefix, clone.time.monotonic() + 20,
                                        profile='server2008r2', identity_check=self.owner)

    def test_production_script_is_encoded_bounded_and_keeps_child_exit(self):
        path, command = clone.legacy_capture_command(clone.GUEST_SCRIPT, self.nonce)
        self.assertEqual(command[:7], ['cmd.exe', '/d', '/c', 'start', '/wait', '/min', 'powershell.exe'])
        self.assertEqual(command[-3:], ['&', 'exit', '/b'])
        self.assertLess(len(' '.join(command)) + 2, 8000)
        loader = command[command.index('-Command') + 1]
        payload = re.search(r"FromBase64String\('([^']+)'\)", loader).group(1)
        script = gzip.decompress(base64.b64decode(payload)).decode()
        self.assertIn(clone.GUEST_SCRIPT, script)
        self.assertIn('[IO.FileMode]::CreateNew', script)
        self.assertIn('$acl.SetAccessRuleProtection($true,$false)', script)
        self.assertIn("'S-1-5-18','S-1-5-32-544'", script)
        self.assertIn(path, script)
        for invalid in ('../other', 'B' * 32, self.nonce + '&', '', None):
            with self.subTest(nonce=invalid), self.assertRaises(ValueError):
                clone.legacy_capture_command(clone.GUEST_SCRIPT, invalid)
        oversized = ''.join(hashlib.sha256(str(i).encode()).hexdigest() for i in range(600))
        with self.assertRaisesRegex(ValueError, 'command-line bound'):
            clone.legacy_capture_command(oversized, self.nonce)

    def test_fresh_capture_is_bounded_checked_and_removed_under_ownership(self):
        result = self.execute()
        self.assertTrue(result['measured'])
        proof = result['legacy_audit_transport']
        self.assertTrue(proof['capture_removed'])
        raw = base64.b64decode(self.capture()['content'])
        self.assertEqual(proof['capture_sha256'], hashlib.sha256(raw).hexdigest())
        self.assertEqual(proof['capture_bytes'], len(raw))
        self.assertEqual(self.owner.call_count, self.api.call_count)
        read = self.api.call_args_list[2].args[2]
        self.assertEqual(urllib.parse.parse_qs(urllib.parse.urlsplit(read).query)['count'],
                         [str(clone.LEGACY_CAPTURE_BYTES)])
        cleanup = self.api.call_args_list[3].args[3]['command']
        self.assertIn('del', cleanup)
        self.assertEqual(cleanup.count('C:\\ProgramData\\Moxpack\\clone-audit-' + self.nonce + '.json'), 2)
        self.assertNotIn('*', ' '.join(cleanup))

    def test_stale_partial_or_untrusted_capture_is_never_deleted(self):
        for changes in ({'nonce': 'b' * 32}, {'complete': False}, {'complete': 1},
                        {'identity': 'S-1-5-19'}, {'schema_version': True}):
            with self.subTest(changes=changes), self.assertRaisesRegex(clone.GuestAuditError, 'stale or incomplete'):
                self.execute(self.capture(**changes))
            self.assertEqual(self.api.call_count, 3)

    def test_invalid_oversized_or_truncated_capture_never_passes(self):
        responses = [{'content': '%%%'}, {'content': ''}, self.capture() | {'truncated': True},
                     {'content': base64.b64encode(b'x' * clone.LEGACY_CAPTURE_BYTES).decode()},
                     {'content': base64.b64encode(b'{').decode()}]
        for response in responses:
            with self.subTest(response=str(response)[:50]), self.assertRaises(clone.GuestAuditError):
                self.execute(response)
            self.assertEqual(self.api.call_count, 3)

    def test_child_failure_and_disagreeing_status_are_fatal_with_private_diagnostics(self):
        cases = [(self.capture(passed=False, exit_code=1, error='deliberate failure'),
                  {'exited': 1, 'exitcode': 1}),
                 (self.capture(), {'exited': 1, 'exitcode': 37}),
                 (self.capture(passed=False, exit_code=1), {'exited': 1, 'exitcode': 0}),
                 (self.capture(exit_code=True), {'exited': 1, 'exitcode': 0}),
                 (self.capture(), {'exited': 1, 'signal': 9}),
                 (self.capture(), {'exited': 1, 'exitcode': 0, 'out-truncated': True})]
        for response, report in cases:
            with self.subTest(report=report), self.assertRaises(clone.GuestAuditError) as error:
                self.execute(response, report)
            self.assertIn('out-data-sha256', error.exception.execution)
            self.assertEqual(self.api.call_count, 5)

    def test_failed_child_without_capture_preserves_observed_exit_code(self):
        with self.assertRaises(clone.GuestAuditError) as error:
            self.execute(RuntimeError('Agent error: file does not exist'), {'exited': 1, 'exitcode': 37})
        self.assertEqual(error.exception.execution['exitcode'], 37)
        self.assertEqual(self.api.call_count, 3)

    def test_invalid_guest_json_is_fatal_but_owned_capture_is_removed(self):
        for output in ('{', '[]', 'null', 3):
            with self.subTest(output=output), self.assertRaises(clone.GuestAuditError):
                self.execute(self.capture(output=output))
            self.assertEqual(self.api.call_count, 5)

    def test_cleanup_failure_or_changed_identity_invalidates_success(self):
        with self.assertRaisesRegex(clone.GuestAuditError, 'cleanup failed'):
            self.execute(cleanup={'exited': 1, 'exitcode': 1})
        owner = Mock(side_effect=[None, None, None, RuntimeError('Clone identity changed')])
        with self.assertRaisesRegex(clone.GuestAuditError, 'cleanup failed') as error:
            self.execute(owner=owner)
        self.assertIn('identity changed', error.exception.execution['capture_cleanup_error'])
        self.assertEqual(self.api.call_count, 3)

    def test_cleanup_transport_loss_cannot_turn_completed_failure_into_retry(self):
        for failed in (True, False):
            response = self.capture(passed=not failed, exit_code=int(failed), error='original audit error')
            replies = [{'pid': 11}, {'exited': 1, 'exitcode': int(failed)}, response,
                       RuntimeError('QEMU guest agent is not running')]
            with self.subTest(failed=failed), patch.object(clone, 'request', side_effect=replies) as api, \
                 patch.object(clone.secrets, 'token_hex', return_value=self.nonce), \
                 patch.object(clone.time, 'sleep') as sleep:
                with self.assertRaises(clone.GuestAuditError) as error:
                    clone.guest_snapshot({}, self.prefix, clone.time.monotonic() + 20,
                                          profile='server2008r2', identity_check=Mock())
                self.assertFalse(clone.transient_guest_agent_error(error.exception))
                self.assertIn('QEMU guest agent is not running', error.exception.execution['capture_cleanup_error'])
                self.assertEqual(error.exception.execution['exitcode'], int(failed))
                if failed:
                    self.assertIn('original audit error', error.exception.execution['out-data'])
                self.assertEqual(api.call_count, 4)
                sleep.assert_not_called()

    def test_wait_is_bounded_and_never_replays_a_running_command(self):
        now = [0.0]
        def sleep(seconds): now[0] += seconds
        def request(config, method, path, body=None):
            return {'pid': 11} if method == 'POST' else {'exited': False}
        with patch.object(clone, 'request', side_effect=request) as api, \
             patch.object(clone.time, 'monotonic', side_effect=lambda: now[0]), \
             patch.object(clone.time, 'sleep', side_effect=sleep):
            with self.assertRaisesRegex(TimeoutError, 'verification deadline'):
                clone.guest_snapshot({}, self.prefix, 3, profile='server2008r2', identity_check=Mock())
        self.assertEqual(now[0], 3)
        self.assertEqual(sum(call.args[1] == 'POST' for call in api.call_args_list), 1)

    def test_oobe_transport_retry_uses_a_new_nonce_and_keeps_the_deadline(self):
        second = 'b' * 32
        replies = [{'pid': 1}, RuntimeError('QEMU guest agent is not running'),
                   {'pid': 2}, {'exited': 1, 'exitcode': 0}, self.capture(nonce=second),
                   {'pid': 3}, {'exited': 1, 'exitcode': 0}]
        with patch.object(clone, 'request', side_effect=replies) as api, \
             patch.object(clone.secrets, 'token_hex', side_effect=[self.nonce, second]), \
             patch.object(clone.time, 'sleep'):
            result = clone.guest_snapshot({}, self.prefix, clone.time.monotonic() + 20,
                                          profile='server2008r2', identity_check=Mock())
        self.assertEqual(result['legacy_audit_transport']['nonce'], second)
        self.assertNotEqual(api.call_args_list[0].args[3], api.call_args_list[2].args[3])


if __name__ == '__main__':
    unittest.main()
