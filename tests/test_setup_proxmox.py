import contextlib
import importlib.util
import io
import json
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

MODULE = Path(__file__).resolve().parents[1] / 'tools' / 'setup_proxmox.py'
spec = importlib.util.spec_from_file_location('setup_proxmox', MODULE)
setup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(setup)
SECRET = 'never-print-this-private-api-token'


class FakeRemote:
    def __init__(self, *, users=None, pools=None, used=None, storage_type='lvmthin',
                 storage_active=True, fail_token_acl=False, missing_role=None):
        self.calls = []
        self.users = users or []
        self.pools = pools or []
        self.used = used or []
        self.storage_type = storage_type
        self.storage_active = storage_active
        self.fail_token_acl = fail_token_acl
        self.missing_role = missing_role

    def run(self, args, *, expect_json=False):
        self.calls.append(list(args))
        if args[:3] == ['pveum', 'user', 'list']:
            return [{'userid': user} for user in self.users]
        if args[:3] == ['pvesh', 'get', '/pools']:
            return [{'poolid': pool} for pool in self.pools]
        if args[:3] == ['pveum', 'role', 'list']:
            return [{'roleid': role} for role in setup.REQUIRED_ROLES if role != self.missing_role]
        if args[:3] == ['pvesh', 'get', '/nodes']:
            return [{'node': 'pve', 'status': 'online'}]
        if args[:3] == ['pvesh', 'get', '/nodes/pve/storage']:
            return [{'storage': 'local-lvm', 'active': self.storage_active,
                     'content': 'images,rootdir', 'type': self.storage_type},
                    {'storage': 'local', 'active': 1, 'content': 'iso,images', 'type': 'dir'}]
        if args[:3] == ['pvesh', 'get', '/nodes/pve/network']:
            return [{'iface': 'vmbr0', 'active': 1, 'type': 'bridge'}]
        if args[:3] == ['pvesh', 'get', '/cluster/resources']:
            return [{'vmid': value} for value in self.used]
        if args[:4] == ['pveum', 'user', 'token', 'add']:
            return {'full-tokenid': args[4] + '!' + args[5], 'value': SECRET}
        if self.fail_token_acl and '--tokens' in args:
            raise setup.SetupError('Simulated token ACL failure')
        return None

    def mutations(self):
        return [call for call in self.calls if call[:2] == ['pvesh', 'create'] or
                call[:3] in (['pveum', 'user', 'add'], ['pveum', 'acl', 'modify']) or
                call[:4] == ['pveum', 'user', 'token', 'add']]


class ProxmoxSetupTests(unittest.TestCase):
    def options(self, directory, *extra):
        return setup.parser().parse_args([
            '--ssh-target', 'root@pve.example.test', '--api-url',
            'https://pve.example.test:8006/api2/json', '--node', 'pve',
            '--state-dir', str(directory), *extra,
        ])

    def test_setup_writes_private_scoped_credentials_and_no_secret_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / 'state'
            remote = FakeRemote(used=[10000, 10002])
            result = setup.setup(self.options(state), remote)
            self.assertEqual(result['vmid_range'], [10003, 10016])
            self.assertEqual(result['smoke_vmid'], 10009)
            self.assertNotIn(SECRET, json.dumps(result))
            config = json.loads((state / 'config.json').read_text())
            self.assertEqual(config['proxmox_pool'], 'moxpack')
            self.assertEqual(config['proxmox_storage_format'], 'raw')
            self.assertEqual(config['smoke_vmid'], 10009)
            self.assertFalse(config['proxmox_skip_tls_verify'])
            self.assertNotIn('token_env', config)
            self.assertEqual(Path(config['token_file']).read_text().strip(), SECRET)
            self.assertNotIn(SECRET, (state / 'proxmox-setup-receipt.json').read_text())
            self.assertEqual(stat.S_IMODE(state.stat().st_mode), 0o700)
            for file in state.iterdir():
                self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
            acl = [call for call in remote.calls if call[:3] == ['pveum', 'acl', 'modify']]
            self.assertEqual(len(acl), 28)
            vm_acl = [call for call in acl if call[3].startswith('/vms/')]
            self.assertEqual({call[3] for call in vm_acl}, {'/vms/' + str(vmid) for vmid in [*range(10003, 10010), 10015, 10016]})
            self.assertEqual(len(vm_acl), 18)
            for call in acl:
                self.assertNotEqual(call[3], '/vms')
                self.assertNotIn('Administrator', call)
                self.assertNotIn('PVEAdmin', call)
                if call[3] == '/':
                    self.assertEqual(call[call.index('--roles') + 1], 'PVEAuditor')
            token = next(call for call in remote.calls if call[:4] == ['pveum', 'user', 'token', 'add'])
            self.assertEqual(token[token.index('--privsep') + 1], '1')

    def test_dry_run_does_not_write_or_mutate(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / 'state'
            remote = FakeRemote()
            result = setup.setup(self.options(state, '--dry-run'), remote)
            self.assertTrue(result['dry_run'])
            self.assertFalse(state.exists())
            self.assertEqual(remote.mutations(), [])

    def test_existing_user_or_pool_fails_before_mutations(self):
        for remote in (FakeRemote(users=['moxpack-builder@pve']), FakeRemote(pools=['moxpack'])):
            with tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(setup.SetupError):
                    setup.setup(self.options(Path(tmp) / 'state'), remote)
                self.assertEqual(remote.mutations(), [])

    def test_existing_output_and_symlink_are_never_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            target = state / 'keep-token'
            target.write_text('unchanged')
            (state / 'proxmox-api.token').symlink_to(target)
            remote = FakeRemote()
            with self.assertRaises(setup.SetupError):
                setup.setup(self.options(state), remote)
            self.assertEqual(remote.calls, [])
            self.assertEqual(target.read_text(), 'unchanged')

    def test_vmid_conflict_and_unavailable_storage_fail_before_mutation(self):
        for remote in (FakeRemote(used=[12003]), FakeRemote(used=[12006]), FakeRemote(storage_active=False),
                       FakeRemote(missing_role='PVESDNUser')):
            with tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(setup.SetupError):
                    setup.setup(self.options(Path(tmp) / 'state', '--vmid-base', '12000'), remote)
                self.assertEqual(remote.mutations(), [])

    def test_explicit_smoke_id_is_separate_and_granted_to_user_and_token(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = self.options(Path(tmp) / 'state', '--vmid-base', '12000', '--smoke-vmid', '15000')
            remote = FakeRemote(used=[12006])
            result = setup.setup(args, remote)
            self.assertEqual(result['vmid_range'], [12000, 12013])
            self.assertEqual(result['smoke_vmid'], 15000)
            acl = [call for call in remote.calls if call[:4] == ['pveum', 'acl', 'modify', '/vms/15000']]
            self.assertEqual(len(acl), 2)
            self.assertEqual({call[4] for call in acl}, {'--users', '--tokens'})
            self.assertTrue(all(call[call.index('--roles') + 1] == 'PVEVMAdmin' for call in acl))
            self.assertFalse(any('/vms/12006' in call for call in remote.calls))

    def test_smoke_overlap_occupied_id_and_out_of_range_fail_before_mutation(self):
        cases = [('12005', FakeRemote()), ('15000', FakeRemote(used=[15000])),
                 ('99', FakeRemote()), ('1000000000', FakeRemote())]
        for value, remote in cases:
            with self.subTest(smoke=value), tempfile.TemporaryDirectory() as tmp:
                args = self.options(Path(tmp) / 'state', '--vmid-base', '12000', '--smoke-vmid', value)
                with self.assertRaises(setup.SetupError):
                    setup.setup(args, remote)
                self.assertEqual(remote.mutations(), [])

    def test_automatic_selection_leaves_room_for_the_seventh_id(self):
        self.assertEqual(setup.choose_vmid_base([10006]), 10007)
        self.assertEqual(setup.choose_vmid_base([10006], smoke_vmid=15000), 10000)

    def test_sparse_templates_check_and_authorize_only_actual_ids(self):
        with patch.object(setup, 'PROFILE_OFFSETS', (0, 5, 12)):
            with self.assertRaises(setup.SetupError):
                setup.choose_vmid_base([12012], requested=12000)
            with self.assertRaises(setup.SetupError):
                setup.choose_vmid_base([], requested=12000, smoke_vmid=12012)
            self.assertEqual(setup.choose_vmid_base([12007], requested=12000), 12000)
            with tempfile.TemporaryDirectory() as tmp:
                remote = FakeRemote(used=[12001, 12007])
                result = setup.setup(self.options(Path(tmp) / 'state', '--vmid-base', '12000', '--smoke-vmid', '15000'), remote)
                self.assertEqual(result['template_vmids'], [12000, 12005, 12012])
                vm_acl = {call[3] for call in remote.calls
                          if call[:3] == ['pveum', 'acl', 'modify'] and call[3].startswith('/vms/')}
                self.assertEqual(vm_acl, {'/vms/12000', '/vms/12005', '/vms/12012', '/vms/15000'})
            with tempfile.TemporaryDirectory() as tmp, self.assertRaises(setup.SetupError):
                setup.validate_options(self.options(tmp, '--vmid-base', '999999988', '--smoke-vmid', '100'))

    def test_partial_failure_retains_private_token_and_incomplete_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / 'state'
            with self.assertRaises(setup.SetupError) as error:
                setup.setup(self.options(state), FakeRemote(fail_token_acl=True))
            self.assertNotIn(SECRET, str(error.exception))
            self.assertEqual((state / 'proxmox-api.token').read_text().strip(), SECRET)
            receipt = json.loads((state / 'proxmox-setup-receipt.json').read_text())
            self.assertFalse(receipt['complete'])
            self.assertTrue(receipt['token_saved'])
            self.assertFalse((state / 'config.json').exists())
            self.assertFalse((state / 'proxmox-setup.lock').exists())

    def test_invalid_identifiers_and_urls_never_connect(self):
        bad = [('--user', 'root@pam'), ('--pool', 'x;whoami'),
               ('--api-url', 'http://pve/api2/json'), ('--api-url', 'https://user:secret@pve/api2/json'),
               ('--ssh-target', '-oProxyCommand=touch'), ('--vmid-base', '99')]
        with tempfile.TemporaryDirectory() as tmp:
            for field, value in bad:
                remote = FakeRemote()
                with self.subTest(field=field), self.assertRaises(setup.SetupError):
                    setup.setup(self.options(Path(tmp) / 'state', field + '=' + value), remote)
                self.assertEqual(remote.calls, [])

    def test_cli_stdout_never_contains_the_token(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = io.StringIO()
            with patch.object(setup, 'SSH', return_value=FakeRemote()), contextlib.redirect_stdout(output):
                result = setup.main([
                    '--ssh-target=root@pve.example.test',
                    '--api-url=https://pve.example.test:8006/api2/json',
                    '--node=pve', '--state-dir=' + str(Path(tmp) / 'state'),
                ])
            self.assertEqual(result, 0)
            self.assertNotIn(SECRET, output.getvalue())
            self.assertIn('config.json', output.getvalue())

    def test_ssh_failure_never_echoes_captured_secret(self):
        remote = setup.SSH('root@pve.example.test')
        response = subprocess.CompletedProcess([], 1, stdout=SECRET, stderr=SECRET)
        with patch.object(subprocess, 'run', return_value=response) as run:
            with self.assertRaises(setup.SetupError) as error:
                remote.run(['pveum', 'user', 'token', 'add', 'moxpack@pve', 'builder'], expect_json=True)
            self.assertNotIn(SECRET, str(error.exception))
            self.assertIn('StrictHostKeyChecking=yes', run.call_args[0][0])

    def test_file_storage_defaults_and_shared_storage_acl_union(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = self.options(Path(tmp) / 'state', '--storage', 'local', '--dry-run')
            plan = setup.inspect_cluster(args, FakeRemote())
            self.assertEqual(plan['disk_format'], 'qcow2')
            storage = [(path, roles) for path, roles in plan['acl'] if path == '/storage/local']
            self.assertEqual(len(storage), 1)
            self.assertEqual(set(storage[0][1].split(',')), {'PVEDatastoreAdmin', 'PVEDatastoreUser'})


if __name__ == '__main__':
    unittest.main()
