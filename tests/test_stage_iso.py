"""Media staging tests with mocked SSH/downloads and isolated publication checks."""
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('moxpack_stage_iso', ROOT / 'tools/stage_iso.py')
stage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stage)
PAYLOAD = b'fixture ISO bytes\x00\xff'
CHECKSUM = {'sha256': hashlib.sha256(PAYLOAD).hexdigest(), 'bytes': len(PAYLOAD)}


class FakeSSH:
    def __init__(self, *, node='pve', existing=None, corrupt=False, inactive=False, on_upload=None):
        self.calls = []
        self.node = node
        self.existing = existing
        self.corrupt = corrupt
        self.inactive = inactive
        self.on_upload = on_upload

    def run(self, command, *, source=None):
        self.calls.append(copy.deepcopy(command))
        if command == ['hostname', '-s']:
            return self.node
        if command[0] == 'pvesh':
            return json.dumps([{'storage': 'local', 'active': not self.inactive, 'content': 'iso,backup'}])
        if command[0] == 'pvesm':
            return '/var/lib/vz/template/iso/' + command[2].split(':iso/')[1]
        if command[:2] == ['python3', '-c']:
            arg = json.loads(command[3])
            if arg['operation'] == 'inspect':
                return json.dumps(self.existing)
            if arg['operation'] == 'upload':
                payload = source.read()
                self.existing = {'sha256': hashlib.sha256(payload).hexdigest(), 'bytes': len(payload)}
                if self.corrupt:
                    self.existing['sha256'] = '0' * 64
                if self.on_upload:
                    self.on_upload()
                return '{"published":true}'
        raise AssertionError(command)

    def uploads(self):
        return [command for command in self.calls if command[0] == 'python3' and json.loads(command[3])['operation'] == 'upload']


class Download(io.BytesIO):
    def geturl(self):
        return stage.ARCHIVE + 'fixture/fixture.iso'


class MediaStagingTests(unittest.TestCase):
    def fixture(self, directory, *extra):
        config = directory / 'config.json'
        value = json.loads((ROOT / 'config.example.json').read_text())
        value['token_file'] = 'private-api.token'
        config.write_text(json.dumps(value))
        iso = directory / 'local $(do-not-execute); ISO.iso'
        iso.write_bytes(PAYLOAD)
        args = stage.parser().parse_args([
            '--config', str(config), '--profile', 'server2025', '--source', str(iso),
            '--ssh-target', 'root@pve.example.test', *extra,
        ])
        return args, config, value

    def test_verified_stage_updates_only_selected_media_and_private_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            args, config, before = self.fixture(Path(tmp), '--image-name', 'Windows Server <2025>')
            remote = FakeSSH()
            report = stage.stage(args, remote)
            after = json.loads(config.read_text())
            self.assertEqual(report['sha256'], CHECKSUM['sha256'])
            self.assertEqual(len(remote.uploads()), 1)
            self.assertFalse(report['reused'])
            self.assertEqual(after['media']['server2025']['image_name'], 'Windows Server <2025>')
            self.assertEqual(after['media']['server2025']['iso_file'], report['iso_file'])
            after['media']['server2025'] = before['media']['server2025']
            self.assertEqual(after, before)
            self.assertNotIn('private-api.token', json.dumps(report))
            self.assertEqual(config.stat().st_mode & 0o777, 0o600)
            self.assertFalse(config.with_name('config.json.stage.lock').exists())

    def test_existing_identical_iso_is_reused_without_upload(self):
        with tempfile.TemporaryDirectory() as tmp:
            args, _, _ = self.fixture(Path(tmp))
            remote = FakeSSH(existing=CHECKSUM)
            self.assertTrue(stage.stage(args, remote)['reused'])
            self.assertEqual(remote.uploads(), [])

    def test_wrong_node_inactive_storage_and_conflicting_media_preserve_config(self):
        cases = [FakeSSH(node='other-node'), FakeSSH(inactive=True),
                 FakeSSH(existing={'sha256': 'b' * 64, 'bytes': len(PAYLOAD)})]
        for remote in cases:
            with self.subTest(remote=remote), tempfile.TemporaryDirectory() as tmp:
                args, config, _ = self.fixture(Path(tmp))
                original = config.read_bytes()
                with self.assertRaises(stage.StageError):
                    stage.stage(args, remote)
                self.assertEqual(config.read_bytes(), original)
                self.assertEqual(remote.uploads(), [])
                self.assertFalse(config.with_name('config.json.stage.lock').exists())

    def test_local_and_destination_hash_failures_preserve_config(self):
        for extra, remote in [(['--sha256', 'f' * 64], FakeSSH()), ([], FakeSSH(corrupt=True))]:
            with tempfile.TemporaryDirectory() as tmp:
                args, config, _ = self.fixture(Path(tmp), *extra)
                original = config.read_bytes()
                with self.assertRaises(stage.StageError):
                    stage.stage(args, remote)
                self.assertEqual(config.read_bytes(), original)
                if extra:
                    self.assertEqual(remote.uploads(), [])

    def test_concurrent_configuration_change_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            args, config, _ = self.fixture(Path(tmp))
            remote = FakeSSH(on_upload=lambda: config.write_text('{"external_edit":true}'))
            with self.assertRaisesRegex(stage.StageError, 'Configuration changed'):
                stage.stage(args, remote)
            self.assertEqual(json.loads(config.read_text()), {'external_edit': True})
            self.assertEqual(remote.existing, CHECKSUM)

    def test_symlink_configuration_and_existing_lock_fail_before_ssh(self):
        with tempfile.TemporaryDirectory() as tmp:
            args, config, _ = self.fixture(Path(tmp))
            linked = Path(tmp) / 'linked.json'
            linked.symlink_to(config)
            args.config = linked
            remote = FakeSSH()
            with self.assertRaises(stage.StageError):
                stage.stage(args, remote)
            args.config = config
            config.with_name('config.json.stage.lock').write_text('another process')
            with self.assertRaises(stage.StageError):
                stage.stage(args, remote)
            self.assertEqual(remote.calls, [])

    def test_ssh_arguments_preserve_literal_data_and_strict_host_checking(self):
        with tempfile.TemporaryDirectory() as tmp:
            args, _, _ = self.fixture(Path(tmp), '--jump', 'root@bastion.example.test')
            remote = stage.SSH(args)
            command = ['python3', '-c', 'print("literal")', json.dumps({'path': '/tmp/$(no); quote\' file'})]
            response = subprocess.CompletedProcess([], 0, stdout=b'{}', stderr=b'')
            with patch.object(stage.subprocess, 'run', return_value=response) as run:
                remote.run(command)
            argv = run.call_args.args[0]
            self.assertEqual(shlex.split(argv[-1]), command)
            self.assertIn('StrictHostKeyChecking=yes', argv)
            self.assertIn('root@bastion.example.test', argv)
            self.assertNotIn('shell', run.call_args.kwargs)

    def test_private_known_hosts_is_passed_without_relaxing_host_checking(self):
        with tempfile.TemporaryDirectory() as tmp:
            known_hosts = Path(tmp) / 'verified host keys'
            known_hosts.write_text('pve.example.test ssh-ed25519 verified-fixture-key\n')
            args, _, _ = self.fixture(Path(tmp), '--known-hosts', str(known_hosts))
            stage.validate_options(args)
            remote = stage.SSH(args)
            self.assertIn('UserKnownHostsFile="' + str(known_hosts.resolve()) + '"', remote.prefix)
            self.assertIn('StrictHostKeyChecking=yes', remote.prefix)
            self.assertNotIn('StrictHostKeyChecking=no', remote.prefix)
            self.assertEqual(known_hosts.read_text(), 'pve.example.test ssh-ed25519 verified-fixture-key\n')

    def test_missing_known_hosts_fails_before_connecting_or_changing_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            args, config, _ = self.fixture(Path(tmp), '--known-hosts', str(Path(tmp) / 'missing'))
            before = config.read_bytes()
            remote = FakeSSH()
            with self.assertRaisesRegex(stage.StageError, 'verified SSH host keys'):
                stage.stage(args, remote)
            self.assertEqual(remote.calls, [])
            self.assertEqual(config.read_bytes(), before)

    def test_virtio_download_is_cached_and_pin_enforced(self):
        with tempfile.TemporaryDirectory() as tmp:
            pin = ('fixture.iso', stage.ARCHIVE + 'fixture/fixture.iso', CHECKSUM['sha256'])
            with patch.object(stage, 'STATE', Path(tmp)), patch.object(stage, 'pinned_virtio', return_value=pin), patch.object(stage.urllib.request, 'urlopen', return_value=Download(PAYLOAD)) as fetch:
                first = stage.fetch_virtio('modern')
                second = stage.fetch_virtio('modern')
                self.assertEqual(first, second)
                self.assertEqual(first.read_bytes(), PAYLOAD)
                self.assertEqual(first.stat().st_mode & 0o777, 0o600)
                self.assertEqual(fetch.call_count, 1)
                first.write_bytes(b'different existing file')
                with self.assertRaises(stage.StageError):
                    stage.fetch_virtio('modern')
                self.assertEqual(first.read_bytes(), b'different existing file')

    def test_bad_download_is_never_published(self):
        with tempfile.TemporaryDirectory() as tmp:
            pin = ('fixture.iso', stage.ARCHIVE + 'fixture/fixture.iso', CHECKSUM['sha256'])
            with patch.object(stage, 'STATE', Path(tmp)), patch.object(stage, 'pinned_virtio', return_value=pin), patch.object(stage.urllib.request, 'urlopen', return_value=Download(b'HTML access-denied page')):
                with self.assertRaises(stage.StageError):
                    stage.fetch_virtio('legacy')
            self.assertEqual(list((Path(tmp) / 'media').iterdir()), [])

    def test_virtio_updates_driver_entry_and_rejects_unpinned_local_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            args, config, before = self.fixture(Path(tmp))
            args.profile = None
            args.virtio = 'legacy'
            with patch.object(stage, 'pinned_virtio', return_value=('fixture.iso', 'https://unused', CHECKSUM['sha256'])):
                report = stage.stage(args, FakeSSH())
            after = json.loads(config.read_text())
            self.assertEqual(after['media'], before['media'])
            self.assertEqual(after['virtio']['modern'], before['virtio']['modern'])
            self.assertEqual(after['virtio']['legacy']['iso_file'], report['iso_file'])
            remote = FakeSSH()
            with self.assertRaisesRegex(stage.StageError, 'VirtIO ISO does not match'):
                stage.stage(args, remote)
            self.assertEqual(remote.uploads(), [])

    def run_remote_file(self, path, payload=PAYLOAD, expected=CHECKSUM, operation='upload'):
        argument = {'operation': operation, 'path': str(path), **expected}
        return subprocess.run([sys.executable, '-c', stage.REMOTE_FILE, json.dumps(argument)],
                              input=payload, capture_output=True)

    def test_embedded_remote_script_atomically_publishes_and_verifies_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ('moxpack-server2025-' + CHECKSUM['sha256'][:16] + '.iso')
            published = self.run_remote_file(path)
            self.assertEqual(published.returncode, 0, published.stderr)
            self.assertEqual(path.read_bytes(), PAYLOAD)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(self.run_remote_file(path).returncode, 0)
            report = self.run_remote_file(path, operation='inspect')
            self.assertEqual(json.loads(report.stdout), CHECKSUM)
            self.assertEqual(list(Path(tmp).iterdir()), [path])

    def test_embedded_remote_script_rejects_corruption_conflicts_and_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ('moxpack-server2025-' + CHECKSUM['sha256'][:16] + '.iso')
            self.assertNotEqual(self.run_remote_file(path, payload=b'partial upload').returncode, 0)
            self.assertEqual(list(Path(tmp).iterdir()), [])
            path.write_bytes(b'unrelated media')
            self.assertNotEqual(self.run_remote_file(path).returncode, 0)
            self.assertEqual(path.read_bytes(), b'unrelated media')
            path.unlink()
            other = Path(tmp) / 'other.iso'
            other.write_bytes(b'do not replace')
            path.symlink_to(other)
            self.assertNotEqual(self.run_remote_file(path).returncode, 0)
            self.assertTrue(path.is_symlink())
            self.assertEqual(other.read_bytes(), b'do not replace')


if __name__ == '__main__':
    unittest.main()
