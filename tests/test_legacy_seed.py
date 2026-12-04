"""Legacy bootstrap payload integrity and PS2 transport contracts."""
import base64
import hashlib
import importlib.util
import json
import re
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


build = module('legacy_build', 'tools/build.py')
resolve = module('legacy_resolve', 'patches/resolve.py')


class LegacySeedTests(unittest.TestCase):
    def test_2008_update_filter_fits_scheduler_environment_expansion_limit(self):
        hcl = (ROOT / 'windows/windows.pkr.hcl').read_text()
        match = re.search(r'update_filters\s*= var.profile_id == "server2008r2" \? '
                          r'\[\s*("[^\n]+")\s*\] : \[\s*("[^\n]+")\s*\]', hcl)
        self.assertIsNotNone(match)
        legacy, modern = (json.loads(value) for value in match.groups())
        # Modern profiles retain their original named-parameter expression.
        self.assertEqual(legacy.replace('Test-MoxpackUpdateIncluded $u ',
                                        'Test-MoxpackUpdateIncluded -Update $u -ProfileId ')
                         .replace("'${var.profile_id}' 'C:/", "'${var.profile_id}' -ManifestPath 'C:/"), modern)

        def action_arguments(update_filter):
            # Exact rgl/windows-update v0.18.6 encoding and Task 1.2 action.
            # Keep the UUID and output path lengths equal to the real plugin.
            quote = lambda value: "'" + value.replace("'", "''") + "'"
            criteria = "IsInstalled=0 and IsHidden=0 and Type='Software'"
            child = ('C:/Windows/Temp/packer-windows-update.ps1 -SearchCriteria '
                     + quote(criteria) + ' -Filters '
                     + quote(update_filter.replace('${var.profile_id}', 'server2008r2'))
                     + ' -UpdateLimit 30')
            encoded = base64.b64encode(child.encode('utf-16-le')).decode()
            arguments = ('/c PowerShell -ExecutionPolicy Bypass -OutputFormat Text -EncodedCommand '
                         + encoded + ' >%SYSTEMROOT%\\Temp\\packer-windows-update-'
                         + '00000000-0000-0000-0000-000000000000.out 2>&1')
            return arguments.replace('%SYSTEMROOT%', 'C:\\Windows')

        # Actual NT 6.1 task launch failed with 0x80070057 for the longer form;
        # the same long command without an environment variable launched.
        self.assertGreater(len(action_arguments(modern)), 1023)
        self.assertLessEqual(len(action_arguments(legacy)), 1023)
        self.assertRegex(hcl, r'windows-update\s*=\s*\{\s*version\s*= "= 0.18.6"')
        for kind, body in re.findall(r'\n  provisioner "([^"]+)" \{(.*?)\n  \}', hcl, re.S):
            if kind == 'windows-update':
                self.assertRegex(body, r'filters\s*= local.update_filters')
                self.assertRegex(body, r'update_limit\s*= 30')
                self.assertIn('search_criteria = "IsInstalled=0 and IsHidden=0 and Type=\'Software\'"', body)

    def test_ie11_platform_graphics_and_browser_have_separate_reboot_verified_stages(self):
        policy = json.loads((ROOT / 'patches/catalog.json').read_text())['profiles']['server2008r2']
        packages = {item['kb']: item for item in policy['packages']}
        expected = [('KB2670838', 'components-prerequisites'),
                    ('KB2834140', 'components-graphics'), ('KB2841134', 'components')]
        for kb, stage in expected:
            self.assertEqual(packages[kb]['stage'], stage)
        graphics = packages['KB2834140']
        self.assertEqual(graphics['catalog_update_id'], '5b73fcca-dde8-4542-a5fa-0b23ce19aaee')
        self.assertIsNone(graphics['minimum_build'])
        # Later rollups may supersede this QFE; final acceptance measures DLLs.
        self.assertNotIn('KB2834140', policy['required_kbs'])
        blocks = re.findall(r'\n  provisioner "([^"]+)" \{(.*?)\n  \}',
                            (ROOT / 'windows/windows.pkr.hcl').read_text(), re.S)
        starts = []
        for _, stage in expected:
            indexes = [i for i, (kind, body) in enumerate(blocks)
                       if kind == 'powershell' and re.search(r'-Stage ' + stage + r'"', body)]
            self.assertEqual(len(indexes), 1, stage)
            index = indexes[0]
            starts.append(index)
            install, restart, verify = blocks[index:index + 3]
            self.assertEqual([install[0], restart[0], verify[0]],
                             ['powershell', 'windows-restart', 'powershell'])
            for _, body in (install, restart, verify):
                self.assertRegex(body, r'except\s*= var.profile_id == "server2008r2" \? \[\] : \["proxmox-iso.windows"\]')
            self.assertIn('shutdown.exe /r /t 0', restart[1])
            self.assertRegex(restart[1], r'check_registry\s*= true')
            self.assertIn('-Stage ' + stage + ' -VerifyOnly', verify[1])
        self.assertEqual(starts, list(range(starts[0], starts[0] + 9, 3)))

    def seed(self, folder):
        seed = folder / 'seed'
        packages = seed / 'patches/packages'
        packages.mkdir(parents=True)
        items = []
        for identity, kind in [('KB4490628', 'msu'), ('dotnet48', 'exe'), ('wmf51', 'msu')]:
            name = identity + '_' + 'a' * 64 + '.' + kind
            content = identity.encode()
            (packages / name).write_bytes(content)
            items.append({'bootstrap_id': identity, 'stage': 'bootstrap', 'kind': kind,
                          'reboot_after': True, 'path': 'packages/' + name,
                          'sha256': hashlib.sha256(content).hexdigest()})
        bundle = {'profile_id': 'server2008r2', 'packages': items}
        transport = build.prepare_seed_payloads(seed)
        return seed, bundle, transport

    def test_ps2_manifest_uses_exact_transport_aliases_and_original_hashes(self):
        with tempfile.TemporaryDirectory() as folder:
            seed, bundle, transport = self.seed(Path(folder))
            build.prepare_legacy_bootstrap(seed, bundle, transport)
            root = ET.parse(seed / 'legacy-bootstrap.xml').getroot()
            self.assertEqual(root.attrib, {'schema_version': '1', 'profile_id': 'server2008r2'})
            self.assertEqual([p.get('id') for p in root], ['KB4490628', 'dotnet48', 'wmf51'])
            for node, item in zip(root, bundle['packages']):
                source = seed / node.get('path').replace('\\', '/')
                self.assertTrue(node.get('path').startswith('payload\\'))
                self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(), item['sha256'])
            self.assertEqual((seed / 'legacy-bootstrap.xml').stat().st_mode & 0o777, 0o600)

    def test_seed_rejects_tamper_executable_substitution_and_missing_final_reboot(self):
        for change in ('tamper', 'exe', 'reboot', 'order'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as folder:
                seed, bundle, transport = self.seed(Path(folder))
                if change == 'tamper':
                    (seed / transport['files'][0]['alias']).write_bytes(b'changed')
                elif change == 'exe':
                    bundle['packages'][0]['kind'] = 'exe'
                elif change == 'reboot':
                    bundle['packages'][-1]['reboot_after'] = False
                else:
                    bundle['packages'].reverse()
                with self.assertRaises(ValueError):
                    build.prepare_legacy_bootstrap(seed, bundle, transport)
                self.assertFalse((seed / 'legacy-bootstrap.xml').exists())

    def archive(self, folder, *, duplicate=False, wrong_hash=False):
        archive = folder / '_archives/wmf.zip'
        archive.parent.mkdir()
        content = b'pinned-msu'
        with zipfile.ZipFile(archive, 'w') as stream:
            stream.writestr('payload.msu', content)
            stream.writestr('../not-extracted', b'never extracted')
            if duplicate:
                stream.writestr('payload.msu', content)
        package = {'kb': 'KB3191566', 'stage': 'bootstrap', 'bootstrap_id': 'wmf51', 'reboot_after': True,
                   'archive': {'filename': 'wmf.zip', 'member': 'payload.msu',
                               'url': 'https://download.microsoft.com/wmf.zip',
                               'sha256': hashlib.sha256(archive.read_bytes()).hexdigest(),
                               'bytes': archive.stat().st_size, 'member_bytes': len(content),
                               'member_sha256': 'a' * 64 if wrong_hash else hashlib.sha256(content).hexdigest()}}
        return package

    def test_pinned_zip_extracts_only_exact_member_without_network_for_verified_cache(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            package = self.archive(folder)
            with patch.object(resolve, 'request', side_effect=AssertionError('unexpected network')):
                entry = resolve.pinned_archive_package(package, folder / 'server2008r2')
                resolve.pinned_archive_package(package, folder / 'server2008r2')
            self.assertEqual((folder / 'server2008r2' / entry['path']).read_bytes(), b'pinned-msu')
            self.assertFalse((folder / 'not-extracted').exists())

    def test_pinned_zip_rejects_duplicate_member_wrong_hash_and_wrong_host(self):
        for change in ('duplicate', 'hash', 'host', 'path'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as folder:
                folder = Path(folder)
                package = self.archive(folder, duplicate=change == 'duplicate', wrong_hash=change == 'hash')
                if change == 'host':
                    package['archive']['url'] = 'https://example.com/wmf.zip'
                if change == 'path':
                    package['archive']['member'] = '../payload.msu'
                with self.assertRaises(ValueError):
                    resolve.pinned_archive_package(package, folder / 'server2008r2')
                self.assertFalse((folder / 'server2008r2/packages/payload.msu').exists())


if __name__ == '__main__':
    unittest.main()
