"""Tests of secret handling, profile boundaries, and UUP bundle integration."""
import hashlib
import importlib.util
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import tempfile
import unittest
import urllib.parse
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('moxpack_build', ROOT / 'tools/build.py')
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)


class BuildTests(unittest.TestCase):
    @staticmethod
    def authorized_api(config, path):
        if path == '/cluster/resources?type=vm':
            return []
        target = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)['path'][0]
        # Zero is a propagation flag, not denied access to this exact VM ID.
        return {target:{'VM.Allocate':0,'VM.Config.Options':0}}

    def test_profile_matrix_is_exact_and_rejects_misspellings(self):
        self.assertEqual(set(build.selected(['all'])), {'server2003r2','server2008r2','server2012r2','server2016','server2019','server2022','server2025','windows11-insider'})
        with self.assertRaises(ValueError):
            build.selected(['server2008'])
        with self.assertRaises(ValueError):
            build.selected(['server2025','server2025'])

    def test_private_output_permissions_and_redaction(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'credentials.json'
            build.private_json(path, {'password':'private-password'})
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(build.redact('token=SECRET key=AAAAA-BBBBB-CCCCC-DDDDD-EEEEE', ['SECRET']), 'token=[REDACTED] key=[PRODUCT-KEY]')

    @unittest.skipUnless(os.name == 'posix' and hasattr(socket, 'AF_UNIX'), 'Unix socket regression')
    def test_long_packer_tmpdir_binds_socket_and_keeps_payload_on_run_filesystem(self):
        with tempfile.TemporaryDirectory(prefix='moxpack-test-', dir='/tmp') as directory:
            run = Path(directory) / ('long-run-' + 'x' * 100)
            run.mkdir()
            socket_name = 'packer-plugin1780811921'
            self.assertGreater(len(str(run / 'tmp' / socket_name).encode('utf-8')), 108)
            with build.packer_tmpdir(run) as temporary:
                alias = temporary
                self.assertTrue(alias.is_symlink())
                self.assertEqual(alias.parent.parent, Path('/tmp'))
                self.assertEqual(stat.S_IMODE(alias.parent.stat().st_mode), 0o700)
                self.assertEqual(alias.parent.stat().st_uid, os.getuid())
                self.assertEqual(os.readlink(alias), str(run / 'tmp'))
                (alias / 'seed.iso').write_bytes(b'retained seed payload')
                self.assertEqual((alias / 'seed.iso').stat().st_dev, (run / 'tmp').stat().st_dev)
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                    listener.bind(str(alias / socket_name))
                    self.assertTrue(stat.S_ISSOCK((run / 'tmp' / socket_name).stat().st_mode))
            self.assertFalse(os.path.lexists(alias))
            self.assertFalse(alias.parent.exists())
            self.assertEqual((run / 'tmp/seed.iso').read_bytes(), b'retained seed payload')
            self.assertTrue((run / 'tmp' / socket_name).exists())

    @unittest.skipUnless(os.name == 'posix', 'POSIX path selection')
    def test_short_packer_tmpdir_is_unchanged_and_uses_no_alias(self):
        with tempfile.TemporaryDirectory(prefix='mp-', dir='/tmp') as directory:
            run = Path(directory)
            with patch.object(build.tempfile, 'mkdtemp', side_effect=AssertionError('Alias unnecessary')):
                with build.packer_tmpdir(run) as temporary:
                    self.assertEqual(temporary, run / 'tmp')
                    self.assertFalse(temporary.is_symlink())
                    self.assertEqual(stat.S_IMODE(temporary.stat().st_mode), 0o700)
            self.assertTrue(temporary.is_dir())

    @unittest.skipUnless(os.name == 'posix', 'UTF-8 Unix socket budget')
    def test_packer_tmpdir_counts_utf8_bytes(self):
        with tempfile.TemporaryDirectory(prefix='mp-', dir='/tmp') as directory:
            run = Path(directory) / ('é' * 27)
            run.mkdir()
            text = str(run / 'tmp')
            self.assertLessEqual(len(text) + build.PACKER_SOCKET_SUFFIX_BYTES, build.PACKER_SOCKET_PATH_BYTES)
            self.assertGreater(len(text.encode('utf-8')) + build.PACKER_SOCKET_SUFFIX_BYTES, build.PACKER_SOCKET_PATH_BYTES)
            with build.packer_tmpdir(run) as temporary:
                self.assertTrue(temporary.is_symlink())
                self.assertEqual(temporary.resolve(), (run / 'tmp').resolve())

    @unittest.skipUnless(os.name == 'posix', 'POSIX alias cleanup')
    def test_failed_packer_work_removes_alias_but_preserves_run_temp(self):
        with tempfile.TemporaryDirectory(prefix='mp-', dir='/tmp') as directory:
            run = Path(directory) / ('x' * 100)
            run.mkdir()
            with self.assertRaisesRegex(RuntimeError, 'original Packer failure'):
                with build.packer_tmpdir(run) as temporary:
                    alias = temporary
                    (alias / 'partial.iso').write_bytes(b'partial diagnostic payload')
                    raise RuntimeError('original Packer failure')
            self.assertFalse(alias.parent.exists())
            self.assertEqual((run / 'tmp/partial.iso').read_bytes(), b'partial diagnostic payload')

    @unittest.skipUnless(os.name == 'posix', 'POSIX alias ownership')
    def test_packer_tmpdir_never_deletes_replaced_alias_or_its_target(self):
        with tempfile.TemporaryDirectory(prefix='mp-', dir='/tmp') as directory:
            run = Path(directory) / ('x' * 100)
            run.mkdir()
            foreign = Path(directory) / 'foreign'
            foreign.mkdir()
            (foreign / 'preserved').write_bytes(b'foreign payload')
            alias = None
            try:
                with self.assertRaisesRegex(RuntimeError, 'alias ownership changed'):
                    with build.packer_tmpdir(run) as temporary:
                        alias = temporary
                        alias.unlink()
                        alias.symlink_to(foreign)
                self.assertTrue(alias.is_symlink())
                self.assertEqual((foreign / 'preserved').read_bytes(), b'foreign payload')
                self.assertTrue((run / 'tmp').is_dir())
            finally:
                if alias is not None:
                    alias.unlink()
                    alias.parent.rmdir()

    def test_media_requires_checksum_and_unambiguous_iso_volume(self):
        for entry in ({'iso_file':'local:iso/windows.iso'}, {'iso_file':'/tmp/windows.iso','sha256':'a'*64}, {'iso_file':'local:iso/../windows.iso','sha256':'a'*64}):
            with self.assertRaises(ValueError):
                build.validate_media(entry, 'test')
        build.validate_media({'iso_file':'local:iso/windows.iso','sha256':'a'*64}, 'test')

    def test_insider_bundle_becomes_the_actual_install_bundle(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            supplement, destination = directory/'uup', directory/'patches'
            (supplement/'packages').mkdir(parents=True)
            payload = b'fixture-uup-cumulative-update'
            (supplement/'packages/update.msu').write_bytes(payload)
            manifest = {'schema_version':1,'profile_id':'windows11-insider','minimum_build':'29712.1013','packages':[{'path':'packages/update.msu','sha256':hashlib.sha256(payload).hexdigest()}]}
            (supplement/'post-install-updates.json').write_text(json.dumps(manifest))
            build.merge_insider_bundle(destination, supplement)
            self.assertEqual(json.loads((destination/'bundle.json').read_text())['minimum_build'], '29712.1013')
            self.assertEqual((destination/'packages/update.msu').read_bytes(), payload)
            (supplement/'packages/update.msu').write_bytes(b'corrupt')
            with self.assertRaises(ValueError):
                build.merge_insider_bundle(directory/'bad', supplement)

    def test_inbox_apps_copy_hash_checked_dependencies_and_license(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            supplement = directory/'uup'
            (supplement/'apps').mkdir(parents=True)
            (supplement/'post-install-updates.json').write_text(json.dumps({'schema_version':1,'profile_id':'windows11-insider','minimum_build':'29712.1013','packages':[]}))

            def payload(name, content):
                (supplement/'apps'/name).write_bytes(content)
                return {'path':'apps/'+name,'sha256':hashlib.sha256(content).hexdigest()}

            app = {'name':'Microsoft.SecHealthUI','version':'1000.1.0.0','package':payload('security.appx',b'app'),'dependencies':[payload('framework.appx',b'framework')],'license':payload('license.xml',b'<License/>')}
            # This resource is resolved by the sparse bundle and is deliberately
            # absent from package/dependency/license arguments.
            sidecar = payload('security_resource.en-US.appx',b'localized resource')
            (supplement/'apps/AppxMetadata/Stub').mkdir(parents=True)
            stub = payload('AppxMetadata/Stub/security.msix',b'stub resource')
            manifest = {'schema_version':1,'profile_id':'windows11-insider','apps':[app]}
            (supplement/'inbox-apps.json').write_text(json.dumps(manifest))
            lock = {'schema_version':1,'files':[{'name':item['path'][len('apps/'):],'sha256':item['sha256'],'size':(supplement/item['path']).stat().st_size} for item in [app['package'],*app['dependencies'],sidecar,stub]]}
            (supplement/'inbox-apps.lock.json').write_text(json.dumps(lock))
            destination = directory/'ready'
            build.merge_insider_bundle(destination,supplement)
            self.assertEqual(json.loads((destination/'inbox-apps.json').read_text()),manifest)
            self.assertEqual((destination/'apps/framework.appx').read_bytes(),b'framework')
            self.assertEqual((destination/'apps/license.xml').read_bytes(),b'<License/>')
            self.assertEqual((destination/'apps/security_resource.en-US.appx').read_bytes(),b'localized resource')
            self.assertEqual((destination/'apps/AppxMetadata/Stub/security.msix').read_bytes(),b'stub resource')
            self.assertEqual(json.loads((destination/'inbox-apps.lock.json').read_text()),lock)
            (supplement/'apps/framework.appx').write_bytes(b'corrupt')
            with self.assertRaisesRegex(ValueError,'payload hash mismatch'):
                build.merge_insider_bundle(directory/'rejected',supplement)
            self.assertFalse((directory/'rejected/inbox-apps.json').exists())

    def test_seed_prepare_does_not_put_vm_password_in_packer_vars(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            patch_dir = directory/'patches/server2025'
            patch_dir.mkdir(parents=True)
            (patch_dir/'bundle.json').write_text(json.dumps({'schema_version':1,'profile_id':'server2025','minimum_build':'26100.33828','packages':[]}))
            config = json.loads((ROOT/'config.example.json').read_text())
            config['media']['server2025']['sha256']='a'*64
            config['virtio']['modern']['sha256']='b'*64
            run = directory/'run'
            run.mkdir()
            password='sensitive!Password456'
            with patch.object(build, 'STATE', directory):
                values, returned = build.prepare('server2025', config, run, password)
            self.assertEqual(returned,password)
            self.assertNotIn(password,(run/'build.pkrvars.json').read_text())
            self.assertNotIn(password,(run/'input-manifest.json').read_text())
            self.assertEqual(values['expected_build'],'26100.33828')
            self.assertTrue((run/'seed/scripts/Test-WindowsImage.ps1').is_file())
            self.assertTrue((run/'seed/Moxpack.cmd').is_file())
            self.assertTrue((run/'seed/scripts/Start-Bootstrap.ps1').is_file())
            self.assertEqual(json.loads((run/'seed/payload-map.json').read_text()), {'schema_version':1,'files':[]})
            self.assertEqual((run/'seed/Autounattend.xml').stat().st_mode & 0o777,0o600)

    def test_seed_transport_preserves_catalog_names_sparse_sidecars_and_manifests(self):
        with tempfile.TemporaryDirectory() as directory:
            seed = Path(directory)/'seed'
            patches = seed/'patches'
            long_app = 'CrossDeviceComponent.Package_1.26062.105.0_language-qps-ploca.msix'
            long_msu = 'windows10.0-kb5136487-x64_ca79fbc4a5343a56548f064ec951d91158a5e702.msu'
            originals = {
                'packages/'+long_msu:b'Catalog package',
                'apps/'+long_app:b'signed resource',
                'apps/AppxMetadata/Stub/'+long_app:b'signed stub sidecar',
                'apps/'+('d'*65)+'/short.appx':b'payload in a long directory',
                'apps/'+('s'*64):b'ordinary boundary name',
                'bundle.json':b'{"packages": "original names remain authoritative"}',
                'inbox-apps.lock.json':b'{"files": "original sparse bundle names"}',
            }
            for relative, content in originals.items():
                path = patches/relative
                path.parent.mkdir(parents=True,exist_ok=True)
                path.write_bytes(content)
            manifest = build.prepare_seed_payloads(seed)
            self.assertEqual(len(manifest['files']),4)
            self.assertEqual([x['path'] for x in manifest['files']], sorted(x['path'] for x in manifest['files']))
            self.assertFalse((patches/'apps'/('d'*65)).exists())
            self.assertTrue(patches.is_dir())
            restored = {str(p.relative_to(patches)):p.read_bytes() for p in patches.rglob('*') if p.is_file()}
            for index, entry in enumerate(manifest['files']):
                self.assertEqual(entry['alias'],'payload/p{0:06d}.bin'.format(index))
                data = (seed/entry['alias']).read_bytes()
                self.assertEqual(len(data),entry['bytes'])
                self.assertEqual(hashlib.sha256(data).hexdigest(),entry['sha256'])
                self.assertFalse((patches/entry['path']).exists())
                restored[entry['path']] = data
            self.assertEqual(restored,originals)
            self.assertEqual((seed/'payload-map.json').stat().st_mode & 0o777,0o600)

    def test_seed_transport_counts_utf16_units_and_always_emits_a_map(self):
        with tempfile.TemporaryDirectory() as directory:
            seed = Path(directory)
            patches = seed/'patches'
            patches.mkdir()
            ordinary, long_name = '\U0001f600'*32, '\U0001f600'*33
            (patches/ordinary).write_bytes(b'64 UTF16 units')
            (patches/long_name).write_bytes(b'66 UTF16 units')
            manifest = build.prepare_seed_payloads(seed)
            self.assertEqual([x['path'] for x in manifest['files']],[long_name])
            self.assertTrue((patches/ordinary).is_file())
        with tempfile.TemporaryDirectory() as directory:
            seed = Path(directory)
            (seed/'patches').mkdir()
            self.assertEqual(build.prepare_seed_payloads(seed),{'schema_version':1,'files':[]})
            self.assertFalse((seed/'payload').exists())
            self.assertTrue((seed/'patches').is_dir())

    def test_seed_transport_rejects_links_or_existing_transport_before_moving_files(self):
        for reason in ('symlink','existing','reserved-windows-name'):
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as directory:
                seed = Path(directory)/'seed'
                patches = seed/'patches'
                patches.mkdir(parents=True)
                original = patches/('a'*66)
                original.write_bytes(b'keep this data')
                if reason == 'symlink':
                    outside = Path(directory)/'outside'
                    outside.write_bytes(b'outside data')
                    (patches/'linked').symlink_to(outside)
                elif reason == 'existing':
                    (seed/'payload').mkdir()
                else:
                    (patches/'NUL.txt').write_bytes(b'not a Windows filename')
                with self.assertRaises(ValueError):
                    build.prepare_seed_payloads(seed)
                self.assertEqual(original.read_bytes(),b'keep this data')
                self.assertFalse((seed/'payload-map.json').exists())

    @unittest.skipUnless(shutil.which('xorriso') and shutil.which('isoinfo'), 'Requires ISO creation and Joliet inspection tools')
    def test_seed_transport_round_trips_through_packers_actual_joliet_flags(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            seed = directory/'seed'
            patches = seed/'patches'
            patches.mkdir(parents=True)
            name = 'CrossDeviceComponent.Package_1.26062.105.0_language-qps-ploca.msix'
            expected = b'full signed payload bytes, unchanged'
            (patches/name).write_bytes(expected)
            (patches/'bundle.json').write_bytes(b'{}')
            build.prepare_seed_payloads(seed)
            iso = directory/'seed.iso'
            subprocess.run(['xorriso','-as','genisoimage','-rock','-joliet','-volid','MOXPACK','-output',str(iso),str(seed)],check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            manifest = json.loads(subprocess.check_output(['isoinfo','-J','-i',str(iso),'-x','/payload-map.json']))
            entry = manifest['files'][0]
            data = subprocess.check_output(['isoinfo','-J','-i',str(iso),'-x','/'+entry['alias']])
            self.assertEqual(entry['path'],name)
            self.assertEqual(data,expected)
            self.assertEqual(hashlib.sha256(data).hexdigest(),entry['sha256'])

    def test_server_inbox_supplement_cannot_replace_newer_catalog_patch_bundle(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            patch_dir = directory/'patches/server2025'
            (patch_dir/'packages').mkdir(parents=True)
            (patch_dir/'packages/latest.msu').write_bytes(b'newer public Catalog CU')
            catalog = {'schema_version':1,'profile_id':'server2025','minimum_build':'26100.33828','packages':[{'path':'packages/latest.msu','kb':'KB5136489'}]}
            original = json.dumps(catalog,indent=2)+'\n'
            (patch_dir/'bundle.json').write_text(original)
            supplement = directory/'uup-server2025/post-install'
            (supplement/'apps').mkdir(parents=True)
            package=b'inbox framework fixture'
            (supplement/'apps/framework.appx').write_bytes(package)
            app={'name':'Microsoft.VCLibs.140.00','framework':True,'skip_license':True,'package':{'path':'apps/framework.appx','sha256':hashlib.sha256(package).hexdigest()},'dependencies':[]}
            apps={'schema_version':1,'profile_id':'server2025','target_build':'26100.33822','apps':[app]}
            (supplement/'inbox-apps.json').write_text(json.dumps(apps))
            (supplement/'inbox-apps.lock.json').write_text(json.dumps({'schema_version':1,'files':[{'name':'framework.appx','sha256':app['package']['sha256'],'size':len(package)}]}))
            # Even if a UUP OS-update manifest is present, this Server supplement
            # must not replace the newer Catalog CU or require its older payload.
            (supplement/'post-install-updates.json').write_text(json.dumps({'schema_version':1,'profile_id':'server2025','minimum_build':'26100.33822','packages':[{'path':'missing-old-update.msu'}]}))
            config=json.loads((ROOT/'config.example.json').read_text())
            config['media']['server2025'].update(sha256='a'*64,post_install_bundle=str(supplement))
            config['virtio']['modern']['sha256']='b'*64
            run=directory/'run'
            run.mkdir()
            with patch.object(build,'STATE',directory):
                values,_=build.prepare('server2025',config,run)
            self.assertEqual((run/'seed/patches/bundle.json').read_text(),original)
            self.assertEqual((run/'seed/patches/packages/latest.msu').read_bytes(),b'newer public Catalog CU')
            self.assertEqual(values['expected_build'],'26100.33828')
            self.assertEqual(json.loads((run/'seed/patches/inbox-apps.json').read_text()),apps)
            self.assertEqual((run/'seed/patches/apps/framework.appx').read_bytes(),package)

    def test_inbox_profile_mismatch_fails_before_copying_any_apps(self):
        with tempfile.TemporaryDirectory() as directory:
            directory=Path(directory)
            supplement=directory/'uup'
            supplement.mkdir()
            (supplement/'inbox-apps.json').write_text(json.dumps({'schema_version':1,'profile_id':'windows11-insider','apps':[{'name':'wrong-profile'}]}))
            destination=directory/'patches'
            destination.mkdir()
            (destination/'bundle.json').write_text('unchanged Catalog manifest')
            with self.assertRaisesRegex(ValueError,'Unexpected or empty'):
                build.merge_inbox_bundle(destination,supplement,'server2025')
            self.assertEqual((destination/'bundle.json').read_text(),'unchanged Catalog manifest')
            self.assertEqual([p.name for p in destination.iterdir()],['bundle.json'])

    def test_eval_source_requires_explicit_conversion(self):
        config=json.loads((ROOT/'config.example.json').read_text())
        config['media']['server2025'].update(sha256='a'*64,evaluation=True)
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError,'explicit edition-conversion'):
                build.prepare('server2025', config, Path(directory))

    def test_config_relative_token_is_independent_of_working_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            (directory/'token').write_text('private-api-token\n')
            (directory/'config.json').write_text(json.dumps({'token_file':'token'}))
            self.assertEqual(build.token_for(build.load_config(directory/'config.json')), 'private-api-token')

    def test_reserved_smoke_id_is_separate_and_supports_legacy_config(self):
        masters, smoke = build.reserved_vmids({'vmid_base':9300})
        self.assertEqual(set(masters.values()),set(range(9300,9306)) | {9312,9313})
        self.assertEqual(smoke,9306)
        for config in ({'smoke_vmid':9205},{'smoke_vmid':True},{'smoke_vmid':99},{'smoke_vmid':'9206'},{'vmid_base':999999994}):
            with self.subTest(config=config), self.assertRaises(ValueError):
                build.reserved_vmids(config)
        self.assertEqual(build.reserved_vmids({'vmid_base':999999986,'smoke_vmid':100})[1],100)

    def test_sparse_profile_offsets_preserve_existing_ids_and_enforce_bounds(self):
        fixture = {'original': {'offset': 0}, 'insider': {'offset': 5},
                   'legacy2008': {'offset': 12}, 'legacy2003': {'offset': 13}}
        with patch.object(build, 'profiles', return_value=fixture):
            masters, smoke = build.reserved_vmids({'vmid_base': 9200})
            self.assertEqual(masters, {'original': 9200, 'insider': 9205,
                                      'legacy2008': 9212, 'legacy2003': 9213})
            self.assertEqual(smoke, 9206)
            self.assertEqual(build.reserved_vmids({'vmid_base': 999999986, 'smoke_vmid': 100})[0]['legacy2003'], 999999999)
            for config in ({'vmid_base': 999999987}, {'smoke_vmid': 9212}, {'smoke_vmid': 9213}):
                with self.subTest(config=config), self.assertRaises(ValueError):
                    build.reserved_vmids(config)
        for invalid in (True, -1, '12', 0):
            with patch.object(build, 'profiles', return_value={'a': {'offset': 0}, 'b': {'offset': invalid}}):
                with self.subTest(offset=invalid), self.assertRaises(ValueError):
                    build.reserved_vmids({})

    def test_preflight_checks_master_and_smoke_exact_paths_with_zero_propagation(self):
        with patch.object(build,'api_get',side_effect=self.authorized_api) as api:
            build.preflight_build({'vmid_base':9200,'smoke_vmid':9210},['windows11-insider'])
        paths = [urllib.parse.parse_qs(urllib.parse.urlsplit(call.args[1]).query).get('path') for call in api.call_args_list[1:]]
        self.assertEqual(paths,[['/vms/9205'],['/vms/9210']])

    def test_occupied_smoke_id_or_missing_permissions_stop_before_media_staging(self):
        for reason in ('occupied','permissions'):
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as directory:
                config_path = Path(directory)/'config.json'
                config_path.write_text(json.dumps({'vmid_base':9200,'smoke_vmid':9206}))

                def denied(config,path):
                    if path == '/cluster/resources?type=vm':
                        return [{'vmid':9206}] if reason=='occupied' else []
                    target=urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)['path'][0]
                    return {target:{'VM.Audit':1}}

                error=io.StringIO()
                with patch.object(build,'api_get',side_effect=denied), patch.object(build,'resolve_patch_bundle') as resolve, patch.object(build,'prepare') as prepare, patch.object(build,'run_command') as command, patch.object(build.sys,'argv',['build.py','build','windows11-insider','--config',str(config_path)]), contextlib.redirect_stderr(error):
                    self.assertEqual(build.main(),1)
                resolve.assert_not_called()
                prepare.assert_not_called()
                command.assert_not_called()
                self.assertIn('9206',error.getvalue())
                if reason=='permissions':
                    self.assertIn('/vms/9205: VM.Allocate, VM.Config.Options',error.getvalue())

    def test_preflight_allows_reusing_deleted_smoke_id_through_its_pool(self):
        def reused_smoke(config, path):
            if path == '/cluster/resources?type=vm':
                return []
            target = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)['path'][0]
            if target == '/vms/9205':
                return {target:{'VM.Allocate':0, 'VM.Config.Options':0}}
            if target == '/pool/build-images':
                return {target:{'VM.Allocate':0}}
            return {}
        with patch.object(build,'api_get',side_effect=reused_smoke) as api:
            build.preflight_build({'proxmox_pool':'build-images'},['windows11-insider'])
        self.assertIn('build-images', urllib.parse.unquote(api.call_args.args[1]))

    def test_smoke_pool_allocation_does_not_replace_master_configuration_grants(self):
        def pool_only(config, path):
            if path == '/cluster/resources?type=vm':
                return []
            target = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)['path'][0]
            return {target:{'VM.Allocate':1}} if target.startswith('/pool/') else {}
        with patch.object(build,'api_get',side_effect=pool_only), self.assertRaisesRegex(ValueError, '/vms/9205: VM.Allocate, VM.Config.Options'):
            build.preflight_build({},['windows11-insider'])

    def test_init_uses_the_configured_packer_binary(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory)/'config.json'
            config.write_text(json.dumps({'packer_binary':'/private/tools/packer'}))
            with patch.object(build.sys, 'argv', ['build.py', 'init', '--config', str(config)]), patch.object(build.shutil, 'which', return_value='/private/tools/packer'), patch.object(build, 'run_command') as command:
                self.assertEqual(build.main(), 0)
            self.assertEqual(command.call_args.args[0][:2], ['/private/tools/packer','init'])

    def test_nt5_paths_are_config_relative_and_backend_is_separate(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            path = directory / 'config.json'
            path.write_text(json.dumps({'media': {'server2003r2': {
                'cd1_path': 'cd1.iso', 'cd2_path': 'cd2.iso', 'product_key_file': 'private/key.txt'}}}))
            config = build.load_config(path)['media']['server2003r2']
            for key, relative in [('cd1_path', 'cd1.iso'), ('cd2_path', 'cd2.iso'),
                                  ('product_key_file', 'private/key.txt')]:
                self.assertEqual(config[key], str((directory / relative).resolve()))
            self.assertEqual(build.template_directory('server2003r2').name, 'windows-nt5')
            self.assertEqual(build.template_directory('server2008r2').name, 'windows')

    def test_nt5_input_receipt_uses_the_verified_media_channel(self):
        config = json.loads((ROOT / 'config.example.json').read_text())
        for channel in ('retail', 'volume'):
            with self.subTest(channel=channel), tempfile.TemporaryDirectory() as temporary:
                run = Path(temporary)
                manifest = run / 'manifest.json'
                manifest.write_text(json.dumps({'edition': 'Enterprise', 'channel': channel}))
                with patch.object(build, 'load_module') as loader:
                    loader.return_value.prepare.return_value = {'nt5_manifest': str(manifest)}
                    build.prepare_nt5(config, run, 'fixture-password')
                receipt = json.loads((run / 'input-manifest.json').read_text())
                self.assertEqual((receipt['edition'], receipt['channel']), ('Enterprise', channel))
                self.assertTrue(receipt['private_installation_key'])
                self.assertNotIn('fixture-password', (run / 'input-manifest.json').read_text())

    def test_nt5_private_iso_cannot_overwrite_an_existing_volume(self):
        with tempfile.TemporaryDirectory() as temporary:
            config = {'proxmox_node': 'pve', 'proxmox_iso_storage_pool': 'local'}
            values = {'iso_url': str(Path(temporary) / 'moxpack-nt5-9213-abcdef.iso'), 'vm_id': 9213,
                      'iso_checksum': 'sha256:' + 'a' * 64}
            with patch.object(build, 'api_get', return_value=[{'volid': 'local:iso/moxpack-nt5-9213-abcdef.iso'}]), \
                    self.assertRaisesRegex(ValueError, 'overwrite'):
                build.prepare_nt5_upload(config, Path(temporary), values)
            self.assertFalse((Path(temporary) / 'nt5/upload-ownership.json').exists())

    def test_nt5_private_iso_cleanup_requires_matching_upload_ownership(self):
        with tempfile.TemporaryDirectory() as temporary:
            run = Path(temporary)
            config = {'proxmox_node': 'pve', 'proxmox_iso_storage_pool': 'local'}
            values = {'iso_url': str(run / 'moxpack-nt5-9213-abcdef.iso'), 'vm_id': 9213,
                      'iso_checksum': 'sha256:' + 'a' * 64}
            build.private_json(run / 'nt5/upload-ownership.json', {'volume': 'local:iso/unrelated.iso'})
            with patch.object(build, 'api_request') as request, self.assertRaisesRegex(ValueError, 'ownership'):
                build.cleanup_nt5_secrets(config, run, values)
            request.assert_not_called()

    def test_nt5_build_uses_its_verifier_and_cleans_secrets_only_after_clone_pass(self):
        for clone_passed in (True, False):
            with self.subTest(clone_passed=clone_passed), tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                run = directory / 'run'; run.mkdir()
                config = json.loads((ROOT / 'config.example.json').read_text())
                config_path = directory / 'config.json'; config_path.write_text(json.dumps(config))
                values = {'vm_id': 9213, 'iso_url': str(run / 'moxpack-nt5-9213-abcdef.iso')}
                invoked = []

                def execute(command, **kwargs):
                    invoked.append(command)
                    if len(command) > 1 and command[1] == 'build':
                        self.assertEqual(Path(command[-1]).name, 'windows-nt5')
                        build.private_json(run / 'audit.json', {'passed': True, 'profile_id': 'server2003r2'})
                    if any(str(arg).endswith('verify_nt5_clone.py') for arg in command):
                        build.private_json(run / 'clone-audit.json', {'passed': clone_passed,
                            'template_vmid': 9213, 'clone_removed': clone_passed})

                with patch.object(build, 'prepare', return_value=(values, 'PrivatePassword123!')), \
                        patch.object(build, 'new_run', return_value=run), \
                        patch.object(build, 'resolve_patch_bundle') as catalog, \
                        patch.object(build, 'prepare_nt5_upload') as upload, \
                        patch.object(build, 'cleanup_nt5_secrets') as cleanup, \
                        patch.object(build, 'packer_binary', return_value='packer'), \
                        patch.object(build, 'api_get', side_effect=self.authorized_api), \
                        patch.object(build, 'run_command', side_effect=execute), \
                        patch.object(build.sys, 'argv', ['build.py', 'build', 'server2003r2', '--config', str(config_path)]), \
                        patch.dict(os.environ, {'PROXMOX_API_TOKEN': 'private-api-token'}), \
                        contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(build.main(), 0 if clone_passed else 1)
                catalog.assert_not_called()
                upload.assert_called_once()
                self.assertEqual(cleanup.call_count, int(clone_passed))
                self.assertTrue(any(str(arg).endswith('verify_nt5_clone.py') for command in invoked for arg in command))
                self.assertEqual(json.loads((run / 'state.json').read_text())['status'],
                                 'build_passed' if clone_passed else 'build_failed')

    def test_build_requires_successful_clone_and_owned_cleanup_before_success(self):
        for clone_state in ('passed', 'failed', 'wrong-template', 'not-removed'):
            with self.subTest(clone_state=clone_state), tempfile.TemporaryDirectory() as directory:
                directory = Path(directory)
                config = json.loads((ROOT/'config.example.json').read_text())
                config['media']['server2025']['sha256'] = 'a'*64
                config['virtio']['modern']['sha256'] = 'b'*64
                config.pop('token_file', None)
                config_path = directory/'config.json'
                config_path.write_text(json.dumps(config))
                patch_dir = directory/'patches/server2025'
                patch_dir.mkdir(parents=True)
                (patch_dir/'bundle.json').write_text(json.dumps({'schema_version':1,'profile_id':'server2025','minimum_build':'26100.33828','packages':[]}))
                invoked = []
                temporary_paths = []

                def execute(command, **kwargs):
                    invoked.append(command)
                    if len(command) > 1 and command[1] == 'build':
                        variables = Path(next(arg.split('=',1)[1] for arg in command if arg.startswith('-var-file=')))
                        temporary_paths.append(Path(kwargs['env']['TMPDIR']))
                        self.assertEqual(temporary_paths[-1].resolve(), (variables.parent/'tmp').resolve())
                        self.assertEqual((variables.parent/'tmp').stat().st_mode & 0o777,0o700)
                        build.private_json(variables.parent/'audit.json', {'passed':True,'profile_id':'server2025'})
                    if any(str(arg).endswith('verify_clone.py') for arg in command):
                        self.assertEqual(Path(kwargs['env']['TMPDIR']), temporary_paths[-1])
                        self.assertTrue(temporary_paths[-1].is_dir())
                        output = Path(command[command.index('--output')+1])
                        vmid = int(command[command.index('--template')+1])
                        build.private_json(output, {'passed':clone_state!='failed','template_vmid':vmid if clone_state!='wrong-template' else vmid+1,'clone_removed':clone_state!='not-removed'})

                with patch.object(build, 'STATE', directory), patch.object(build, 'resolve_patch_bundle', return_value=patch_dir), patch.object(build, 'packer_binary', return_value='packer'), patch.object(build, 'api_get', side_effect=self.authorized_api), patch.object(build, 'run_command', side_effect=execute), patch.object(build.sys, 'argv', ['build.py','build','server2025','--config',str(config_path)]), patch.dict(os.environ, {'PROXMOX_API_TOKEN':'private-api-token'}), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    code = build.main()
                run = next((directory/'runs').iterdir())
                state = json.loads((run/'state.json').read_text())
                self.assertEqual(code, 0 if clone_state=='passed' else 1)
                self.assertEqual(state['status'], 'build_passed' if clone_state=='passed' else 'build_failed')
                self.assertTrue((run/'credentials.json').is_file())
                self.assertEqual((run/'seed/Autounattend.xml').exists(), clone_state!='passed')
                self.assertTrue(any(str(arg).endswith('verify_clone.py') for command in invoked for arg in command))
                if temporary_paths[-1] != run / 'tmp':
                    self.assertFalse(os.path.lexists(temporary_paths[-1]))
                    self.assertFalse(temporary_paths[-1].parent.exists())
                self.assertTrue((run / 'tmp').is_dir())


if __name__=='__main__':
    unittest.main()
