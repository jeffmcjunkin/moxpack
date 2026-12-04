"""Validate the private NT5 overlay from complete pinned media inventories."""
import configparser
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile
from test_build_nt5_driver import write_certificates

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
spec = importlib.util.spec_from_file_location('render_nt5', ROOT / 'tools/render_nt5.py')
render = importlib.util.module_from_spec(spec)
spec.loader.exec_module(render)


class Nt5RendererTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.cd1, self.cd2 = self.base/'cd1', self.base/'cd2'
        self.cd1.mkdir(); self.cd2.mkdir()
        self.write(self.cd1/'AMD64/TXTSETUP.SIF', b'fixture')
        self.write(self.cd1/'AMD64/UTOPIA~1.WA_', b'tilde 8.3 name')
        self.write(self.cd1/'EMPTY.TXT', b'')
        self.write(self.cd2/'CMPNENTS/R2/SETUP2.EXE', b'fixture R2')
        certificates = write_certificates(self.base/'certificates')
        files = []
        for i, destination in enumerate(sorted(render.REQUIRED)):
            source = self.base/'inputs'/str(i)
            content = ('NTamd64.5.2\r\nCatalogFile = vioser.cat\r\nDriverVer=08/11/2016,52.73.104.12600\r\n'+render.HARDWARE_ID+'\r\n').encode() if destination.endswith('.inf') else b'fixture payload'
            if destination.startswith('trust/'):
                content = certificates[Path(destination).stem].read_bytes()
            self.write(source, content)
            files.append(dict(self.pin(source), destination=destination))
        for destination in ['patches/legacyupdate.exe','patches/KB942288-v4.exe','patches/KB3072630.exe','patches/KB944036.exe','patches/KB4500331.exe']:
            source = self.base/'inputs'/Path(destination).name
            self.write(source,b'fixture package')
            files.append(dict(self.pin(source),destination=destination))
        media = {}
        for disc, tree in [('cd1',self.cd1),('cd2',self.cd2)]:
            source = self.base/(disc+'.iso'); self.write(source,b'fixture ISO')
            media[disc] = dict(self.pin(source),tree_files=self.inventory(tree))
        self.manifest = dict(driver_trust=[dict(name=name,**row) for name,row in render.CERTIFICATES.items()],schema_version=1,profile_id='server2003r2',architecture='amd64',edition='Enterprise',channel='retail',computer_name='MOXPACK-NT5',patch_ceiling='2015-07-15',media=media,files=files,pre_wu_packages=list(render.PRE_WU_PACKAGES),wu_pass_timeout_seconds=28800,public_update_exceptions=['KB4500331'],patches=[dict(id='LegacyUpdate-1.14.1',kind='legacy-update',path='patches/legacyupdate.exe',reboot_after=True),dict(id='KB942288-v4',kind='update-exe',path='patches/KB942288-v4.exe',reboot_after=True),dict(id='KB3072630',kind='update-exe',path='patches/KB3072630.exe',reboot_after=True),dict(id='KB944036',kind='ie8',path='patches/KB944036.exe',reboot_after=True),dict(id='KB4500331',kind='update-exe',path='patches/KB4500331.exe',reboot_after=True)])
        self.key = 'AAAAA-BBBBB-CCCCC-DDDDD-EEEEE'
        self.password = 'FixturePassword123!'

    def write(self,path,content):
        path.parent.mkdir(parents=True,exist_ok=True); path.write_bytes(content)

    def pin(self,path):
        return dict(source=str(path),bytes=path.stat().st_size,sha256=render.digest(path))

    def inventory(self,tree):
        return [dict(path=p.relative_to(tree).as_posix(),bytes=p.stat().st_size,sha256=render.digest(p)) for p in sorted(tree.rglob('*')) if p.is_file()]

    def prepare(self,manifest=None,name='out'):
        return render.prepare(manifest or self.manifest,self.cd1,self.cd2,self.key,self.password,self.base/name)

    def test_complete_overlay_is_private_and_does_not_claim_runtime_acceptance(self):
        result = self.prepare()
        out = self.base/'out'; payload=out/'overlay/$OEM$/$1/Moxpack'
        proof=json.loads((out/'provenance.json').read_text())
        self.assertFalse(result['runtime_verified']); self.assertFalse(proof['runtime_verified'])
        for p in out.rglob('*'):
            self.assertEqual(p.stat().st_mode & 0o077,0,p)
        answer=(out/'overlay/AMD64/WINNT.SIF').read_text()
        final=(payload/'private/Sysprep.inf').read_text()
        self.assertIn(self.key,answer); self.assertIn(self.password,answer)
        self.assertIn('AutoLogon=No',final); self.assertNotIn('DriverSigningPolicy',answer)
        self.assertIn('2015-07-15',(payload/'bootstrap.ini').read_text())
        self.assertIn('legacy-update',(payload/'bootstrap.ini').read_text())
        self.assertIn('public_update_exceptions=KB4500331',(payload/'bootstrap.ini').read_text())
        tool = next(row for row in self.manifest['files'] if row['destination'] == 'tools/7za.exe')
        self.assertIn('hash_tool_path=tools\\7za.exe', (payload/'bootstrap.ini').read_text())
        self.assertIn('hash_tool_sha256=' + tool['sha256'], (payload/'bootstrap.ini').read_text())
        self.assertIn('hash_tool_bytes=' + str(tool['bytes']), (payload/'bootstrap.ini').read_text())
        probe = next(row for row in self.manifest['files'] if row['destination'] == 'tools/r2probe.exe')
        self.assertIn('r2_probe_path=tools\\r2probe.exe', (payload/'bootstrap.ini').read_text())
        self.assertIn('r2_probe_sha256=' + probe['sha256'], (payload/'bootstrap.ini').read_text())
        self.assertIn('r2_build_number=3959', (payload/'bootstrap.ini').read_text())
        self.assertIn('r2_installer_sha256=' + render.digest(self.cd2/'CMPNENTS/R2/SETUP2.EXE'),
                      (payload/'bootstrap.ini').read_text())
        for row in proof['payload']:
            source = self.cd2 / row['path'][3:] if row['path'].startswith('R2/') else payload/row['path']
            self.assertEqual(render.digest(source),row['sha256'])
            self.assertNotIn('private/',row['path'])
        self.assertNotIn(self.key,(out/'provenance.json').read_text())
        self.assertNotIn(self.password,(payload/'bootstrap.ini').read_text())
        self.assertFalse((payload/'R2').exists())
        with zipfile.ZipFile(payload/render.R2_ARCHIVE) as archive:
            self.assertEqual(archive.read('CMPNENTS/R2/SETUP2.EXE'),b'fixture R2')

    def test_cd2_compressed_originals_are_stored_unchanged_with_complete_member_pins(self):
        self.write(self.cd2/'CMPNENTS/R2/ADFS.CA_', b'MSCF\x00original compressed cabinet bytes')
        self.write(self.cd2/'CMPNENTS/R2/space dir/UPPER~1.DL_', bytes(range(256)))
        self.write(self.cd2/'EMPTY.TXT', b'')
        rows = self.inventory(self.cd2);self.manifest['media']['cd2']['tree_files'] = rows
        self.prepare()
        payload=self.base/'out/overlay/$OEM$/$1/Moxpack'
        proof=render.validate_cd2_archive(payload/render.R2_ARCHIVE,rows)
        self.assertEqual(proof['member_count'],len(rows))
        with zipfile.ZipFile(payload/render.R2_ARCHIVE) as archive:
            for row in rows:
                self.assertEqual(archive.read(row['path']),(self.cd2/row['path']).read_bytes())
        config=configparser.ConfigParser(interpolation=None);config.read(payload/'bootstrap.ini')
        self.assertEqual(config['build']['r2_archive_sha256'],proof['sha256'])
        self.assertEqual(config.getint('build','r2_archive_unpacked_bytes'),sum(row['bytes'] for row in rows))

    def test_archive_rejects_changed_extra_and_traversing_members(self):
        rows=self.manifest['media']['cd2']['tree_files']
        for name in ['../escape', '/absolute', 'CMPNENTS/R2/extra.txt', 'CMPNENTS/R2/SETUP2.EXE']:
            archive=self.base/'bad.zip'
            with zipfile.ZipFile(archive,'w',compression=zipfile.ZIP_STORED) as out:
                out.writestr(name,b'changed')
            with self.subTest(name=name),self.assertRaises(ValueError):render.validate_cd2_archive(archive,rows)
        with self.assertRaisesRegex(ValueError,'bounded member count'):render.cd2_members(rows*4097)
        oversized=dict(rows[0],bytes=render.R2_MAX_MEMBER+1)
        with self.assertRaisesRegex(ValueError,'bounded original'):render.cd2_members([oversized])

    def test_archive_destination_cannot_be_supplied_as_arbitrary_payload(self):
        self.manifest['files'].append(dict(self.manifest['files'][0],destination=render.R2_ARCHIVE))
        with self.assertRaisesRegex(ValueError,'reserved'):self.prepare()

    def test_setup_and_minisetup_use_a_nonreserved_registration_name(self):
        self.prepare()
        for relative in ('overlay/AMD64/WINNT.SIF',
                         'overlay/$OEM$/$1/Moxpack/private/Sysprep.inf'):
            with self.subTest(answer_file=relative):
                answer = configparser.ConfigParser(interpolation=None)
                answer.read(self.base/'out'/relative)
                name = answer['UserData']['FullName'].strip('"')
                self.assertTrue(name)
                self.assertNotIn(name.casefold(), {'administrator', 'guest'})
                self.assertEqual(name, 'Moxpack')
                self.assertEqual(answer['Unattended']['UnattendMode'], 'FullUnattended')

    def test_prelogon_suppresses_only_the_interactive_r2_chain(self):
        self.prepare()
        out = self.base/'out'
        self.assertEqual((out/'overlay/$OEM$/CMDLINES.TXT').read_bytes(),
                         b'[Commands]\r\n"C:\\WINDOWS\\System32\\cmd.exe /d /c C:\\Moxpack\\PreLogon.cmd"\r\n')
        payload = out/'overlay/$OEM$/$1/Moxpack'
        self.assertEqual((payload/'PreLogon.cmd').read_bytes(),
                         (ROOT/'windows/legacy2003/PreLogon.cmd').read_bytes())
        proof = json.loads((out/'provenance.json').read_text())
        row = next(row for row in proof['payload'] if row['path'] == 'PreLogon.cmd')
        self.assertEqual(row['sha256'], render.digest(payload/'PreLogon.cmd'))
        answer = (out/'overlay/AMD64/WINNT.SIF').read_text()
        self.assertIn(r'cscript.exe //B //Nologo C:\Moxpack\Bootstrap.vbs bootstrap', answer)
        self.assertIn(r'C:\WINDOWS\System32\cmd.exe /d /c C:\WINDOWS\System32\cscript.exe', answer)
        self.assertIn(r'>C:\Moxpack\private\bootstrap.stdout.log 2>C:\Moxpack\private\bootstrap.stderr.log', answer)
        self.assertFalse((out/'overlay/CMPNENTS').exists())

    def test_same_inputs_produce_identical_bytes(self):
        self.prepare(name='a'); self.prepare(name='b')
        self.assertEqual(self.inventory(self.base/'a'),self.inventory(self.base/'b'))

    def test_native_hashing_tool_and_license_are_required(self):
        for name in ('tools/7za.exe', 'tools/7zip-license.txt', 'tools/r2probe.exe'):
            manifest = copy.deepcopy(self.manifest)
            manifest['files'] = [row for row in manifest['files'] if row['destination'] != name]
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'hashing tools'):
                self.prepare(manifest)

    def test_driver_helper_and_exact_certificate_roles_are_required(self):
        for destination in ['tools/driverinstall.exe', 'trust/red_hat_publisher.cer']:
            manifest = copy.deepcopy(self.manifest)
            manifest['files'] = [row for row in manifest['files'] if row['destination'] != destination]
            with self.subTest(missing=destination), self.assertRaises(ValueError):
                self.prepare(manifest)
        manifest = copy.deepcopy(self.manifest)
        manifest['driver_trust'][-1]['store'] = 'ROOT'
        with self.assertRaisesRegex(ValueError, 'trust-store roles'):
            self.prepare(manifest)

    def test_lowercase_media_extraction_is_supported(self):
        (self.cd1/'AMD64').rename(self.cd1/'amd64')
        (self.cd2/'CMPNENTS').rename(self.cd2/'cmpnents')
        self.manifest['media']['cd1']['tree_files']=self.inventory(self.cd1)
        self.manifest['media']['cd2']['tree_files']=self.inventory(self.cd2)
        self.prepare()

    def test_zero_length_media_and_original_tilde_names_are_supported(self):
        self.prepare()
        self.assertEqual(render.relative('AMD64/UTOPIA~4.WA_'),'AMD64/UTOPIA~4.WA_')

    def test_changed_tree_file_fails_before_output(self):
        (self.cd1/'EMPTY.TXT').write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError,'size'): self.prepare()
        self.assertFalse((self.base/'out').exists())

    def test_unlisted_tree_file_is_rejected(self):
        self.write(self.cd2/'extra.txt',b'x')
        with self.assertRaisesRegex(ValueError,'complete file manifest'): self.prepare()

    def test_media_symlink_rejected_even_when_pinned(self):
        (self.cd1/'alias').symlink_to(self.cd1/'EMPTY.TXT')
        self.manifest['media']['cd1']['tree_files']=self.inventory(self.cd1)
        with self.assertRaisesRegex(ValueError,'symlinks'): self.prepare()

    def test_private_inputs_reject_public_mode_and_symlinks(self):
        p=self.base/'private'; p.write_text(self.password); p.chmod(0o600)
        self.assertEqual(render.read_private(p,'Password'),self.password)
        p.chmod(0o644)
        with self.assertRaisesRegex(ValueError,'private'): render.read_private(p,'Password')
        p.chmod(0o600); alias=self.base/'alias'; alias.symlink_to(p)
        with self.assertRaisesRegex(ValueError,'private'): render.read_private(alias,'Password')

    def test_windows_reserved_and_traversal_paths_rejected(self):
        for value in ['CON','aux.txt','drivers/LPT1.sys','COM9.foo','../secret','/absolute','a/../b','a//b','a.','a ','a:b']:
            with self.subTest(value=value), self.assertRaises(ValueError): render.relative(value)

    def test_payload_case_collision_rejected(self):
        self.manifest['files'].append(dict(self.manifest['files'][0],destination=self.manifest['files'][0]['destination'].upper()))
        with self.assertRaisesRegex(ValueError,'case-colliding'): self.prepare()

    def test_unpinned_payload_change_rejected(self):
        Path(self.manifest['files'][0]['source']).write_bytes(b'changed')
        with self.assertRaises(ValueError): self.prepare()

    def test_package_arguments_cannot_be_injected(self):
        self.manifest['patches'][0]['arguments']='/unsupported'
        with self.assertRaisesRegex(ValueError,'command strings'): self.prepare()

    def test_bootstrap_must_be_first_and_exact_version(self):
        self.manifest['patches'].reverse()
        with self.assertRaisesRegex(ValueError,'first'): self.prepare()
        self.manifest['patches'].reverse();self.manifest['patches'][0]['id']='LegacyUpdate-other'
        with self.assertRaisesRegex(ValueError,'identifier'): self.prepare()

    def test_public_exception_must_be_explicit_pinned_kb(self):
        for value in [['KB9999999'],['KB4500331','KB4500331'],['LegacyUpdate-1.14.1'],'KB4500331']:
            self.manifest['public_update_exceptions']=value
            with self.subTest(value=value),self.assertRaisesRegex(ValueError,'exceptions'): self.prepare()

    def test_msi_prerequisites_cannot_be_reordered_skipped_or_moved_after_scan(self):
        mutations = [lambda m: m['patches'].__setitem__(slice(1,3), m['patches'][1:3][::-1]),
                     lambda m: m['patches'][1].update(reboot_after=False),
                     lambda m: m['patches'][2].update(kind='msi'),
                     lambda m: m.update(pre_wu_packages=['LegacyUpdate-1.14.1']),
                     lambda m: m['public_update_exceptions'].insert(0, 'KB3072630')]
        for mutation in mutations:
            manifest = copy.deepcopy(self.manifest); mutation(manifest)
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.prepare(manifest)
        self.prepare()
        config = configparser.ConfigParser(interpolation=None)
        config.read(self.base/'out/overlay/$OEM$/$1/Moxpack/bootstrap.ini')
        self.assertEqual(config['build']['pre_wu_packages'], ','.join(render.PRE_WU_PACKAGES))
        self.assertEqual(config.getint('build', 'pre_wu_patch_count'), 4)
        self.assertEqual(config.getint('build', 'wu_pass_timeout_seconds'), 28800)

    def test_cold_scan_limit_is_finite_and_strictly_typed(self):
        for value in [None, True, 28800.0, '28800', 59, 28801, -1]:
            manifest = copy.deepcopy(self.manifest); manifest['wu_pass_timeout_seconds'] = value
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, 'pass limit'):
                self.prepare(manifest)
        for value in [60, 7200, 28800]:
            manifest = copy.deepcopy(self.manifest); manifest['wu_pass_timeout_seconds'] = value
            self.assertEqual(render.update_policy(manifest)[2], value)

    def test_ie8_is_a_fixed_component_with_an_unskippable_pre_scan_reboot(self):
        mutations = [lambda m: m['patches'][3].update(kind='update-exe'),
                     lambda m: m['patches'][3].update(id='KB9999999'),
                     lambda m: m['patches'][3].update(reboot_after=False),
                     lambda m: m['patches'][3].update(arguments='/passive'),
                     lambda m: m['patches'].__setitem__(slice(2,4), m['patches'][2:4][::-1]),
                     lambda m: m['patches'][4].update(kind='ie8')]
        for mutation in mutations:
            manifest = copy.deepcopy(self.manifest); mutation(manifest)
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.prepare(manifest)
        self.prepare()
        ini = configparser.ConfigParser(interpolation=None)
        ini.read(self.base/'out/overlay/$OEM$/$1/Moxpack/bootstrap.ini')
        self.assertEqual(dict(ini['patch3']), {'id': 'KB944036', 'kind': 'ie8',
                         'path': 'patches\\KB944036.exe', 'reboot_after': '1'})

    def test_ie8_lock_pins_the_original_microsoft_server_x64_installer(self):
        lock = json.loads((ROOT/'patches/nt5.json').read_text())
        row = lock['patches'][3]
        self.assertEqual(lock['pre_wu_packages'], list(render.PRE_WU_PACKAGES))
        self.assertEqual(row, {
            'id': 'KB944036', 'kind': 'ie8', 'filename': 'IE8-WindowsServer2003-x64-ENU.exe',
            'url': 'https://download.microsoft.com/download/7/5/4/754D6601-662D-4E39-9788-6F90D8E5C097/IE8-WindowsServer2003-x64-ENU.exe',
            'bytes': 33972080, 'sha256': 'bcff753e92ceabf31cfefaa6def146335c7cb27a50b95cd4f4658a0c3326f499'})
        self.assertNotIn('KB944036', lock['public_update_exceptions'])

    def test_cutoff_cannot_silently_include_paid_updates(self):
        self.manifest['patch_ceiling']='2020-01-15'
        with self.assertRaisesRegex(ValueError,'2015-07-15'): self.prepare()

    def test_existing_output_is_never_overwritten(self):
        self.prepare()
        before=self.inventory(self.base/'out')
        with self.assertRaisesRegex(ValueError,'new private'): self.prepare()
        self.assertEqual(before,self.inventory(self.base/'out'))

    def test_binary_hex_decoder_preserves_every_byte_and_rejects_bad_chunks(self):
        script="""const Sha=require(process.argv[1]);
const bytes=Array.from({length:256},(_,i)=>i);
const hex=bytes.map(i=>i.toString(16).padStart(2,'0')).join('');
for(const text of [hex,hex.toUpperCase(),hex.slice(0,64)+'\\r\\n'+hex.slice(64)]) {
 if(JSON.stringify(Sha.bytesFromHex(text,256))!==JSON.stringify(bytes))throw Error('byte loss');
}
for(const pair of [['0',1],['gg',1],['0000',1],['',-1],['',0.5],['',1048577]]) {
 let failed=false;try{Sha.bytesFromHex(pair[0],pair[1]);}catch(e){failed=true;}
 if(!failed)throw Error('bad chunk accepted');
}
"""
        subprocess.run(['node','-e',script,str(ROOT/'windows/legacy2003/HashFile.js')],check=True)

    def test_hash_engine_matches_sha256_across_chunk_and_padding_boundaries(self):
        script="""const Sha=require(process.argv[1]); const crypto=require('crypto');
for(const size of [0,1,55,56,63,64,65,1024,1048577]) {
 const bytes=Buffer.alloc(size); for(let i=0;i<size;i++)bytes[i]=i%251;
 for(const chunk of [1,63,64,1025,1048576]) {
  if(size>1024 && chunk<64)continue;
  const h=new Sha();for(let i=0;i<size;i+=chunk)h.update(Array.from(bytes.subarray(i,i+chunk)));
  if(h.digest()!==crypto.createHash('sha256').update(bytes).digest('hex'))throw Error(size+':'+chunk);
 }
} """
        subprocess.run(['node','-e',script,str(ROOT/'windows/legacy2003/HashFile.js')],check=True)


if __name__ == '__main__': unittest.main()
