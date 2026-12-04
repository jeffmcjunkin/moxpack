"""Verify supported client OOBE account creation without persistent autologon."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('moxpack_render', ROOT / 'tools/render_unattend.py')
render = importlib.util.module_from_spec(spec)
spec.loader.exec_module(render)
NS = {'u': render.NS}
FIXTURE_KEY = 'AAAAA-BBBBB-CCCCC-DDDDD-EEEEE'


def fixture_key(profile):
    return FIXTURE_KEY if profile == 'server2008r2' else ''


class UnattendTests(unittest.TestCase):
    def test_2008_oobe_uses_original_sp1_schema_for_initial_and_final_answers(self):
        # Extracted from image 1 of the original, hash-verified Microsoft ISO.
        # This is independent source schema evidence, not a renderer allowlist.
        schema = json.loads((ROOT / 'tests/fixtures/server2008r2-oobe-schema.json').read_text())
        supported = set(schema['supported_elements'])
        for profile in render.PROFILE_DRIVERS:
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as tmp:
                render.render_unattend({'id': profile}, 'Windows fixture', fixture_key(profile), 'PrivatePassword123!', tmp)
                for filename in ('Autounattend.xml', 'final-unattend.xml'):
                    answer = ET.parse(Path(tmp) / filename)
                    oobe = answer.find(".//u:settings[@pass='oobeSystem']/u:component[@name='Microsoft-Windows-Shell-Setup']/u:OOBE", NS)
                    names = [child.tag.rsplit('}', 1)[-1] for child in oobe]
                    if profile == 'server2008r2':
                        self.assertLessEqual(set(names), supported)
                        self.assertEqual(set(names), supported - {'SkipMachineOOBE', 'SkipUserOOBE'})
                        self.assertEqual(oobe.find('u:NetworkLocation', NS).text, 'Work')
                    else:
                        self.assertEqual(names, ['HideEULAPage', 'HideLocalAccountScreen', 'HideWirelessSetupInOOBE',
                                                 'HideOEMRegistrationScreen', 'HideOnlineAccountScreens', 'ProtectYourPC'])
                    self.assertEqual(oobe.find('u:ProtectYourPC', NS).text, '1')

    def test_insider_defaults_only_exempt_tpm_and_prevent_auto_encryption(self):
        profile = json.loads((ROOT / 'profiles/windows11-insider.json').read_text())
        self.assertIs(profile['tpm'], False)
        self.assertIs(profile['secure_boot'], True)
        self.assertEqual(profile['bios'], 'ovmf')
        for profile_id in render.PROFILE_DRIVERS:
            with self.subTest(profile=profile_id), tempfile.TemporaryDirectory() as tmp:
                render.render_unattend({'id':profile_id}, 'Windows fixture', fixture_key(profile_id), 'PrivatePassword123!', tmp)
                initial = ET.parse(Path(tmp) / 'Autounattend.xml')
                final = ET.parse(Path(tmp) / 'final-unattend.xml')
                setup = initial.find(".//u:settings[@pass='windowsPE']/u:component[@name='Microsoft-Windows-Setup']", NS)
                paths = [p.text for p in setup.findall('u:RunSynchronous/u:RunSynchronousCommand/u:Path', NS)]
                configuration = json.loads((Path(tmp) / 'bootstrap.json').read_text())
                if profile_id == 'windows11-insider':
                    self.assertEqual(paths, [r'reg.exe add HKLM\SYSTEM\Setup\LabConfig /v BypassTPMCheck /t REG_DWORD /d 1 /f'])
                    self.assertEqual(initial.find(".//u:settings[@pass='offlineServicing']/u:component[@name='Microsoft-Windows-SecureStartup-FilterDriver']/u:PreventDeviceEncryption", NS).text, 'true')
                    self.assertEqual(final.find(".//u:settings[@pass='specialize']/u:component[@name='Microsoft-Windows-SecureStartup-FilterDriver']/u:PreventDeviceEncryption", NS).text, 'true')
                    self.assertEqual(configuration['client_policy'], {'virtual_tpm':False,'bypass_tpm_check':True,'prevent_device_encryption':True,'secure_boot':True})
                else:
                    self.assertEqual(paths, [])
                    self.assertEqual(initial.findall('.//u:PreventDeviceEncryption', NS), [])
                    self.assertEqual(final.findall('.//u:PreventDeviceEncryption', NS), [])
                    self.assertNotIn('client_policy', configuration)

    def test_initial_launcher_fits_runonce_after_xml_decoding(self):
        for profile in render.PROFILE_DRIVERS:
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as tmp:
                render.render_unattend({'id':profile}, 'Windows fixture', fixture_key(profile), 'PrivatePassword123!', tmp)
                initial=ET.parse(Path(tmp)/'Autounattend.xml')
                commands=initial.findall('.//u:FirstLogonCommands/u:SynchronousCommand/u:CommandLine',NS)
                self.assertEqual(len(commands),1)
                command=commands[0].text
                self.assertLessEqual(len(command),260)
                self.assertIn('Moxpack.cmd',command)
                self.assertIn('Moxpack-launch.log',command)
                self.assertIn('(1,1,60)',command)
                self.assertNotIn('EncodedCommand',command)

    def test_only_client_final_answer_creates_marked_temporary_account(self):
        for profile in render.PROFILE_DRIVERS:
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as tmp:
                password = 'Private<&>Password123!'
                render.render_unattend({'id': profile}, 'Windows <Enterprise>', fixture_key(profile), password, tmp)
                initial = ET.parse(Path(tmp) / 'Autounattend.xml')
                final = ET.parse(Path(tmp) / 'final-unattend.xml')
                self.assertEqual(initial.find('.//u:AutoLogon/u:LogonCount', NS).text, '1')
                self.assertEqual(final.findall('.//u:AutoLogon', NS), [])
                self.assertEqual(final.find('.//u:AdministratorPassword/u:Value', NS).text, password)
                local_accounts = final.findall('.//u:LocalAccount', NS)
                self.assertEqual(len(local_accounts), int(profile == 'windows11-insider'))
                if local_accounts:
                    account = local_accounts[0]
                    self.assertEqual(account.find('u:Name', NS).text, 'moxpack-oobe')
                    self.assertEqual(account.find('u:Group', NS).text, 'Users')
                    self.assertEqual(account.find('u:Description', NS).text, 'Moxpack temporary unattended OOBE account')
                    self.assertNotEqual(account.find('u:Password/u:Value', NS).text, password)
                    self.assertGreater(len(account.find('u:Password/u:Value', NS).text), 32)
                self.assertEqual((Path(tmp) / 'final-unattend.xml').stat().st_mode & 0o777, 0o600)

    def test_temporary_password_is_unique_between_builds(self):
        values = []
        for _ in range(2):
            with tempfile.TemporaryDirectory() as tmp:
                render.render_unattend({'id': 'windows11-insider'}, 'Windows 11 Enterprise', '', 'PrivatePassword123!', tmp)
                final = ET.parse(Path(tmp) / 'final-unattend.xml')
                values.append(final.find('.//u:LocalAccount/u:Password/u:Value', NS).text)
        self.assertNotEqual(values[0], values[1])

    def test_only_2008_final_specialize_reuses_selected_key(self):
        schema = json.loads((ROOT / 'tests/fixtures/server2008r2-oobe-schema.json').read_text())['product_key']
        for profile in render.PROFILE_DRIVERS:
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as tmp:
                render.render_unattend({'id': profile}, 'Windows fixture', FIXTURE_KEY, 'PrivatePassword123!', tmp)
                initial = ET.parse(Path(tmp) / 'Autounattend.xml')
                final = ET.parse(Path(tmp) / 'final-unattend.xml')
                self.assertEqual(initial.find('.//u:UserData/u:ProductKey/u:Key', NS).text, FIXTURE_KEY)
                shell_key = ".//u:component[@name='Microsoft-Windows-Shell-Setup']/u:ProductKey"
                self.assertEqual(initial.findall(shell_key, NS), [])
                keys = final.findall(shell_key, NS)
                self.assertEqual(len(keys), int(profile == 'server2008r2'))
                if keys:
                    supported = final.find(".//u:settings[@pass='%s']/u:component[@name='Microsoft-Windows-Shell-Setup']/u:%s" %
                                           (schema['passes'], schema['element']), NS)
                    self.assertIs(keys[0], supported)
                    self.assertEqual(keys[0].text, FIXTURE_KEY)
                    self.assertLessEqual(len(keys[0].text), schema['max_length'])
                for name in ('SkipMachineOOBE', 'SkipUserOOBE', 'AutoLogon'):
                    self.assertEqual(final.findall('.//u:' + name, NS), [])

    def test_2008_missing_key_fails_before_any_answer_is_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            seed = Path(tmp) / 'seed'
            with self.assertRaisesRegex(ValueError, 'requires an edition-matching setup key'):
                render.render_unattend({'id': 'server2008r2'}, 'Windows fixture', '', 'PrivatePassword123!', seed)
            self.assertFalse(seed.exists())


if __name__ == '__main__':
    unittest.main()
