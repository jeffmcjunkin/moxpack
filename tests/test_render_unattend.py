"""Verify supported client OOBE account creation without persistent autologon."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('moxpack_render', ROOT / 'tools/render_unattend.py')
render = importlib.util.module_from_spec(spec)
spec.loader.exec_module(render)
NS = {'u': render.NS}


class UnattendTests(unittest.TestCase):
    def test_initial_launcher_fits_runonce_after_xml_decoding(self):
        for profile in render.PROFILE_DRIVERS:
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as tmp:
                render.render_unattend({'id':profile}, 'Windows fixture', '', 'PrivatePassword123!', tmp)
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
                render.render_unattend({'id': profile}, 'Windows <Enterprise>', '', password, tmp)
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


if __name__ == '__main__':
    unittest.main()
