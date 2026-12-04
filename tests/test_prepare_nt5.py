"""Exercise private media integrity and preservation with a real ISO round trip."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import prepare_nt5 as media


class MediaTests(unittest.TestCase):
    def test_pinned_inputs_reject_corruption_wrong_size_and_links(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'original.iso'
            path.write_bytes(b'original')
            row = {'bytes': 8, 'sha256': hashlib.sha256(b'original').hexdigest()}
            self.assertEqual(media.checked(path, row), path)
            link = Path(temporary) / 'link.iso'; link.symlink_to(path)
            with self.assertRaises(ValueError):
                media.checked(link, row)
            path.write_bytes(b'corrupt!')
            with self.assertRaises(ValueError):
                media.checked(path, row)
            path.write_bytes(b'original!')
            with self.assertRaises(ValueError):
                media.checked(path, row)

    def test_download_hosts_and_scheme_are_exact(self):
        for url in ('http://download.microsoft.com/a.exe', 'https://download.microsoft.com.evil/a.exe',
                    'https://user@download.microsoft.com/a.exe', 'file:///tmp/a.exe'):
            with self.subTest(url=url):
                self.assertFalse(media.allowed_download(url))
        self.assertTrue(media.allowed_download('https://catalog.s.download.windowsupdate.com/a.exe'))

    @unittest.skipUnless(shutil.which('xorriso'), 'Requires xorriso')
    def test_real_remaster_preserves_boot_and_original_and_private_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            tree = work / 'source'; (tree / 'AMD64').mkdir(parents=True)
            (tree / 'boot.img').write_bytes(bytes(range(256)) * 8)
            (tree / 'AMD64/TXTSETUP.SIF').write_bytes(b'original setup\r\n')
            (tree / 'AMD64/UTOPIA~1.WA_').write_bytes(b'8.3 original file')
            original = work / 'original.iso'
            subprocess.run(['xorriso', '-as', 'mkisofs', '-quiet', '-J', '-R', '-b', 'boot.img',
                            '-hide', 'boot.catalog', '-hide-joliet', 'boot.catalog',
                            '-no-emul-boot', '-boot-load-size', '4', '-o', str(original), str(tree)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            extracted = work / 'extracted'
            media.extract_iso(original, extracted, work / 'extract.log')
            overlay = work / 'overlay'; (overlay / 'AMD64').mkdir(parents=True)
            (overlay / 'AMD64/WINNT.SIF').write_bytes(b'private answer fixture')
            (overlay / '$OEM$/$1/Moxpack').mkdir(parents=True)
            (overlay / '$OEM$/$1/Moxpack/Bootstrap.vbs').write_bytes(b'bootstrap fixture')
            output = work / 'ready.iso'
            receipt = media.remaster(original, extracted, overlay, output, work)
            self.assertEqual(receipt['boot'], media.boot_signature(original))
            self.assertEqual(receipt['overlay_files_verified'], 2)
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            with self.assertRaisesRegex(ValueError, 'overwrite'):
                media.remaster(original, extracted, overlay, output, work)
            with output.open('r+b') as stream:
                # Corrupt the El Torito descriptor independently of xorriso.
                stream.seek(17 * 2048 + 71); stream.write(b'\0' * 4)
            with self.assertRaises(ValueError):
                media.boot_signature(output)


if __name__ == '__main__':
    unittest.main()
