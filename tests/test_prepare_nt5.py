"""Exercise private media integrity and preservation with a real ISO round trip."""
import hashlib
import copy
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import prepare_nt5 as media


class MediaTests(unittest.TestCase):
    def test_selected_channel_rejects_the_other_channels_cd1(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lock = {'media': {}}
            for channel in ('retail', 'volume'):
                rows = {}
                for disc, data in [('cd1', channel.encode()), ('cd2', b'shared R2 components')]:
                    path = root / (channel + '-' + disc + '.iso')
                    path.write_bytes(data)
                    rows[disc] = {'edition': 'Enterprise', 'channel': channel,
                                  'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}
                lock['media'][channel] = rows
            for channel in ('retail', 'volume'):
                config = {'edition': 'Enterprise', 'channel': channel,
                          'cd1_path': root / (channel + '-cd1.iso'),
                          'cd2_path': root / 'retail-cd2.iso'}
                rows, selected = media.select_media(config, lock)
                self.assertEqual(rows, lock['media'][channel])
                self.assertEqual(selected['cd1'], config['cd1_path'])
                config['cd1_path'] = root / (('volume' if channel == 'retail' else 'retail') + '-cd1.iso')
                with self.assertRaisesRegex(ValueError, 'pinned bytes'):
                    media.select_media(config, lock)
            for change in ({'channel': 'oem'}, {'channel': None}, {'edition': 'Standard'}):
                with self.assertRaisesRegex(ValueError, 'explicit retail or volume'):
                    media.select_media(dict(config, **change), lock)
            wrong_lock = copy.deepcopy(lock)
            wrong_lock['media']['volume']['cd2']['channel'] = 'retail'
            with self.assertRaisesRegex(ValueError, 'pins do not match'):
                media.select_media(config, wrong_lock)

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
            (tree / 'WIN51').write_bytes(b'extensionless marker')
            long_name = 'SYSTEM.WEB.SECURITY.SINGLESIGNON.PERMISSIONS.RESOURCES.DLL'
            (tree / 'AMD64' / long_name).write_bytes(b'original long NT5 name')
            original = work / 'original.iso'
            subprocess.run(['xorriso', '-as', 'mkisofs', '-quiet', '-J', '-R', '-b', 'boot.img',
                            '-hide', 'boot.catalog', '-hide-joliet', 'boot.catalog',
                            '-hide', 'boot.img', '-hide-joliet', 'boot.img',
                            '-no-emul-boot', '-boot-load-size', '4', '-o', str(original), str(tree)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            extracted = work / 'extracted'
            media.extract_iso(original, extracted, work / 'extract.log')
            self.assertFalse((extracted / 'boot.img').exists())
            signature, image = media.read_boot_image(original)
            self.assertEqual(image, (tree / 'boot.img').read_bytes())
            self.assertEqual(signature['load_segment'], 0)
            overlay = work / 'overlay'; (overlay / 'AMD64').mkdir(parents=True)
            (overlay / 'AMD64/WINNT.SIF').write_bytes(b'private answer fixture')
            (overlay / '$OEM$/$1/Moxpack').mkdir(parents=True)
            (overlay / '$OEM$/$1/Moxpack/Bootstrap.vbs').write_bytes(b'bootstrap fixture')
            output = work / 'ready.iso'
            receipt = media.remaster(original, extracted, overlay, output, work)
            self.assertEqual(receipt['boot'], media.boot_signature(original))
            self.assertEqual(receipt['original_files_verified'], 4)
            self.assertEqual(receipt['overlay_files_verified'], 2)
            self.assertEqual(receipt['primary_overlay_files_verified'], 2)
            self.assertEqual(receipt['primary_original_files_verified'], 4)
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            self.assertEqual((work / 'original-boot-image.bin').read_bytes(), image)
            self.assertEqual((work / 'original-boot-image.bin').stat().st_mode & 0o777, 0o600)
            verified = work / 'verified-again'
            media.extract_iso(output, verified, work / 'verified-again.log')
            self.assertEqual((verified / media.BOOT_IMAGE).read_bytes(), image)
            self.assertFalse((verified / media.BOOT_CATALOG).exists())
            primary = work / 'primary-again'
            media.extract_iso(output, primary, work / 'primary-again.log', primary=True)
            self.assertEqual((primary / '$OEM$/$1/Moxpack/Bootstrap.vbs').read_bytes(), b'bootstrap fixture')
            self.assertEqual((primary / 'AMD64/WINNT.SIF').read_bytes(), b'private answer fixture')
            self.assertEqual((primary / 'WIN51').read_bytes(), b'extensionless marker')
            self.assertEqual((primary / 'AMD64' / long_name).read_bytes(), b'original long NT5 name')
            with self.assertRaisesRegex(ValueError, 'overwrite'):
                media.remaster(original, extracted, overlay, output, work)
            with output.open('r+b') as stream:
                # Corrupt the El Torito descriptor independently of xorriso.
                stream.seek(17 * 2048 + 71); stream.write(b'\0' * 4)
            with self.assertRaises(ValueError):
                media.boot_signature(output)

    def test_reserved_boot_paths_reject_files_and_directories_before_remastering(self):
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            original = work / 'source'; original.mkdir()
            overlay = work / 'overlay'; overlay.mkdir()
            signature = {'platform': 'BIOS', 'load_segment': 0, 'sectors': 4, 'sha256': 'a' * 64}
            for tree in (original, overlay):
                for name in (media.BOOT_IMAGE.lower(), media.BOOT_CATALOG):
                    for directory in (False, True):
                        candidate = tree / name
                        candidate.mkdir() if directory else candidate.write_bytes(b'collision')
                        with patch.object(media, 'read_boot_image', return_value=(signature, b'x' * 2048)), \
                             patch.object(media, 'run') as run:
                            with self.assertRaisesRegex(ValueError, 'reserved NT5 boot path'):
                                media.remaster(work/'source.iso', original, overlay, work/'new.iso', work)
                            run.assert_not_called()
                        candidate.rmdir() if directory else candidate.unlink()

    def test_nonzero_load_segment_is_never_silently_changed(self):
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            signature = {'platform': 'BIOS', 'load_segment': 0x7c0, 'sectors': 4, 'sha256': 'a' * 64}
            with patch.object(media, 'read_boot_image', return_value=(signature, b'x' * 2048)), \
                 patch.object(media, 'run') as run:
                with self.assertRaisesRegex(ValueError, 'nonzero NT5 boot load segment'):
                    media.remaster(work/'source.iso', work/'tree', work/'overlay', work/'new.iso', work)
                run.assert_not_called()

    def test_boot_parser_rejects_truncated_load_image(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'truncated.iso'
            data = bytearray(21 * 2048 - 1)
            descriptor = 16 * 2048
            data[descriptor:descriptor+7] = b'\x00CD001\x01'
            data[descriptor+7:descriptor+30] = b'EL TORITO SPECIFICATION'
            struct.pack_into('<I', data, descriptor + 71, 19)
            catalog = 19 * 2048
            data[catalog] = 1
            data[catalog+30:catalog+32] = b'\x55\xaa'
            checksum = (-sum(struct.unpack_from('<16H', data, catalog))) % 65536
            struct.pack_into('<H', data, catalog + 28, checksum)
            data[catalog+32:catalog+34] = b'\x88\x00'
            struct.pack_into('<HI', data, catalog + 38, 4, 20)
            path.write_bytes(data)
            with self.assertRaisesRegex(ValueError, 'Truncated NT5 boot image'):
                media.read_boot_image(path)


if __name__ == '__main__':
    unittest.main()
