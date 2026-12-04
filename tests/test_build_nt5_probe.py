"""Validate the native probe's real loader/import contract and reproducible build."""
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import build_nt5_probe as probe


def pe_fixture():
    data = bytearray(2048)
    data[:2] = b'MZ'
    struct.pack_into('<I', data, 60, 128)
    data[128:132] = b'PE\0\0'
    struct.pack_into('<HH', data, 132, 0x8664, 1)
    struct.pack_into('<HH', data, 148, 240, 0x22)
    struct.pack_into('<H', data, 152, 0x20b)
    struct.pack_into('<HH', data, 192, 5, 2)
    struct.pack_into('<HH', data, 200, 5, 2)
    struct.pack_into('<H', data, 220, 3)
    struct.pack_into('<I', data, 260, 16)
    struct.pack_into('<II', data, 272, 0x1000, 60)
    struct.pack_into('<IIII', data, 400, 1024, 0x1000, 1024, 512)
    struct.pack_into('<IIIII', data, 512, 0x1100, 0, 0, 0x1080, 0x1140)
    struct.pack_into('<IIIII', data, 532, 0x1120, 0, 0, 0x1090, 0x1160)
    data[640:653] = b'KERNEL32.dll\0'
    data[656:667] = b'USER32.dll\0'
    names = ['ExitProcess', 'GetStdHandle', 'WriteFile', 'GetSystemMetrics']
    for i, name in enumerate(names):
        rva = 0x1180 + 32*i
        offset = 512 + rva - 0x1000
        encoded = name.encode() + b'\0'
        data[offset+2:offset+2+len(encoded)] = encoded
        thunk = 768 + 8*i if i < 3 else 800
        struct.pack_into('<Q', data, thunk, rva)
    return data


class ProbeContractTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'probe.exe'

    def validate(self, data):
        self.path.write_bytes(data)
        return probe.validate_probe(self.path)

    def test_minimal_amd64_nt5_contract_passes(self):
        result = self.validate(pe_fixture())
        self.assertEqual(result['imports'], probe.IMPORTS)
        self.assertEqual(result['subsystem_version'], [5, 2])

    def test_newer_loader_wrong_architecture_and_extra_runtime_are_rejected(self):
        for offset, fmt, value in [(132, '<H', 0x14c), (192, '<H', 6), (200, '<H', 6),
                                   (220, '<H', 2), (148, '<H', 112), (150, '<H', 0x2022),
                                   (264+14*8, '<I', 0x1000), (264+13*8, '<I', 0x1000),
                                   (264+9*8, '<I', 0x1000), (768, '<Q', 1 << 63)]:
            with self.subTest(offset=offset, value=value):
                data = pe_fixture()
                struct.pack_into(fmt, data, offset, value)
                with self.assertRaises(ValueError):
                    self.validate(data)
        data = pe_fixture()
        data[640:652] = b'MSVCRT99.dll'
        with self.assertRaisesRegex(ValueError, 'four documented'):
            self.validate(data)
        data = pe_fixture()
        data[898:909] = b'OtherApi123'
        with self.assertRaisesRegex(ValueError, 'four documented'):
            self.validate(data)

    def test_truncated_pe_is_not_accepted(self):
        for size in (0, 64, 130, 400, 800):
            with self.subTest(size=size), self.assertRaises(ValueError):
                self.validate(pe_fixture()[:size])

    def test_existing_build_evidence_is_not_overwritten(self):
        with self.assertRaisesRegex(ValueError, 'Preserve previous'):
            probe.build_probe(Path(self.temp.name))

    @unittest.skipUnless(shutil.which('clang') and shutil.which('lld-link'), 'Clang/LLD not installed')
    def test_actual_source_build_has_exact_imports_and_repeats_byte_for_byte(self):
        first = probe.build_probe(Path(self.temp.name) / 'first')
        second = probe.build_probe(Path(self.temp.name) / 'second')
        self.assertEqual(first['sha256'], second['sha256'])
        self.assertEqual(first['path'].read_bytes(), second['path'].read_bytes())
        self.assertEqual(probe.validate_probe(first['path'])['imports'], probe.IMPORTS)


if __name__ == '__main__':
    unittest.main()
