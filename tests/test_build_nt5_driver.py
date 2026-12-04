"""Immutable public certificate pins and the real NT5 helper PE contract."""
import base64
from pathlib import Path
import hashlib
import json
import shutil
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import build_nt5_driver as driver

# Public certificates, not private keys. SHA256 is independently pinned in the builder.
PUBLIC_CERTIFICATES = {'verisign_g5': 'MIIE0zCCA7ugAwIBAgIQGNrRniZ96LtKIVjNzGs7SjANBgkqhkiG9w0BAQUFADCByjELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDlZlcmlTaWduLCBJbmMuMR8wHQYDVQQLExZWZXJpU2lnbiBUcnVzdCBOZXR3b3JrMTowOAYDVQQLEzEoYykgMjAwNiBWZXJpU2lnbiwgSW5jLiAtIEZvciBhdXRob3JpemVkIHVzZSBvbmx5MUUwQwYDVQQDEzxWZXJpU2lnbiBDbGFzcyAzIFB1YmxpYyBQcmltYXJ5IENlcnRpZmljYXRpb24gQXV0aG9yaXR5IC0gRzUwHhcNMDYxMTA4MDAwMDAwWhcNMzYwNzE2MjM1OTU5WjCByjELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDlZlcmlTaWduLCBJbmMuMR8wHQYDVQQLExZWZXJpU2lnbiBUcnVzdCBOZXR3b3JrMTowOAYDVQQLEzEoYykgMjAwNiBWZXJpU2lnbiwgSW5jLiAtIEZvciBhdXRob3JpemVkIHVzZSBvbmx5MUUwQwYDVQQDEzxWZXJpU2lnbiBDbGFzcyAzIFB1YmxpYyBQcmltYXJ5IENlcnRpZmljYXRpb24gQXV0aG9yaXR5IC0gRzUwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCvJAgIKXo1nmAMqudLO07cfLw8RRy7K+D+KQL5VwijZIUVJ/XxrcgxiV0i6CqqpkKzj/i5Vbext0uz/o9+B1fs70PbZmIVYc9gDaTY3vjgw2IIPVQT60nKWVSFJuUrjxuf6/WhkcIzSdhDY2pSS9KP6HBRTdGJaXvHcPaz3BJ023tdS1bTlr8Vd6Gw9KIl8q8ckmcY5fQGBO+QueQA5N06tRn/Arr0PO7gi+s3i+z016zy9vA9r911kTMZHRxAy3QkGSGT2RT+rCpSx4/VBEnkjWNHiDxpg8v+R70rfk/Fla4OndTRQ8Bnc+MUCH7lP59zuDMKz10/NIeWiu5T6CUVAgMBAAGjgbIwga8wDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwbQYIKwYBBQUHAQwEYTBfoV2gWzBZMFcwVRYJaW1hZ2UvZ2lmMCEwHzAHBgUrDgMCGgQUj+XTGoasjY5rw8+AatRIGCx7GS4wJRYjaHR0cDovL2xvZ28udmVyaXNpZ24uY29tL3ZzbG9nby5naWYwHQYDVR0OBBYEFH/TZafC3ey78DAJ80M5+gKvMzEzMA0GCSqGSIb3DQEBBQUAA4IBAQCTJEowX2LP2BqYLz3q3JktvXf2pXkiOOzEp6B4Eq1iDkVwZMXnl2YtmAl+X6/WzChl8gGqCBpH3vn5fJJaCGkgDdk+bW48DW7Y5gaRQBi5+MHt39tBquCWIMnNZBU4gcmU7qKEKQsTb47bDN0lAtukixlE0kF6BWlKWE9gyn6CagsCqiUXObXbf+eEZSqVir2G3l6BFoMtEMze/aiCKm0oHw0LxOXnGiYZ4fQRbxC1lfznQgUy286dUV4otp6F01vvpX1FQHKOtw5rDgb7MzVIcbidJ4vEZV8NhnacRHr2lVz2XTIIM6RUthg/aFzyQkqFOFSDX9HoLPKsEdao7WNq', 'thawte_timestamp': 'MIICoTCCAgqgAwIBAgIBADANBgkqhkiG9w0BAQQFADCBizELMAkGA1UEBhMCWkExFTATBgNVBAgTDFdlc3Rlcm4gQ2FwZTEUMBIGA1UEBxMLRHVyYmFudmlsbGUxDzANBgNVBAoTBlRoYXd0ZTEdMBsGA1UECxMUVGhhd3RlIENlcnRpZmljYXRpb24xHzAdBgNVBAMTFlRoYXd0ZSBUaW1lc3RhbXBpbmcgQ0EwHhcNOTcwMTAxMDAwMDAwWhcNMjAxMjMxMjM1OTU5WjCBizELMAkGA1UEBhMCWkExFTATBgNVBAgTDFdlc3Rlcm4gQ2FwZTEUMBIGA1UEBxMLRHVyYmFudmlsbGUxDzANBgNVBAoTBlRoYXd0ZTEdMBsGA1UECxMUVGhhd3RlIENlcnRpZmljYXRpb24xHzAdBgNVBAMTFlRoYXd0ZSBUaW1lc3RhbXBpbmcgQ0EwgZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJAoGBANYrWHhhRYZT6jR7UZztsOYuGA7+4F+oJ9O0yeB8WU4WDnNUYMF/9p8u6TqFJBU820cEY8OexJQaWt9MevPZQx08EHp5JduQ/vBR5zDWQQD9nyjfeb6Uu522FOMjhdepQeBMpHmwKxqL8vg7ij5FrHGSALSQQZj7X+36ty6K+Ig3AgMBAAGjEzARMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQEEBQADgYEAZ9viwuaHPUCDhjc1fR/OmsMMZiCouqoEiYbC9RAIDb/LogWK0E02PvTX72nGXuSwlG9KuefeW4i2e9vjJ+V2w/A1wcu1J5szedyQpgCed/r8zSeUQhac0xxo7L9c3eWpexAKMnRUEzGLhQOEkbdYATAUOK8oyvyxUBkZCayJSdM=', 'red_hat_publisher': 'MIIFBjCCA+6gAwIBAgIQVsbSZ63gf3LutGA7v4TOpTANBgkqhkiG9w0BAQUFADCBtDELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDlZlcmlTaWduLCBJbmMuMR8wHQYDVQQLExZWZXJpU2lnbiBUcnVzdCBOZXR3b3JrMTswOQYDVQQLEzJUZXJtcyBvZiB1c2UgYXQgaHR0cHM6Ly93d3cudmVyaXNpZ24uY29tL3JwYSAoYykxMDEuMCwGA1UEAxMlVmVyaVNpZ24gQ2xhc3MgMyBDb2RlIFNpZ25pbmcgMjAxMCBDQTAeFw0xNjAzMTgwMDAwMDBaFw0xODEyMjkyMzU5NTlaMGgxCzAJBgNVBAYTAlVTMRcwFQYDVQQIEw5Ob3J0aCBDYXJvbGluYTEQMA4GA1UEBxMHUmFsZWlnaDEWMBQGA1UEChQNUmVkIEhhdCwgSW5jLjEWMBQGA1UEAxQNUmVkIEhhdCwgSW5jLjCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAMA3SYpIcNIEzqqy1PNimjt3bVY1KuIuvDABkx8hKUG6rl9WDZ7ibcW6f3cKgr1bKOAeOsMSDu6i/FzB7Csd9u/a/YkASAIIw48q9iD4K6lbKvd+26eJCUVyLHcWlzVkqIEFcvCrvaqaU/YlX/antLWyHGbtOtSdN3FfY5pvvTbWxf8PJBWGO3nV9CVL1DMK3wSn3bRNbkTLttdIUYdgiX+q8QjbM/VyGz7nA9UvGO0nFWTZRdoiKWI7HA0Wm7TjW3GSxwDgoFb2BZYDDNSlfzQpZmvnKth/fQzNDwumhDw7tVicu/Y8E7BLhGwxFEaP0xZtENTpn+1f0TxPxpzL2zMCAwEAAaOCAV0wggFZMAkGA1UdEwQCMAAwDgYDVR0PAQH/BAQDAgeAMCsGA1UdHwQkMCIwIKAeoByGGmh0dHA6Ly9zZi5zeW1jYi5jb20vc2YuY3JsMGEGA1UdIARaMFgwVgYGZ4EMAQQBMEwwIwYIKwYBBQUHAgEWF2h0dHBzOi8vZC5zeW1jYi5jb20vY3BzMCUGCCsGAQUFBwICMBkMF2h0dHBzOi8vZC5zeW1jYi5jb20vcnBhMBMGA1UdJQQMMAoGCCsGAQUFBwMDMFcGCCsGAQUFBwEBBEswSTAfBggrBgEFBQcwAYYTaHR0cDovL3NmLnN5bWNkLmNvbTAmBggrBgEFBQcwAoYaaHR0cDovL3NmLnN5bWNiLmNvbS9zZi5jcnQwHwYDVR0jBBgwFoAUz5mp6nsm9EvJjo/X8AUm7+PSp50wHQYDVR0OBBYEFL/39F5yNDVDib3B3Uk3I8XJSrxaMA0GCSqGSIb3DQEBBQUAA4IBAQDWtaW0Dar82t1AdSalPEXshygnvh87Rce6PnM2/6j/ijo2DqwdlJBNjIOU4kxTFp8jEq8oM5Td48p03eCNsE23xrZl5qimxguIfHqeiBaLeQmxZavTHPNM667lQWPAfTGXHJb3RTT4siowcmGhxwJ3NGP0gNKCPHW09x3CdMNCIBfYw07cc6h9+Vm2Ysm9MhqnVhvROj+AahuhvfT9K0MJd3IcEpjXZ7aMX78Vt9/vrAIUR8EJ54YGgQsF/G9Adzs6fsfEw5Nrk8R0pueRMHRTMSroTe0VAe2nvuUU6rVI30q8+UjQCxu/ji1/JnitNkUyOPyC46zL+kfHYSnld8U1'}

def write_certificates(directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    result = {}
    for name, encoded in PUBLIC_CERTIFICATES.items():
        path = directory / (name + '.cer')
        data = base64.b64decode(encoded, validate=True)
        if hashlib.sha256(data).hexdigest() != driver.CERTIFICATES[name]['sha256']:
            raise ValueError('Public fixture differs from immutable certificate pin')
        path.write_bytes(data)
        result[name] = path
    return result


class CertificateContractTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.certificates = write_certificates(self.root / 'certificates')

    def test_exact_public_certificates_are_embedded_in_fixed_order_and_stores(self):
        header, rows = driver.certificate_header(self.certificates)
        self.assertEqual(list(rows), ['verisign_g5', 'thawte_timestamp', 'red_hat_publisher'])
        self.assertEqual([row['store'] for row in rows.values()], ['ROOT', 'ROOT', 'TrustedPublisher'])
        for name, row in rows.items():
            self.assertEqual(row['bytes'], self.certificates[name].stat().st_size)
            self.assertIn('cert_' + name, header)
            self.assertIn(row['sha256'], header)

    def test_arbitrary_extra_and_missing_certificates_are_rejected(self):
        for names in [dict(self.certificates, extra=self.certificates['verisign_g5']),
                      {key: value for key, value in self.certificates.items() if key != 'red_hat_publisher'}]:
            with self.assertRaisesRegex(ValueError, 'exactly'):
                driver.certificate_header(names)

    def test_modified_certificate_with_same_size_is_rejected(self):
        path = self.certificates['verisign_g5']
        data = bytearray(path.read_bytes()); data[-1] ^= 1; path.write_bytes(data)
        with self.assertRaisesRegex(ValueError, 'digest differs'):
            driver.certificate_header(self.certificates)

    def test_replaced_short_certificate_is_rejected(self):
        self.certificates['red_hat_publisher'].write_bytes(b'bad')
        with self.assertRaisesRegex(ValueError, 'size differs'):
            driver.certificate_header(self.certificates)

    def test_symlink_certificate_and_existing_build_output_are_rejected(self):
        if hasattr(Path, 'symlink_to'):
            link = self.root / 'linked.cer'
            try:
                link.symlink_to(self.certificates['verisign_g5'])
            except OSError:
                pass
            else:
                with self.assertRaisesRegex(ValueError, 'regular'):
                    driver.certificate_header(dict(self.certificates, verisign_g5=link))
        with self.assertRaisesRegex(ValueError, 'Preserve previous'):
            driver.build_driver(self.root, certificates=self.certificates)


@unittest.skipUnless(shutil.which('clang') and shutil.which('lld-link'), 'Clang/LLD not installed')
class NativeBuildTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name)
        cls.certificates = write_certificates(cls.root / 'certificates')
        cls.first = driver.build_driver(cls.root / 'first', certificates=cls.certificates)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_actual_helper_has_exact_original_nt5_imports(self):
        result = driver.validate_driver(self.first['path'])
        self.assertEqual(result['imports'], driver.IMPORTS)
        self.assertEqual(result['os_version'], [5, 2])
        receipt = json.loads(self.first['receipt_path'].read_text())
        self.assertTrue(receipt['passed'])
        self.assertEqual(receipt['certificates'], driver.CERTIFICATES)
        self.assertEqual(receipt['sha256'], hashlib.sha256(self.first['path'].read_bytes()).hexdigest())

    def test_build_repeats_byte_for_byte(self):
        second = driver.build_driver(self.root / 'second', certificates=self.certificates)
        self.assertEqual(self.first['path'].read_bytes(), second['path'].read_bytes())

    def test_newer_loader_architecture_extra_runtime_and_ordinal_are_rejected(self):
        original = self.first['path'].read_bytes()
        pe = struct.unpack_from('<I', original, 60)[0]
        optional = pe + 24
        for offset, fmt, value in [(pe+4, '<H', 0x14c), (optional+40, '<H', 6),
                                  (optional+48, '<H', 6), (optional+68, '<H', 2),
                                  (optional+112+14*8, '<I', 0x1000),
                                  (optional+112+13*8, '<I', 0x1000),
                                  (optional+112+9*8, '<I', 0x1000)]:
            with self.subTest(offset=offset):
                data = bytearray(original); struct.pack_into(fmt, data, offset, value)
                path = self.root / 'bad.exe'; path.write_bytes(data)
                with self.assertRaises(ValueError):
                    driver.validate_driver(path)
        for old, new in [(b'GetVersionExW', b'GetVersionExX'), (b'crypt32.dll', b'msvcrt9.dll')]:
            self.assertIn(old, original)
            path = self.root / 'bad-import.exe'; path.write_bytes(original.replace(old, new))
            with self.assertRaisesRegex(ValueError, 'API contract'):
                driver.validate_driver(path)

    def test_truncated_helper_is_rejected(self):
        original = self.first['path'].read_bytes()
        for size in (0, 64, 128, 400, len(original)//2):
            path = self.root / 'truncated.exe'; path.write_bytes(original[:size])
            with self.subTest(size=size), self.assertRaises(ValueError):
                driver.validate_driver(path)


if __name__ == '__main__':
    unittest.main()
