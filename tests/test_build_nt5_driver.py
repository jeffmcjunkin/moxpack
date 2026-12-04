"""Immutable public certificate pins and the real NT5 helper PE contract."""
import base64
from pathlib import Path
import hashlib
import json
import os
import shutil
import struct
import subprocess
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


# Execute the production C control flow with a narrow fake Windows boundary.
# Only dllimport decoration is removed; the OS guard and all verification logic
# remain intact. Mutating API calls abort the test process immediately.
VERIFY_HARNESS = r'''
#include <stdio.h>
#include <stdlib.h>
static DWORD mock_error;
static const char *scenario;
static DWORD installed_checks;
static CERT_CONTEXT mock_contexts[3];
void ExitProcess(DWORD code) {
    if (!code && installed_checks != 1) exit(97);
    exit((int)code);
}
DWORD GetLastError(void) { return mock_error; }
HANDLE GetStdHandle(DWORD value) { (void)value; return (HANDLE)1; }
BOOL WriteFile(HANDLE handle, const void *data, DWORD bytes, DWORD *written, void *overlap) {
    (void)handle; (void)overlap; *written = (DWORD)fwrite(data, 1, bytes, stdout); return *written == bytes;
}
WCHAR *GetCommandLineW(void) { return (WCHAR *)L"driverinstall.exe --verify"; }
BOOL GetVersionExW(OS_INFO *os) {
    os->platform=2; os->major=5; os->minor=2; os->sp_major=2; os->product_type=3; return 1;
}
HANDLE CreateFileW(const WCHAR *path, DWORD access, DWORD share, void *security,
                   DWORD disposition, DWORD flags, HANDLE template_file) {
    DWORD i; (void)security; (void)flags; (void)template_file;
    if (access != 0x80000000 || share != 1 || disposition != 3) exit(96);
    for (i=0;i<3;i++) if (same_wide(path,members[i],0)) return (HANDLE)(ULONG_PTR)(i+1);
    if (same_wide(path,installed_sys_path,0)) return (HANDLE)4;
    exit(95);
}
BOOL CloseHandle(HANDLE handle) { (void)handle; return 1; }
const CERT_CONTEXT *CertCreateCertificateContext(DWORD encoding, const BYTE *data, DWORD bytes) {
    DWORD i; if (encoding != 1) exit(94);
    for (i=0;i<3;i++) if (data == certificates[i].data && bytes == certificates[i].bytes) {
        mock_contexts[i].encoded=data; mock_contexts[i].bytes=bytes; return &mock_contexts[i];
    }
    exit(93);
}
BOOL CertFreeCertificateContext(const CERT_CONTEXT *context) { (void)context; return 1; }
BOOL CertGetCertificateContextProperty(const CERT_CONTEXT *context, DWORD property, void *data, DWORD *bytes) {
    DWORD i,j; if (property != 3 || *bytes != 20) exit(92);
    for (i=0;i<3;i++) if (context == &mock_contexts[i]) {
        for(j=0;j<20;j++) ((BYTE*)data)[j]=certificates[i].sha1[j]; return 1;
    }
    exit(91);
}
HANDLE CertOpenStore(const char *provider, DWORD encoding, ULONG_PTR crypt, DWORD flags, const void *name) {
    (void)encoding; (void)crypt;
    if ((ULONG_PTR)provider != 10 || flags != (0x20000|0x4000|0x8000)) exit(90);
    if (same_wide(name,L"ROOT",0)) return (HANDLE)1;
    if (same_wide(name,L"TrustedPublisher",0)) return (HANDLE)2;
    exit(89);
}
BOOL CertCloseStore(HANDLE store,DWORD flags) { (void)store; (void)flags; return 1; }
BOOL CertAddCertificateContextToStore(HANDLE s,const CERT_CONTEXT *c,DWORD d,const CERT_CONTEXT **o) {
    (void)s;(void)c;(void)d;(void)o; exit(88);
}
const CERT_CONTEXT *CertFindCertificateInStore(HANDLE store,DWORD encoding,DWORD flags,DWORD type,
                                               const void *parameter,const CERT_CONTEXT *previous) {
    DWORD i; const HASH_BLOB *hash=parameter;
    if (encoding!=1 || flags || type!=0x10000 || previous || hash->bytes!=20) exit(87);
    for(i=0;i<3;i++) if (same_bytes(hash->data,certificates[i].sha1,20)) {
        if (store != (HANDLE)(ULONG_PTR)(i==2?2:1)) exit(86);
        if (scenario[0]=='m' && i==2) { mock_error=0x80092004; return 0; }
        return &mock_contexts[i];
    }
    exit(85);
}
BOOL SetupVerifyInfFileW(const WCHAR *path,void *platform,INF_SIGNER *info) {
    DWORD i; if (!same_wide(path,inf_path,0) || platform || info->size!=sizeof(*info)) exit(84);
    for(i=0;(info->catalog[i]=catalog_path[i]);i++) {}
    for(i=0;(info->signer[i]=L"Red Hat, Inc."[i]);i++) {}
    mock_error=scenario[0]=='i'?0xe0000242:0xe0000241; return 0;
}
BOOL UpdateDriverForPlugAndPlayDevicesW(HANDLE w,const WCHAR *id,const WCHAR *path,DWORD flags,BOOL *reboot) {
    (void)w;(void)id;(void)path;(void)flags;(void)reboot; exit(83);
}
BOOL CryptCATAdminCalcHashFromFileHandle(HANDLE file,DWORD *bytes,BYTE *hash,DWORD flags) {
    DWORD i; (void)file; if (*bytes!=20 || flags) exit(82);
    for(i=0;i<20;i++) hash[i]=(BYTE)i; return 1;
}
LONG WinVerifyTrust(HANDLE window,const GUID *action_id,TRUST_DATA *trust) {
    if (window!=INVALID_HANDLE || action_id!=&generic_verify || trust->flags || trust->ui!=2 ||
        trust->choice!=2 || trust->revocation || trust->size!=80 || trust->catalog->size!=64 ||
        !same_wide(trust->catalog->catalog,catalog_path,0)) exit(81);
    if (trust->state_action==2) return 0;
    if (trust->state_action!=1) exit(80);
    if (same_wide(trust->catalog->member,installed_sys_path,0)) {
        installed_checks++;
        if (scenario[0]=='b') return (LONG)0x800b0109;
    } else if (scenario[0]=='s') return (LONG)0x800b0109;
    return 0;
}
int main(void) { scenario=getenv("DRIVER_VERIFY_CASE"); if(!scenario) return 79; driver_entry(); return 78; }
'''


@unittest.skipUnless(shutil.which('clang') and os.name != 'nt', 'Host C boundary harness requires Clang')
class ReadOnlyDriverTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name)
        cls.addClassCleanup(cls.temp.cleanup)
        headers = subprocess.run([shutil.which('clang'), '-E', '-x', 'c', '-'],
                                 input='#include <stdio.h>\n', capture_output=True, text=True, timeout=10)
        if headers.returncode and "'stdio.h' file not found" in headers.stderr:
            raise unittest.SkipTest('Host C headers are unavailable; PE tests still run')
        if headers.returncode:
            raise RuntimeError(headers.stderr)
        pins = write_certificates(cls.root / 'certificates')
        header, _ = driver.certificate_header(pins)
        (cls.root / 'DriverCertificates.h').write_text(header)
        source = (driver.SOURCE / 'DriverInstall.c').read_text()
        source = source.replace('#define API __declspec(dllimport)', '#define API')
        (cls.root / 'verify.c').write_text(source + VERIFY_HARNESS)
        cls.binary = cls.root / 'verify'
        subprocess.run([shutil.which('clang'), '-std=c99', '-fshort-wchar', '-Werror',
                        str(cls.root / 'verify.c'), '-o', str(cls.binary)], check=True,
                       capture_output=True, text=True, timeout=30)

    def run_case(self, case):
        result = subprocess.run([str(self.binary)], env=dict(os.environ, DRIVER_VERIFY_CASE=case),
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(result.stderr, '')
        self.assertLess(len(result.stdout), 4096)
        self.assertIn(result.returncode, (0, 1), 'Unexpected or mutating native API call')
        return result.returncode, json.loads(result.stdout)

    def test_read_only_native_verification_checks_installed_sys_and_all_stores(self):
        status, receipt = self.run_case('valid')
        self.assertEqual(status, 0)
        self.assertEqual(receipt['action'], 'driver-verify')
        self.assertEqual(receipt['stage'], 'complete')
        self.assertEqual(receipt['install_flags'], 0)
        for field in ('passed', 'read_only', 'source_catalog_trusted', 'installed_sys_trusted', 'authenticode_trusted'):
            self.assertIs(receipt[field], True)
        self.assertIs(receipt['store_writes'], False)
        self.assertIs(receipt['reboot_required'], False)
        self.assertEqual(receipt['signature_result'], 0xe0000241)
        self.assertEqual(receipt['installed_sys_path'], r'C:\WINDOWS\System32\drivers\vioser.sys')

    def test_missing_trust_or_untrusted_source_installed_sys_and_inf_fail_closed(self):
        for case, stage, error in [('missing-publisher', 'certificate-store', 0x80092004),
                                   ('source-untrusted', 'catalog-signature', 0x800b0109),
                                   ('bad-installed-sys', 'installed-sys-signature', 0x800b0109),
                                   ('inf-untrusted', 'inf-signature', 0xe0000242)]:
            with self.subTest(case=case):
                status, receipt = self.run_case(case)
                self.assertEqual(status, 1)
                self.assertIs(receipt['passed'], False)
                self.assertEqual(receipt['stage'], stage)
                self.assertEqual(receipt['win32_error'], error)
                self.assertIs(receipt['store_writes'], False)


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
