#!/usr/bin/env python3
"""Build the fixed NT5 VirtIO serial installer and read-only verifier without a CRT."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'windows/legacy2003'
HARDWARE_ID = r'PCI\VEN_1AF4&DEV_1003&SUBSYS_00031AF4&REV_00'
CERTIFICATES = {
    'verisign_g5': {
        'bytes': 1239, 'sha256': '9acfab7e43c8d880d06b262a94deeee4b4659989c3d0caf19baf6405e41ab7df',
        'sha1': '4eb6d578499b1ccf5f581ead56be3d9b6744a5e5', 'store': 'ROOT'},
    'thawte_timestamp': {
        'bytes': 677, 'sha256': '6b6c1e01f590f5afc5fcf85cd0b9396884048659fc2c6d1170d68b045216c3fd',
        'sha1': 'be36a4562fb2ee05dbb3d32323adf445084ed656', 'store': 'ROOT'},
    'red_hat_publisher': {
        'bytes': 1290, 'sha256': 'b195a25b6b83e3fa5d3bb447d30e399fa4bd52fc15c99dfc7e0512f6a0192453',
        'sha1': '66ed6843b0f6dc9b636c6814e53a26983ef32b4e', 'store': 'TrustedPublisher'},
}
IMPORTS = {
    'crypt32.dll': sorted(['CertAddCertificateContextToStore', 'CertCloseStore',
                          'CertCreateCertificateContext', 'CertFindCertificateInStore',
                          'CertFreeCertificateContext', 'CertGetCertificateContextProperty', 'CertOpenStore']),
    'kernel32.dll': sorted(['CloseHandle', 'CreateFileW', 'ExitProcess', 'GetCommandLineW',
                           'GetLastError', 'GetStdHandle', 'GetVersionExW', 'WriteFile']),
    'newdev.dll': ['UpdateDriverForPlugAndPlayDevicesW'],
    'setupapi.dll': ['SetupVerifyInfFileW'],
    'wintrust.dll': ['CryptCATAdminCalcHashFromFileHandle', 'WinVerifyTrust'],
}


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def certificate_header(certificates):
    """Embed only the three immutable public certificates; no metadata can add trust."""
    if set(certificates) != set(CERTIFICATES):
        raise ValueError('NT5 driver requires exactly the three pinned certificates')
    lines = ['/* Generated only from the immutable public certificate pins. */']
    records = {}
    for name, expected in CERTIFICATES.items():
        path = Path(certificates[name])
        if path.is_symlink() or not path.is_file():
            raise ValueError('Certificate input must be a regular file')
        if path.stat().st_size != expected['bytes']:
            raise ValueError('Pinned certificate size differs: ' + name)
        data = path.read_bytes()
        if (hashlib.sha256(data).hexdigest() != expected['sha256'] or
                hashlib.sha1(data).hexdigest() != expected['sha1']):
            raise ValueError('Pinned certificate digest differs: ' + name)
        records[name] = dict(expected)
        lines.append('static const BYTE cert_' + name + '[] = {' + ','.join(str(v) for v in data) + '};')
        lines.append('static const BYTE hash_' + name + '[20] = {' +
                     ','.join(str(v) for v in bytes.fromhex(expected['sha1'])) + '};')
    lines.append('static const PINNED_CERT certificates[3] = {')
    for name, expected in CERTIFICATES.items():
        lines.append('{cert_' + name + ',sizeof(cert_' + name + '),hash_' + name + ',L"' +
                     expected['store'] + '"},')
    lines.append('};')
    receipt = [{key: expected[key] for key in ('store', 'sha1', 'sha256')}
               for expected in CERTIFICATES.values()]
    lines.append('static const char certificate_json[] = ' +
                 json.dumps(json.dumps(receipt, separators=(',', ':'))) + ';')
    return '\n'.join(lines) + '\n', records


def validate_driver(path):
    """Check complete imports and the original AMD64 NT5 loader interface."""
    data = Path(path).read_bytes()
    def read(fmt, offset):
        if offset < 0 or offset + struct.calcsize(fmt) > len(data):
            raise ValueError('Truncated NT5 driver helper PE')
        return struct.unpack_from(fmt, data, offset)
    if len(data) > 65536 or data[:2] != b'MZ':
        raise ValueError('NT5 driver helper must be a small PE executable')
    pe = read('<I', 60)[0]
    if data[pe:pe + 4] != b'PE\0\0':
        raise ValueError('Invalid NT5 driver helper PE header')
    machine, sections = read('<HH', pe + 4)
    optional_size, characteristics = read('<HH', pe + 20)
    optional = pe + 24
    if (machine != 0x8664 or read('<H', optional)[0] != 0x20b or
            not characteristics & 2 or characteristics & 0x2000):
        raise ValueError('NT5 driver helper must be an AMD64 executable')
    os_version = read('<HH', optional + 40)
    subsystem_version = read('<HH', optional + 48)
    if os_version != (5, 2) or subsystem_version != (5, 2) or read('<H', optional + 68)[0] != 3:
        raise ValueError('NT5 driver helper requires the console 5.2 loader interface')
    if read('<I', optional + 108)[0] < 16 or optional_size < 240 or not 1 <= sections <= 16:
        raise ValueError('Unexpected NT5 driver helper PE layout')
    directories = [read('<II', optional + 112 + 8 * i) for i in range(16)]
    if any(directories[index] != (0, 0) for index in (0, 9, 13, 14)):
        raise ValueError('NT5 helper cannot have exports, TLS, delayed imports or CLR dependencies')
    mapping = []
    for index in range(sections):
        _, address, raw_size, offset = read('<IIII', optional + optional_size + 40 * index + 8)
        if offset + raw_size > len(data):
            raise ValueError('Truncated NT5 driver helper section')
        mapping.append((address, raw_size, offset))
    def file_offset(address, size=1):
        for start, length, offset in mapping:
            if start <= address and address + size <= start + length:
                return offset + address - start
        raise ValueError('NT5 helper RVA is outside file-backed sections')
    def string(address):
        offset = file_offset(address)
        end = data.find(b'\0', offset, min(offset + 256, len(data)))
        if end < 0:
            raise ValueError('Unterminated NT5 helper import')
        return data[offset:end].decode('ascii')
    address, size = directories[1]
    if not address or not 40 <= size <= 1024 or size % 20:
        raise ValueError('NT5 helper lacks a bounded import table')
    imports = {}
    ended = False
    for position in range(0, size, 20):
        row = read('<IIIII', file_offset(address + position, 20))
        if row == (0, 0, 0, 0, 0):
            ended = True
            break
        lookup, timestamp, forwarder, name, iat = row
        dll = string(name).lower()
        if dll in imports or not lookup or not iat or timestamp or forwarder:
            raise ValueError('Unexpected NT5 helper import descriptor')
        functions = []
        for index in range(32):
            item = read('<Q', file_offset(lookup + index * 8, 8))[0]
            if not item:
                break
            if item >> 63:
                raise ValueError('NT5 helper imports must name their functions')
            functions.append(string(item + 2))
        else:
            raise ValueError('Unbounded NT5 helper imports')
        imports[dll] = sorted(functions)
    if not ended or imports != IMPORTS:
        raise ValueError('NT5 helper imports differ from the fixed NT5 API contract')
    return {'architecture': 'amd64', 'os_version': list(os_version),
            'subsystem': 'console', 'subsystem_version': list(subsystem_version), 'imports': imports}


def build_driver(output, *, certificates, source_dir=SOURCE):
    output = Path(output).resolve()
    if output.exists():
        raise ValueError('Preserve previous NT5 driver build evidence; choose a new output directory')
    header, certificate_records = certificate_header(certificates)
    compiler, linker = shutil.which('clang'), shutil.which('lld-link')
    if not compiler or not linker:
        raise ValueError('NT5 preparation requires Clang and LLD (clang and lld-link)')
    output.mkdir(parents=True, mode=0o700)
    commands = []
    def run(arguments):
        result = subprocess.run(arguments, cwd=output, capture_output=True, text=True, timeout=60)
        commands.append({'arguments': arguments, 'exit_code': result.returncode,
                         'stdout': result.stdout[-16000:], 'stderr': result.stderr[-16000:]})
        if result.returncode:
            raise RuntimeError('NT5 driver helper build failed: ' + result.stderr[-4000:])
        return result.stdout.strip()
    receipt = {'schema_version': 1, 'passed': False, 'commands': commands, 'sources': {},
               'certificates': certificate_records, 'hardware_id': HARDWARE_ID,
               'actions': {'install': [], 'verify': ['--verify'], 'self_test': ['--self-test']}}
    try:
        receipt['toolchain'] = {'clang': {'path': compiler, 'sha256': sha256(Path(compiler).resolve()),
                                        'version': run([compiler, '--version'])},
                                'lld': {'path': linker, 'sha256': sha256(Path(linker).resolve()),
                                        'version': run([linker, '--version'])}}
        names = ['DriverInstall.c'] + ['driverinstall-' + name[:-4] + '.def' for name in IMPORTS]
        for name in names:
            source = Path(source_dir) / name
            if source.is_symlink() or not source.is_file():
                raise ValueError('NT5 helper source must be a regular file')
            shutil.copyfile(source, output / name)
            receipt['sources'][name] = {'sha256': sha256(source), 'bytes': source.stat().st_size}
        header_path = output / 'DriverCertificates.h'
        header_path.write_text(header, encoding='ascii')
        receipt['generated_header_sha256'] = sha256(header_path)
        for name in IMPORTS:
            dll = name[:-4]
            run([linker, '/lib', '/nologo', '/machine:x64', '/def:driverinstall-' + dll + '.def',
                 '/out:' + dll + '.lib'])
        run([compiler, '--target=x86_64-pc-windows-msvc', '-std=c99', '-Oz', '-Werror',
             '-Wall', '-Wextra', '-ffreestanding', '-fno-builtin', '-fno-stack-protector',
             '-c', 'DriverInstall.c', '-o', 'DriverInstall.obj'])
        run([linker, '/nologo', '/nodefaultlib', '/entry:driver_entry', '/subsystem:console,5.02',
             '/osversion:5.2', '/machine:x64', '/timestamp:0', '/out:driverinstall.exe',
             'DriverInstall.obj'] + [name[:-4] + '.lib' for name in IMPORTS])
        executable = output / 'driverinstall.exe'
        receipt.update(passed=True, pe=validate_driver(executable), sha256=sha256(executable),
                       bytes=executable.stat().st_size)
    except Exception as error:
        receipt['error'] = str(error)
        raise
    finally:
        receipt_path = output / 'build-receipt.json'
        receipt_path.write_text(json.dumps(receipt, indent=2) + '\n')
        for path in output.iterdir():
            if path.is_file():
                path.chmod(0o600)
    return {'path': executable, 'receipt_path': receipt_path, 'sha256': receipt['sha256'],
            'bytes': receipt['bytes']}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    for key in CERTIFICATES:
        parser.add_argument('--' + key.replace('_', '-'), required=True, type=Path)
    args = parser.parse_args()
    result = build_driver(args.output, certificates={key: getattr(args, key) for key in CERTIFICATES})
    print(json.dumps({key: str(value) if isinstance(value, Path) else value for key, value in result.items()}))
