#!/usr/bin/env python3
"""Build the small NT5 R2 probe from source with Clang/LLD, without an SDK/CRT."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'windows/legacy2003'
IMPORTS = {'kernel32.dll': ['ExitProcess', 'GetStdHandle', 'WriteFile'],
           'user32.dll': ['GetSystemMetrics']}


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def validate_probe(path):
    """Check the actual PE architecture, loader requirements and complete imports."""
    data = Path(path).read_bytes()
    def read(fmt, offset):
        if offset < 0 or offset + struct.calcsize(fmt) > len(data):
            raise ValueError('Truncated NT5 probe PE')
        return struct.unpack_from(fmt, data, offset)
    if len(data) > 65536 or data[:2] != b'MZ':
        raise ValueError('NT5 probe must be a small PE executable')
    pe = read('<I', 60)[0]
    if data[pe:pe + 4] != b'PE\0\0':
        raise ValueError('Invalid NT5 probe PE header')
    machine, sections = read('<HH', pe + 4)
    optional_size, characteristics = read('<HH', pe + 20)
    optional = pe + 24
    if (machine != 0x8664 or read('<H', optional)[0] != 0x20b or
            not characteristics & 2 or characteristics & 0x2000):
        raise ValueError('NT5 probe must be an AMD64 executable')
    os_version = read('<HH', optional + 40)
    subsystem_version = read('<HH', optional + 48)
    if os_version > (5, 2) or subsystem_version != (5, 2) or read('<H', optional + 68)[0] != 3:
        raise ValueError('NT5 probe requires the console 5.2 loader interface')
    count = read('<I', optional + 108)[0]
    if count < 16 or optional_size < 240 or not 1 <= sections <= 16:
        raise ValueError('Unexpected NT5 probe PE layout')
    directories = [read('<II', optional + 112 + 8 * i) for i in range(16)]
    if any(directories[index] != (0, 0) for index in (0, 9, 13, 14)):
        raise ValueError('NT5 probe cannot have exports, TLS, delayed imports or CLR dependencies')
    mapping = []
    for index in range(sections):
        size, address, raw_size, offset = read('<IIII', optional + optional_size + 40 * index + 8)
        if offset + raw_size > len(data):
            raise ValueError('Truncated NT5 probe section')
        mapping.append((address, raw_size, offset))
    def file_offset(address, size=1):
        for start, length, offset in mapping:
            if start <= address and address + size <= start + length:
                return offset + address - start
        raise ValueError('NT5 probe RVA is outside its file-backed sections')
    def string(address):
        offset = file_offset(address)
        end = data.find(b'\0', offset, min(offset + 256, len(data)))
        if end < 0:
            raise ValueError('Unterminated NT5 probe import')
        return data[offset:end].decode('ascii')
    address, size = directories[1]
    if not address or not 40 <= size <= 1024 or size % 20:
        raise ValueError('NT5 probe lacks its bounded import table')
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
            raise ValueError('Unexpected NT5 probe import descriptor')
        functions = []
        for index in range(16):
            item = read('<Q', file_offset(lookup + index * 8, 8))[0]
            if item == 0:
                break
            if item >> 63:
                raise ValueError('NT5 probe imports must name their functions')
            functions.append(string(item + 2))
        else:
            raise ValueError('Unbounded NT5 probe imports')
        imports[dll] = sorted(functions)
    if not ended or imports != IMPORTS:
        raise ValueError('NT5 probe imports differ from the four documented NT5 APIs')
    return {'architecture': 'amd64', 'os_version': list(os_version),
            'subsystem': 'console', 'subsystem_version': list(subsystem_version), 'imports': imports}


def build_probe(output, *, source_dir=SOURCE):
    output = Path(output).resolve()
    if output.exists():
        raise ValueError('Preserve previous NT5 probe evidence; choose a new output directory')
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
            raise RuntimeError('NT5 probe build failed: ' + result.stderr[-4000:])
        return result.stdout.strip()
    receipt = {'schema_version': 1, 'passed': False, 'commands': commands, 'sources': {}}
    try:
        receipt['toolchain'] = {'clang': {'path': compiler, 'sha256': sha256(Path(compiler).resolve()),
                                        'version': run([compiler, '--version'])},
                                'lld': {'path': linker, 'sha256': sha256(Path(linker).resolve()),
                                        'version': run([linker, '--version'])}}
        for name in ('R2Probe.c', 'r2probe-kernel32.def', 'r2probe-user32.def'):
            source = Path(source_dir) / name
            if source.is_symlink() or not source.is_file():
                raise ValueError('NT5 probe source must be a regular file')
            shutil.copyfile(source, output / name)
            receipt['sources'][name] = {'sha256': sha256(source), 'bytes': source.stat().st_size}
        for dll in ('kernel32', 'user32'):
            run([linker, '/lib', '/nologo', '/machine:x64', '/def:r2probe-' + dll + '.def', '/out:' + dll + '.lib'])
        run([compiler, '--target=x86_64-pc-windows-msvc', '-std=c99', '-Oz', '-Werror',
             '-ffreestanding', '-fno-builtin', '-fno-stack-protector', '-c', 'R2Probe.c', '-o', 'R2Probe.obj'])
        run([linker, '/nologo', '/nodefaultlib', '/entry:probe_entry', '/subsystem:console,5.02',
             '/osversion:5.2', '/machine:x64', '/timestamp:0', '/out:r2probe.exe',
             'R2Probe.obj', 'kernel32.lib', 'user32.lib'])
        executable = output / 'r2probe.exe'
        receipt.update(passed=True, pe=validate_probe(executable), sha256=sha256(executable), bytes=executable.stat().st_size)
    except Exception as error:
        receipt['error'] = str(error)
        raise
    finally:
        receipt_path = output / 'build-receipt.json'
        receipt_path.write_text(json.dumps(receipt, indent=2) + '\n')
        for path in output.iterdir():
            if path.is_file():
                path.chmod(0o600)
    return {'path': executable, 'receipt_path': receipt_path, 'sha256': receipt['sha256'], 'bytes': receipt['bytes']}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    result = build_probe(parser.parse_args().output)
    print(json.dumps({key: str(value) if isinstance(value, Path) else value for key, value in result.items()}))
