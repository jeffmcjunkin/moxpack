"""Create bounded original-byte CD2 fixtures for real Windows Script Host tests."""
import hashlib
from pathlib import Path
import shutil
import sys
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from render_nt5 import pack_cd2, ini, digest


def create(destination, native_fixture, mode):
    root = Path(destination)
    root.mkdir()
    for name in ('Bootstrap.vbs', 'WindowsUpdate.vbs', 'HashFile.js'):
        shutil.copyfile(Path(native_fixture) / name, root / name)
    (root / 'tools').mkdir()
    shutil.copyfile(Path(native_fixture) / 'tools/7za.exe', root / 'tools/7za.exe')
    (root / 'private').mkdir()
    original = root / 'fixture-original'
    rows = []
    for name, content in [('CMPNENTS/R2/SETUP2.EXE', b'fixture R2 installer'),
                          ('CMPNENTS/R2/ADFS.CA_', b'MSCF\0stored original compressed member'),
                          ('CMPNENTS/R2/space dir/SHORT~1.DL_', bytes(range(256))),
                          ('EMPTY.TXT', b'')]:
        path = original / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        rows.append({'path': name, 'sha256': hashlib.sha256(content).hexdigest(), 'bytes': len(content)})
    archive = root / 'packages/r2-cd2.zip'
    metadata = pack_cd2(original, rows, archive)
    if mode in ('extra', 'traversal'):
        with zipfile.ZipFile(archive, 'a', compression=zipfile.ZIP_STORED) as container:
            container.writestr('../escape.txt' if mode == 'traversal' else 'extra.txt', b'extra')
        metadata.update(sha256=digest(archive), bytes=archive.stat().st_size)
    if mode == 'wrong-size':
        rows[0]['bytes'] += 1
        metadata['unpacked_bytes'] += 1
    files = [{'path': 'packages\\r2-cd2.zip', 'sha256': metadata['sha256'], 'bytes': metadata['bytes']}]
    files += [dict(row, path='R2\\' + row['path'].replace('/', '\\')) for row in rows]
    sections = {'build': {'file_count': len(files), 'hash_tool_path': 'tools\\7za.exe',
                'hash_tool_sha256': 'dd3757f31c97e33776f2590317d4fb12f2da075db3dbb1e3f94d0f2a01d84ffa',
                'hash_tool_bytes': 1328640, 'r2_archive_path': 'packages\\r2-cd2.zip',
                'r2_archive_sha256': metadata['sha256'], 'r2_archive_bytes': metadata['bytes'],
                'r2_archive_members': metadata['member_count'], 'r2_archive_unpacked_bytes': metadata['unpacked_bytes']}}
    sections.update({'file' + str(i): row for i, row in enumerate(files)})
    (root / 'bootstrap.ini').write_bytes(ini(sections).encode('ascii'))
    if mode == 'corrupt-archive':
        content = bytearray(archive.read_bytes());content[-1] ^= 1;archive.write_bytes(content)
    if mode == 'mixed':
        (root / 'R2').mkdir()
    if mode == 'unfinished':
        (root / 'R2.extracting').mkdir()


if __name__ == '__main__':
    create(*sys.argv[1:])
