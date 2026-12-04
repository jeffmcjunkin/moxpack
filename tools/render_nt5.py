#!/usr/bin/env python3
"""Prepare a private NT5 x64 CD overlay; never remaster or launch a VM."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import tempfile
import zipfile
from build_nt5_driver import CERTIFICATES, HARDWARE_ID

ROOT = Path(__file__).resolve().parents[1]
R2_ARCHIVE = 'packages/r2-cd2.zip'
R2_MAX_FILES = 4096
R2_MAX_MEMBER = 512 * 1024 * 1024
R2_MAX_TOTAL = 1024 * 1024 * 1024
KINDS = {'update-exe': (0, 3010), 'msi': (0, 3010), 'legacy-update': (0, 3010), 'ie8': (0, 3010)}
PRE_WU_PACKAGES = ('LegacyUpdate-1.14.1', 'KB942288-v4', 'KB3072630', 'KB944036')
MAX_WU_PASS_SECONDS = 8 * 60 * 60
REQUIRED = {
    'drivers/vioserial/vioser.inf', 'drivers/vioserial/vioser.cat',
    'drivers/vioserial/vioser.sys', 'drivers/vioserial/WdfCoInstaller01009.dll',
    'packages/qga.msi', 'sysprep/sysprep.exe', 'sysprep/setupcl.exe',
    'tools/7za.exe', 'tools/7zip-license.txt', 'tools/r2probe.exe', 'tools/driverinstall.exe',
    *('trust/' + name + '.cer' for name in CERTIFICATES),
}


def digest(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def update_policy(manifest):
    """Bind the supported prerequisite prefix and cold-scan limit to both manifests."""
    patches = manifest.get('patches', [])
    prefix = manifest.get('pre_wu_packages')
    ids = [row.get('id') for row in patches]
    if prefix != list(PRE_WU_PACKAGES) or ids[:len(PRE_WU_PACKAGES)] != prefix:
        raise ValueError('NT5 pre-WUA packages must preserve the MSI and IE8 prerequisite order')
    for index, row in enumerate(patches[:len(prefix)]):
        kind = 'legacy-update' if index == 0 else 'ie8' if index == 3 else 'update-exe'
        if row.get('kind') != kind or row.get('reboot_after') is not True:
            raise ValueError('Every NT5 pre-WUA package requires its fixed installer and a normal reboot')
    exceptions = manifest.get('public_update_exceptions')
    if (not isinstance(exceptions, list) or not exceptions or
            exceptions != ids[len(prefix):] or len(set(exceptions)) != len(exceptions) or
            any(not isinstance(kb, str) or not re.fullmatch(r'KB\d{6,8}', kb) for kb in exceptions)):
        raise ValueError('Post-support exceptions must exactly match the pinned post-WUA packages')
    timeout = manifest.get('wu_pass_timeout_seconds')
    if type(timeout) is not int or not 60 <= timeout <= MAX_WU_PASS_SECONDS:
        raise ValueError('NT5 Windows Update pass limit must be between 60 seconds and eight hours')
    return prefix, exceptions, timeout


def relative(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_. /~\-]+', value):
        raise ValueError('Payload paths must contain only ASCII filename characters')
    path = PurePosixPath(value)
    if path.is_absolute() or any(p in ('', '.', '..') for p in value.split('/')):
        raise ValueError('Payload path must be relative and cannot traverse directories')
    if any(p.rstrip(' .') != p for p in path.parts):
        raise ValueError('Ambiguous Windows filename')
    if any(re.fullmatch(r'(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?', p, re.I)
           for p in path.parts):
        raise ValueError('Reserved Windows filename')
    return str(path)


def checked_file(row, base=None):
    if not isinstance(row, dict) or not re.fullmatch(r'[a-f0-9]{64}', row.get('sha256', '')):
        raise ValueError('Every input must have an explicit SHA-256')
    path = Path(row['source']) if base is None else Path(base) / relative(row['path'])
    if path.is_symlink() or not path.is_file():
        raise ValueError('Input must be a regular file, not a symlink: ' + str(path))
    if base is not None:
        try:
            path.resolve().relative_to(Path(base).resolve())
        except ValueError:
            raise ValueError('Input escapes its media tree') from None
    if (type(row.get('bytes')) is not int or row['bytes'] < (0 if base is not None else 1)
            or path.stat().st_size != row['bytes']):
        raise ValueError('Input size differs from the pinned manifest: ' + path.name)
    if digest(path) != row['sha256']:
        raise ValueError('Input SHA-256 differs from the pinned manifest: ' + path.name)
    return path


def read_private(path, label):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077:
        raise ValueError(label + ' must be a private regular file (0600 or narrower)')
    if path.stat().st_uid != os.geteuid():
        raise ValueError(label + ' must belong to the current user')
    value = path.read_text(encoding='ascii').rstrip('\r\n')
    if not value or any(ord(c) < 32 or ord(c) > 126 or c == '"' for c in value):
        raise ValueError(label + ' must contain printable ASCII without quotes or line breaks')
    return value


def cd2_members(rows):
    if not isinstance(rows, list) or not 1 <= len(rows) <= R2_MAX_FILES:
        raise ValueError('CD2 archive has an invalid bounded member count')
    names, directories, total = {}, {}, 0
    for row in rows:
        name = relative(row['path'])
        if len(name) > 220 or name.casefold() in names:
            raise ValueError('CD2 archive has duplicate, long or case-colliding member paths')
        if (type(row.get('bytes')) is not int or not 0 <= row['bytes'] <= R2_MAX_MEMBER or
                not re.fullmatch(r'[0-9a-f]{64}', row.get('sha256', ''))):
            raise ValueError('CD2 archive member lacks a bounded original size/hash')
        names[name.casefold()] = name
        for parent in PurePosixPath(name).parents:
            if str(parent) == '.':
                continue
            previous = directories.setdefault(str(parent).casefold(), str(parent))
            if previous != str(parent):
                raise ValueError('CD2 archive directory case differs between members')
        total += row['bytes']
    if set(names) & set(directories) or total > R2_MAX_TOTAL:
        raise ValueError('CD2 archive has conflicting paths or exceeds its total byte bound')
    return sorted(rows, key=lambda row: row['path'])


def validate_cd2_archive(path, rows):
    rows = cd2_members(rows)
    if Path(path).stat().st_size > R2_MAX_TOTAL + R2_MAX_FILES * 1024:
        raise ValueError('CD2 archive exceeds its container bound')
    with zipfile.ZipFile(path) as archive:
        members = archive.infolist()
        if [item.filename for item in members] != [row['path'] for row in rows]:
            raise ValueError('CD2 archive members differ from the original inventory')
        for item, row in zip(members, rows):
            if (item.is_dir() or item.compress_type != zipfile.ZIP_STORED or item.flag_bits & 1 or
                    item.file_size != row['bytes'] or item.compress_size != row['bytes'] or
                    item.date_time != (1980, 1, 1, 0, 0, 0) or item.create_system != 0 or
                    item.external_attr != 0x20 or item.extra or item.comment):
                raise ValueError('CD2 archive member metadata differs from the stored-file contract')
            h = hashlib.sha256()
            with archive.open(item) as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b''):
                    h.update(block)
            if h.hexdigest() != row['sha256']:
                raise ValueError('CD2 archive member bytes differ from the original media')
    return {'path': R2_ARCHIVE, 'sha256': digest(path), 'bytes': Path(path).stat().st_size,
            'member_count': len(rows), 'unpacked_bytes': sum(row['bytes'] for row in rows),
            'format': 'zip-stored'}


def pack_cd2(tree, rows, destination):
    rows = cd2_members(rows)
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with zipfile.ZipFile(destination, 'x', compression=zipfile.ZIP_STORED, allowZip64=False) as archive:
        for row in rows:
            source = checked_file(row, tree)
            info = zipfile.ZipInfo(row['path'], (1980, 1, 1, 0, 0, 0))
            info.create_system = 0
            info.external_attr = 0x20
            info.compress_type = zipfile.ZIP_STORED
            info.file_size = row['bytes']
            with source.open('rb') as original, archive.open(info, 'w') as member:
                shutil.copyfileobj(original, member, 1024 * 1024)
    return validate_cd2_archive(destination, rows)


def ini(sections):
    return '\r\n'.join('[' + name + ']\r\n' + '\r\n'.join(
        key + '=' + str(value) for key, value in fields.items()) + '\r\n'
        for name, fields in sections.items())


def answers(manifest, key, password, final=False):
    quote = lambda s: '"' + s + '"'
    sections = {}
    if not final:
        sections['Data'] = {'AutoPartition': 1, 'MsDosInitiated': 0, 'UnattendedInstall': 'Yes'}
    sections['Unattended'] = {'UnattendMode': 'FullUnattended', 'OemSkipEula': 'Yes',
        'OemPreinstall': 'Yes', 'TargetPath': r'\WINDOWS',
        'OemPnPDriversPath': quote(r'Moxpack\drivers\vioserial')}
    if not final:
        sections['Unattended'].update({'Repartition': 'Yes', 'FileSystem': 'ConvertNTFS',
                                      'UnattendSwitch': 'Yes', 'WaitForReboot': 'No'})
    # Deliberately leave driver-signing policy at the OS default.
    sections['GuiUnattended'] = {'AdminPassword': quote(password), 'EncryptedAdminPassword': 'No',
        'OEMSkipRegional': 1, 'TimeZone': 4, 'OemSkipWelcome': 1,
        'AutoLogon': 'No' if final else 'Yes'}
    if not final:
        sections['GuiUnattended']['AutoLogonCount'] = 1
    # Setup rejects the built-in Administrator and Guest names for registration.
    sections['UserData'] = {'ProductKey': quote(key), 'FullName': quote('Moxpack'),
        'OrgName': quote('Moxpack'), 'ComputerName': '*' if final else manifest['computer_name']}
    sections['RegionalSettings'] = {'LanguageGroup': 1, 'SystemLocale': '00000409',
        'UserLocale': '00000409', 'InputLocale': '0409:00000409'}
    sections['Identification'] = {'JoinWorkgroup': 'WORKGROUP'}
    sections['Networking'] = {'InstallDefaultComponents': 'Yes'}
    sections['LicenseFilePrintData'] = {'AutoMode': 'PerSeat'}
    if not final:
        # cmd /c preserves cscript's exit status while retaining pre-QGA errors.
        # These fixed paths contain no spaces or user-supplied command content.
        sections['GuiRunOnce'] = {'Command0': quote(
            r'C:\WINDOWS\System32\cmd.exe /d /c C:\WINDOWS\System32\cscript.exe '
            r'//B //Nologo C:\Moxpack\Bootstrap.vbs bootstrap '
            r'>C:\Moxpack\private\bootstrap.stdout.log 2>C:\Moxpack\private\bootstrap.stderr.log')}
    return ini(sections)


def prepare(manifest, cd1_tree, cd2_tree, key, password, output):
    if manifest.get('schema_version') != 1 or manifest.get('profile_id') != 'server2003r2':
        raise ValueError('Expected the version 1 Server 2003 R2 manifest')
    if manifest.get('architecture') != 'amd64' or manifest.get('edition') not in ('Standard', 'Enterprise', 'Datacenter'):
        raise ValueError('An explicit supported x64 edition is required')
    if manifest.get('channel') not in ('volume', 'retail', 'oem'):
        raise ValueError('An explicit licensed media channel is required')
    if not re.fullmatch(r'[A-Za-z0-9]{5}(?:-[A-Za-z0-9]{5}){4}', key):
        raise ValueError('A matching private installation key is required')
    if not 14 <= len(password) <= 127 or any(ord(c) < 32 or ord(c) > 126 or c == '"' for c in password):
        raise ValueError('Password must have 14-127 printable ASCII characters without quotes')
    if not re.fullmatch(r'[A-Za-z][A-Za-z0-9-]{0,14}', manifest.get('computer_name', '')):
        raise ValueError('An explicit valid build computer name is required')
    if manifest.get('patch_ceiling') != '2015-07-15':
        raise ValueError('Server 2003 ordinary public updates must use the 2015-07-15 ceiling')
    checked = []
    for disc, tree in [('cd1', cd1_tree), ('cd2', cd2_tree)]:
        media = manifest['media'][disc]
        checked_file(media)
        rows = media.get('tree_files', [])
        if any(p.is_symlink() for p in Path(tree).rglob('*')):
            raise ValueError('Media trees cannot contain symlinks')
        actual = sorted(str(p.relative_to(tree)).replace(os.sep, '/') for p in Path(tree).rglob('*') if p.is_file())
        if len({p.casefold() for p in actual}) != len(actual):
            raise ValueError('Case-colliding media paths are not valid on Windows')
        if sorted(row['path'] for row in rows) != actual:
            raise ValueError('Media tree must exactly match its complete file manifest: ' + disc)
        for row in rows:
            checked_file(row, tree)
        checked.append({'kind': disc, 'sha256': media['sha256'], 'bytes': media['bytes']})
    def media_path(tree, expected):
        return next((p for p in Path(tree).rglob('*') if p.is_file()
                     and p.relative_to(tree).as_posix().casefold() == expected.casefold()), None)
    if media_path(cd1_tree, 'AMD64/TXTSETUP.SIF') is None:
        raise ValueError('CD1 must be an extracted original x64 installation CD with AMD64/TXTSETUP.SIF')
    r2 = media_path(cd2_tree, 'CMPNENTS/R2/SETUP2.EXE')
    if r2 is None:
        raise ValueError('Matching R2 CD2 component installer is required')
    files = {}
    for row in manifest['files']:
        destination = relative(row['destination'])
        if destination.casefold() == R2_ARCHIVE:
            raise ValueError('CD2 archive destination is reserved for original media packaging')
        if destination.lower() in {p.lower() for p in files}:
            raise ValueError('Duplicate or case-colliding payload path')
        if not destination.startswith(('drivers/', 'packages/', 'patches/', 'sysprep/', 'tools/', 'trust/')):
            raise ValueError('Payload destination is outside the allowed directories')
        files[destination] = (checked_file(row), row)
    if not REQUIRED.issubset(files):
        raise ValueError('Signed NT5 vioserial, QGA MSI, matched Sysprep and pinned hashing tools are required')
    inf = files['drivers/vioserial/vioser.inf'][0].read_bytes().decode('utf-8-sig', errors='replace')
    if 'NTamd64.5.2' not in inf or not re.search(r'CatalogFile\s*=\s*vioser\.cat', inf, re.I):
        raise ValueError('vioserial INF must target NTamd64.5.2 and reference its signed catalog')
    version = re.search(r'^DriverVer\s*=\s*[^,\r\n]+,\s*([0-9.]+)', inf, re.I | re.M)
    if version is None or HARDWARE_ID.lower() not in inf.lower():
        raise ValueError('NT5 serial INF must declare its pinned version and exact hardware identity')
    trust = [dict(name=name, **row) for name, row in CERTIFICATES.items()]
    if manifest.get('driver_trust') != trust:
        raise ValueError('NT5 certificate identities or trust-store roles differ')
    for name, pin in CERTIFICATES.items():
        row = files['trust/' + name + '.cer'][1]
        if row['sha256'] != pin['sha256'] or row['bytes'] != pin['bytes']:
            raise ValueError('NT5 certificate bytes differ from the immutable pin')
    trust_hash = hashlib.sha256(json.dumps(trust, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    patches = manifest.get('patches')
    if not isinstance(patches, list) or not patches:
        raise ValueError('An explicit ordered public-update manifest is required')
    ids = set()
    for patch in patches:
        if set(patch) != {'id', 'kind', 'path', 'reboot_after'}:
            raise ValueError('Patch metadata cannot provide command strings, arguments or exit-code overrides')
        valid_id = (patch['id'] == 'LegacyUpdate-1.14.1' if patch['kind'] == 'legacy-update'
                    else patch['id'] == 'KB942288-v4' or re.fullmatch(r'KB\d{6,8}', patch['id']))
        if not valid_id or patch['id'] in ids:
            raise ValueError('Invalid or duplicate patch identifier')
        ids.add(patch['id'])
        if patch['kind'] not in KINDS or type(patch['reboot_after']) is not bool:
            raise ValueError('Unsupported package kind or reboot policy')
        if (patch['kind'] == 'ie8') != (patch['id'] == 'KB944036'):
            raise ValueError('The IE8 installer is reserved for the fixed KB944036 component')
        path = relative(patch['path'])
        extension = '.msi' if patch['kind'] == 'msi' else '.exe'
        if path not in files or not path.startswith('patches/') or not path.lower().endswith(extension):
            raise ValueError('Patch must refer to a pinned payload of its declared kind')
    if sum(p['kind'] == 'legacy-update' for p in patches) != 1:
        raise ValueError('Exactly one pinned LegacyUpdate bootstrap is required')
    if patches[0]['kind'] != 'legacy-update':
        raise ValueError('LegacyUpdate must be the first bootstrap package')
    pre_wu, exceptions, pass_timeout = update_policy(manifest)
    output = Path(output)
    if output.exists() or output.is_symlink():
        raise ValueError('Output must be a new private directory')
    output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix='.nt5-', dir=output.parent))
    try:
        overlay = temporary / 'overlay'
        payload = overlay / '$OEM$/$1/Moxpack'
        (overlay / 'AMD64').mkdir(parents=True, mode=0o700)
        (payload / 'private').mkdir(parents=True, mode=0o700)
        (overlay / 'AMD64/WINNT.SIF').write_bytes(answers(manifest, key, password).encode('ascii'))
        (payload / 'private/Sysprep.inf').write_bytes(answers(manifest, key, password, final=True).encode('ascii'))
        (overlay / '$OEM$/CMDLINES.TXT').write_bytes(
            b'[Commands]\r\n"C:\\WINDOWS\\System32\\cmd.exe /d /c C:\\Moxpack\\PreLogon.cmd"\r\n')
        for name in ('Bootstrap.vbs', 'HashFile.js', 'WindowsUpdate.vbs', 'PreLogon.cmd'):
            shutil.copyfile(ROOT / 'windows/legacy2003' / name, payload / name)
        r2_archive = pack_cd2(cd2_tree, manifest['media']['cd2']['tree_files'], payload / R2_ARCHIVE)
        for name, (source, row) in files.items():
            path = payload / name; path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            shutil.copyfile(source, path)
            checked.append({'kind': 'payload', 'path': name, 'sha256': row['sha256'], 'bytes': row['bytes']})
        sections = {'build': {'schema_version': 1, 'profile_id': 'server2003r2', 'architecture': 'amd64',
                    'edition': manifest['edition'], 'channel': manifest['channel'],
                    'patch_ceiling': manifest['patch_ceiling'], 'patch_count': len(patches),
                    'pre_wu_packages': ','.join(pre_wu), 'pre_wu_patch_count': len(pre_wu),
                    'public_update_exceptions': ','.join(exceptions),
                    'hash_tool_path': r'tools\7za.exe',
                    'hash_tool_sha256': files['tools/7za.exe'][1]['sha256'],
                    'hash_tool_bytes': files['tools/7za.exe'][1]['bytes'],
                    'r2_probe_path': r'tools\r2probe.exe',
                    'r2_probe_sha256': files['tools/r2probe.exe'][1]['sha256'],
                    'r2_probe_bytes': files['tools/r2probe.exe'][1]['bytes'],
                    'r2_build_number': 3959,
                    'driver_helper_path': r'tools\driverinstall.exe',
                    'driver_helper_sha256': files['tools/driverinstall.exe'][1]['sha256'],
                    'driver_helper_bytes': files['tools/driverinstall.exe'][1]['bytes'],
                    'driver_hardware_id': HARDWARE_ID, 'driver_version': version.group(1),
                    'driver_trust_sha256': trust_hash,
                    'r2_archive_path': R2_ARCHIVE.replace('/', '\\'),
                    'r2_archive_sha256': r2_archive['sha256'], 'r2_archive_bytes': r2_archive['bytes'],
                    'r2_archive_members': r2_archive['member_count'],
                    'r2_archive_unpacked_bytes': r2_archive['unpacked_bytes'],
                    'wu_max_passes': 20, 'wu_pass_timeout_seconds': pass_timeout}}
        inventory = []
        for path in sorted(payload.rglob('*')):
            if path.is_file() and 'private' not in path.relative_to(payload).parts:
                inventory.append({'path': str(path.relative_to(payload)).replace(os.sep, '/'),
                                  'sha256': digest(path), 'bytes': path.stat().st_size})
        inventory.extend(dict(row, path='R2/' + row['path']) for row in cd2_members(manifest['media']['cd2']['tree_files']))
        inventory.sort(key=lambda row: row['path'])
        sections['build']['file_count'] = len(inventory)
        installer = next(row for row in inventory if row['path'].casefold() == 'r2/cmpnents/r2/setup2.exe')
        sections['build']['r2_installer_sha256'] = installer['sha256']
        for i, row in enumerate(inventory):
            sections['file' + str(i)] = {'path': row['path'].replace('/', '\\'), 'sha256': row['sha256'], 'bytes': row['bytes']}
        for i, patch in enumerate(patches):
            sections['patch' + str(i)] = {k: (v.replace('/', '\\') if k == 'path' else int(v) if isinstance(v, bool) else v) for k, v in patch.items()}
        (payload / 'bootstrap.ini').write_bytes(ini(sections).encode('ascii'))
        provenance = {'schema_version': 1, 'profile_id': 'server2003r2', 'edition': manifest['edition'],
                      'channel': manifest['channel'], 'input_manifest_sha256': hashlib.sha256(json.dumps(manifest, sort_keys=True, separators=(',', ':')).encode()).hexdigest(),
                      'bootstrap_manifest_sha256': digest(payload / 'bootstrap.ini'), 'inputs': checked,
                      'r2_archive': r2_archive,
                      'payload': inventory, 'private_answers': ['overlay/AMD64/WINNT.SIF', 'overlay/$OEM$/$1/Moxpack/private/Sysprep.inf'],
                      'runtime_verified': False, 'requires_host_remaster': True}
        (temporary / 'provenance.json').write_text(json.dumps(provenance, indent=2) + '\n', encoding='utf-8')
        for path in temporary.rglob('*'):
            path.chmod(0o700 if path.is_dir() else 0o600)
        temporary.rename(output)
    except BaseException:
        shutil.rmtree(temporary)
        raise
    return {'profile_id': 'server2003r2', 'output': str(output), 'runtime_verified': False,
            'bootstrap_manifest_sha256': provenance['bootstrap_manifest_sha256']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['prepare'])
    for name in ('cd1-tree', 'cd2-tree', 'manifest', 'product-key-file', 'password-file', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    args = parser.parse_args()
    try:
        result = prepare(json.loads(args.manifest.read_text()), args.cd1_tree, args.cd2_tree,
                         read_private(args.product_key_file, 'Product key'), read_private(args.password_file, 'Password'), args.output)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, 'NT5 preparation failed: ' + str(error) + '\n')
    print(json.dumps(result))


if __name__ == '__main__':
    main()
