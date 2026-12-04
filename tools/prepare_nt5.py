#!/usr/bin/env python3
"""Make a private, boot-preserving Server 2003 R2 installation DVD."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import urllib.parse
import urllib.request
from render_nt5 import prepare as render, read_private
from build_nt5_probe import build_probe
from build_nt5_driver import build_driver, CERTIFICATES

ROOT = Path(__file__).resolve().parents[1]
BOOT_IMAGE = 'MOXBOOT.BIN'
BOOT_CATALOG = 'MOXBOOT.CAT'
THAWTE_ROOT_URL = 'http://ctldl.windowsupdate.com/msdownload/update/v3/static/trustedr/en/be36a4562fb2ee05dbb3d32323adf445084ed656.crt'


def digest(path):
    value = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(4 * 1024 * 1024), b''):
            value.update(block)
    return value.hexdigest()


def checked(path, row):
    path = Path(path).expanduser().absolute()
    if (path.is_symlink() or not path.is_file()
            or type(row.get('bytes')) is not int or row['bytes'] < 1
            or not re.fullmatch(r'[a-f0-9]{64}', row.get('sha256', ''))
            or path.stat().st_size != row['bytes'] or digest(path) != row['sha256']):
        raise ValueError('NT5 input differs from its pinned bytes: ' + path.name)
    return path


def select_media(media, lock):
    channel = media.get('channel')
    if media.get('edition') != 'Enterprise' or channel not in ('retail', 'volume'):
        raise ValueError('NT5 requires Enterprise x64 SP2 media with an explicit retail or volume channel')
    rows = lock['media'][channel]
    if any(rows[disc].get('edition') != 'Enterprise' or rows[disc].get('channel') != channel
           for disc in ('cd1', 'cd2')):
        raise ValueError('NT5 media pins do not match the selected edition and channel')
    original = {disc: checked(media[disc + '_path'], rows[disc]) for disc in ('cd1', 'cd2')}
    return rows, original


def allowed_download(url, row=None):
    if url == THAWTE_ROOT_URL and isinstance(row, dict):
        pin = CERTIFICATES['thawte_timestamp']
        return row.get('sha256') == pin['sha256'] and row.get('bytes') == pin['bytes']
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or ''
    return (parsed.scheme == 'https' and not parsed.username and not parsed.password
            and (host in {'fedorapeople.org', 'github.com', 'release-assets.githubusercontent.com',
                          'objects.githubusercontent.com', 'download.microsoft.com',
                          'download.windowsupdate.com', 'cacerts.digicert.com'} or host.endswith('.download.windowsupdate.com')))


def fetch(row, cache):
    name = row['filename']
    if not re.fullmatch(r'[A-Za-z0-9_.-]+\.(iso|exe|7z|cer|crt)', name, re.I) or not allowed_download(row['url'], row):
        raise ValueError('Unexpected NT5 download source or filename')
    cache = Path(cache)
    cache.mkdir(parents=True, exist_ok=True, mode=0o700)
    destination = cache / name
    if destination.exists() or destination.is_symlink():
        return checked(destination, row)
    descriptor, temporary = tempfile.mkstemp(prefix='.download-', dir=cache)
    try:
        request = urllib.request.Request(row['url'], headers={'User-Agent': 'Moxpack/1.0'})
        with os.fdopen(descriptor, 'wb') as stream, urllib.request.urlopen(request, timeout=120) as response:
            if not allowed_download(response.geturl(), row) or response.status != 200:
                raise ValueError('NT5 download redirected outside its allowed HTTPS sources')
            size = 0
            for block in iter(lambda: response.read(4 * 1024 * 1024), b''):
                size += len(block)
                if size > row['bytes']:
                    raise ValueError('NT5 download exceeds its pinned size')
                stream.write(block)
        checked(temporary, row)
        try:
            os.link(temporary, destination)
        except FileExistsError:
            checked(destination, row)
    finally:
        os.unlink(temporary)
    return destination


def extract_pinned_der(catalog, row):
    """Select the exact pinned public certificate bytes from its original catalog."""
    data = Path(catalog).read_bytes()
    length = row['bytes']
    if not 128 <= length <= 16384 or len(data) > 4 * 1024 * 1024:
        raise ValueError('Unbounded NT5 certificate/catalog input')
    # These pinned X.509 certificates use a two-byte DER content length.
    prefix = b'\x30\x82' + (length - 4).to_bytes(2, 'big')
    matches = []
    position = 0
    while True:
        position = data.find(prefix, position)
        if position < 0:
            break
        candidate = data[position:position + length]
        if len(candidate) == length and hashlib.sha256(candidate).hexdigest() == row['sha256']:
            matches.append(candidate)
        position += len(prefix)
    if len(matches) != 1:
        raise ValueError('Catalog must contain exactly one copy of the pinned publisher certificate')
    return matches[0]


def prepare_driver_trust(lock, catalog, work, cache):
    rows = lock.get('driver_trust', {})
    if set(rows) != set(CERTIFICATES):
        raise ValueError('Driver trust must name exactly the three fixed certificates')
    for name, pin in CERTIFICATES.items():
        if any(rows[name].get(key) != value for key, value in pin.items()):
            raise ValueError('NT5 certificate pin or store role differs: ' + name)
    output = Path(work) / 'driver_trust'
    output.mkdir(mode=0o700)
    certificates = {}
    for name, pin in CERTIFICATES.items():
        row = rows[name]
        destination = output / (name + '.cer')
        if name == 'red_hat_publisher':
            if row.get('source') != 'drivers/vioserial/vioser.cat':
                raise ValueError('NT5 publisher must come from the original pinned catalog')
            checked(catalog, {'sha256': row['source_sha256'], 'bytes': row['source_bytes']})
            destination.write_bytes(extract_pinned_der(catalog, pin))
        else:
            shutil.copyfile(fetch(row, cache), destination)
        checked(destination, pin)
        destination.chmod(0o600)
        certificates[name] = destination
    return certificates


def run(command, log):
    with Path(log).open('ab') as output:
        result = subprocess.run(command, stdout=output, stderr=subprocess.STDOUT, timeout=3600)
    if result.returncode:
        raise RuntimeError('NT5 media command failed; inspect ' + str(log))


def extract_iso(iso, directory, log, *, primary=False):
    if directory.exists():
        raise ValueError('Media extraction directory must be new')
    command = ['xorriso', '-no_rc', '-abort_on', 'FAILURE', '-osirrox', 'on']
    if primary:
        command += ['-read_fs', 'ecma119']
    run(command + ['-indev', str(iso), '-extract', '/', str(directory)], log)
    # ISO directories are read-only. Private working copies must be removable
    # by an unprivileged runner and must not expose generated answers.
    directory.chmod(0o700)
    for path in directory.rglob('*'):
        if path.is_symlink():
            raise ValueError('Extracted media contains a symbolic link')
        path.chmod(0o700 if path.is_dir() else 0o600)


def find_file(tree, relative):
    matches = [p for p in Path(tree).rglob('*') if p.is_file()
               and p.relative_to(tree).as_posix().casefold() == relative.casefold()]
    if len(matches) != 1 or matches[0].is_symlink():
        raise ValueError('Original media lacks one exact file: ' + relative)
    return matches[0]


def tree_manifest(tree):
    rows = []
    for path in sorted(Path(tree).rglob('*')):
        if path.is_symlink():
            raise ValueError('Media tree contains a symbolic link')
        if path.is_file():
            rows.append({'path': path.relative_to(tree).as_posix(),
                         'bytes': path.stat().st_size, 'sha256': digest(path)})
    if len({row['path'].casefold() for row in rows}) != len(rows):
        raise ValueError('Media tree contains case-colliding paths')
    return rows


def read_boot_image(path):
    """Read the BIOS El Torito entry independently of the remasterer."""
    with Path(path).open('rb') as stream:
        catalog_lba = None
        for sector in range(16, 80):
            stream.seek(sector * 2048)
            record = stream.read(2048)
            if len(record) != 2048 or record[1:6] != b'CD001':
                raise ValueError('Invalid ISO volume descriptor')
            if record[0] == 0 and record[7:39].rstrip(b'\0 ') == b'EL TORITO SPECIFICATION':
                catalog_lba = struct.unpack_from('<I', record, 71)[0]
                break
            if record[0] == 255:
                break
        if not catalog_lba:
            raise ValueError('ISO lacks its El Torito boot catalog')
        stream.seek(catalog_lba * 2048)
        catalog = stream.read(64)
        if (len(catalog) != 64 or catalog[0] != 1 or catalog[1] != 0
                or catalog[30:32] != b'\x55\xaa'
                or sum(struct.unpack('<16H', catalog[:32])) % 65536
                or catalog[32:34] != b'\x88\x00'):
            raise ValueError('ISO lacks a valid bootable, no-emulation BIOS entry')
        count, lba = struct.unpack_from('<HI', catalog, 38)
        if count != 4 or not lba:
            raise ValueError('Unexpected NT5 boot image geometry')
        stream.seek(lba * 2048)
        image = stream.read(count * 512)
        if len(image) != count * 512:
            raise ValueError('Truncated NT5 boot image')
    return ({'platform': 'BIOS', 'load_segment': struct.unpack_from('<H', catalog, 34)[0],
             'sectors': count, 'sha256': hashlib.sha256(image).hexdigest()}, image)


def boot_signature(path):
    return read_boot_image(path)[0]


def remaster(original, original_tree, overlay, destination, work):
    """Map the exact original BIOS load image and verify every output file."""
    before, boot_bytes = read_boot_image(original)
    if destination.exists():
        raise ValueError('Refusing to overwrite an installation ISO')
    # xorriso emits load segment zero and has no option to set another segment.
    # The pinned NT5 CD1 uses zero; never silently reinterpret different media.
    if before['load_segment'] != 0:
        raise ValueError('Unsupported nonzero NT5 boot load segment')
    reserved = {BOOT_IMAGE.casefold(), BOOT_CATALOG.casefold()}
    for tree in (original_tree, overlay):
        if any(child.name.casefold() in reserved for child in tree.iterdir()):
            raise ValueError('Input media collides with a reserved NT5 boot path')
    original_rows = tree_manifest(original_tree)
    overlay_rows = tree_manifest(overlay)
    boot_path = work / 'original-boot-image.bin'
    descriptor = os.open(boot_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, 'wb') as stream:
        stream.write(boot_bytes)
    # Imported Windows CDs can have an El Torito image outside both directory
    # trees. xorriso 1.5.6 cannot replay it, even when newer versions can.
    # Give the independently read load image a real ISO file and disable every
    # boot-image patcher so the original executable bytes remain unchanged.
    command = ['xorriso', '-no_rc', '-abort_on', 'FAILURE', '-indev', str(original),
               '-outdev', str(destination), '-boot_image', 'any', 'discard', '-joliet', 'on',
               '-compliance', 'iso_9660_level=3:7bit_ascii:lowercase:untranslated_names:no_force_dots:no_j_force_dots']
    for child in sorted(overlay.iterdir()):
        command += ['-map', str(child), '/' + child.name]
    command += ['-map', str(boot_path), '/' + BOOT_IMAGE]
    for setting in ('bin_path=/' + BOOT_IMAGE, 'cat_path=/' + BOOT_CATALOG, 'cat_hidden=on',
                    'platform_id=0x00', 'emul_type=no_emulation',
                    'load_size=' + str(before['sectors'] * 512),
                    'boot_info_table=off', 'grub2_boot_info=off'):
        command += ['-boot_image', 'any', setting]
    command += ['-commit', '-end']
    run(command, work / 'remaster.log')
    destination.chmod(0o600)
    after = boot_signature(destination)
    if after != before:
        raise ValueError('Remaster changed the original BIOS boot image')
    verification = work / 'iso-verification'
    extract_iso(destination, verification, work / 'verify-extraction.log')
    expected = {row['path'].casefold(): row for row in original_rows}
    for row in overlay_rows:
        expected[row['path'].casefold()] = row
    expected[BOOT_IMAGE.casefold()] = {'path': BOOT_IMAGE, 'bytes': len(boot_bytes), 'sha256': before['sha256']}
    actual = {row['path'].casefold(): row for row in tree_manifest(verification)}
    extra = set(actual) - set(expected)
    if extra:
        raise ValueError('Remaster contains unexpected files: ' + ', '.join(sorted(extra)))
    for name, row in expected.items():
        if name not in actual or any(row[key] != actual[name][key] for key in ('bytes', 'sha256')):
            raise ValueError('Remastered file differs from its input: ' + row['path'])
    shutil.rmtree(verification)
    # NT5 text-mode Setup needs these names in the primary ISO tree. A Joliet
    # extraction alone misses mangled '$OEM$'/'$1' directory names.
    primary = work / 'primary-verification'
    extract_iso(destination, primary, work / 'verify-primary-extraction.log', primary=True)
    if not (primary / '$OEM$/$1/Moxpack').is_dir() or not (primary / 'AMD64/WINNT.SIF').is_file():
        raise ValueError('Primary ISO tree lacks the exact NT5 unattended paths')
    primary_rows = {row['path'].casefold(): row for row in tree_manifest(primary)}
    extra = set(primary_rows) - set(expected)
    if extra:
        raise ValueError('Primary ISO tree contains unexpected files: ' + ', '.join(sorted(extra)))
    for name, row in expected.items():
        actual_row = primary_rows.get(name)
        if actual_row is None or any(row[key] != actual_row[key] for key in ('bytes', 'sha256')):
            raise ValueError('Primary ISO file differs from its input: ' + row['path'])
    shutil.rmtree(primary)
    return {'boot': after, 'sha256': digest(destination), 'bytes': destination.stat().st_size,
            'original_files_verified': len(original_rows), 'overlay_files_verified': len(overlay_rows),
            'primary_original_files_verified': len(original_rows),
            'primary_overlay_files_verified': len(overlay_rows)}


def prepare(config, run_dir, vmid, password):
    if not shutil.which('xorriso'):
        raise ValueError('NT5 preparation requires xorriso on the build runner')
    seven = shutil.which('7zz') or shutil.which('7z')
    if not seven:
        raise ValueError('NT5 preparation requires 7zz or 7z on the build runner')
    lock = json.loads((ROOT / 'patches/nt5.json').read_text())
    media = config.get('media', {}).get('server2003r2', {})
    media_rows, original = select_media(media, lock)
    key = read_private(media['product_key_file'], 'Server 2003 R2 installation key')
    work = Path(run_dir) / 'nt5'
    work.mkdir(mode=0o700)
    probe = build_probe(work / 'r2_probe')
    cache = ROOT / '.state/nt5-cache'
    manifest = {key: lock[key] for key in ('schema_version', 'profile_id', 'patch_ceiling', 'minimum_kernel_version',
                                          'pre_wu_packages', 'public_update_exceptions', 'wu_pass_timeout_seconds')}
    manifest.update(architecture='amd64', edition='Enterprise', channel=media['channel'],
                    computer_name='NT5-' + str(vmid), media={}, files=[], patches=[])
    manifest['r2_probe_build'] = {'receipt_path': str(probe['receipt_path']),
                                  'receipt_sha256': digest(probe['receipt_path']),
                                  'sha256': probe['sha256'], 'bytes': probe['bytes']}
    for disc, iso in original.items():
        tree = work / disc
        extract_iso(iso, tree, work / 'extract.log')
        manifest['media'][disc] = dict(media_rows[disc], source=str(iso), tree_files=tree_manifest(tree))
    assets = {name: fetch(row, cache) for name, row in lock['assets'].items()}
    for name in ('virtio_nt5', 'qga_iso'):
        extract_iso(assets[name], work / name, work / 'extract.log')
    hash_tool = work / 'hash_tool'
    hash_tool.mkdir(mode=0o700)
    run([seven, 'x', '-y', '-o' + str(hash_tool), str(assets['hash_tool']),
         'x64/7za.exe', 'License.txt'], work / 'hash-tool-extract.log')
    deploy = work / 'deploy'
    deploy.mkdir(mode=0o700)
    run([seven, 'x', '-y', '-o' + str(deploy), str(find_file(work / 'cd1', 'SUPPORT/TOOLS/DEPLOY.CAB'))],
        work / 'deploy-extract.log')

    def add(source, destination):
        manifest['files'].append({'source': str(source), 'destination': destination,
                                  'bytes': source.stat().st_size, 'sha256': digest(source)})

    add(probe['path'], 'tools/r2probe.exe')
    executable = find_file(hash_tool, 'x64/7za.exe')
    license_file = find_file(hash_tool, 'License.txt')
    checked(executable, lock['assets']['hash_tool']['executable'])
    checked(license_file, lock['assets']['hash_tool']['license'])
    add(executable, 'tools/7za.exe')
    add(license_file, 'tools/7zip-license.txt')
    for name in ('vioser.inf', 'vioser.cat', 'vioser.sys', 'WdfCoInstaller01009.dll'):
        add(find_file(work / 'virtio_nt5', 'vioserial/2k3/amd64/' + name), 'drivers/vioserial/' + name)
    catalog = find_file(work / 'virtio_nt5', 'vioserial/2k3/amd64/vioser.cat')
    certificates = prepare_driver_trust(lock, catalog, work, cache)
    driver_helper = build_driver(work / 'driver_helper', certificates=certificates)
    manifest['driver_trust'] = [dict(name=name, **row) for name, row in CERTIFICATES.items()]
    manifest['driver_helper_build'] = {'receipt_path': str(driver_helper['receipt_path']),
                                      'receipt_sha256': digest(driver_helper['receipt_path']),
                                      'sha256': driver_helper['sha256'], 'bytes': driver_helper['bytes']}
    add(driver_helper['path'], 'tools/driverinstall.exe')
    for name, path in certificates.items():
        add(path, 'trust/' + name + '.cer')
    qga = find_file(work / 'qga_iso', 'guest-agent/qemu-ga-x64.msi')
    checked(qga, {'bytes': 1932288, 'sha256': '5b511e99353771a98209a965d829d72a6a12ff67766be740133ba996073111b0'})
    add(qga, 'packages/qga.msi')
    for name in ('sysprep.exe', 'setupcl.exe'):
        add(find_file(deploy, name), 'sysprep/' + name)
    for row in lock['patches']:
        path = fetch(row, cache)
        relative = 'patches/' + row['id'] + '.exe'
        add(path, relative)
        manifest['patches'].append({'id': row['id'], 'kind': row['kind'], 'path': relative, 'reboot_after': True})
    manifest_path = work / 'manifest.json'
    manifest_path.write_text(json.dumps(manifest, indent=2) + '\n')
    manifest_path.chmod(0o600)
    rendered = work / 'rendered'
    render(manifest, work / 'cd1', work / 'cd2', key, password, rendered)
    destination = Path(run_dir) / ('moxpack-nt5-' + str(vmid) + '-' + Path(run_dir).name.split('-')[-1] + '.iso')
    receipt = remaster(original['cd1'], work / 'cd1', rendered / 'overlay', destination, work)
    receipt.update(profile_id='server2003r2', path=str(destination), manifest_sha256=digest(manifest_path))
    (work / 'media-receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    for name in ('cd1', 'cd2', 'virtio_nt5', 'qga_iso', 'deploy', 'hash_tool'):
        shutil.rmtree(work / name)
    return {'iso_url': str(destination), 'iso_checksum': 'sha256:' + receipt['sha256'],
            'nt5_manifest': str(manifest_path),
            'nt5_bootstrap_manifest': str(rendered / 'overlay/$OEM$/$1/Moxpack/bootstrap.ini')}
