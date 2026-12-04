#!/usr/bin/env python3
"""Build verified Windows templates with Packer and the Proxmox API (stdlib only)."""
from __future__ import annotations
import argparse
import base64
from contextlib import contextmanager
import datetime as dt
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
STATE = ROOT / '.state'
DEFAULT_CONFIG = STATE / 'config.json'

# Leave room for Packer's /packer-plugin<random> socket basename and a NUL
# below the Unix socket path limits on both Linux and macOS.
PACKER_SOCKET_PATH_BYTES = 100
PACKER_SOCKET_SUFFIX_BYTES = 32


@contextmanager
def packer_tmpdir(run_dir):
    """Keep large temporary files in the run, with a short socket path if needed."""
    temporary = (Path(run_dir) / 'tmp').absolute()
    temporary.mkdir(mode=0o700)
    if (os.name != 'posix' or
            len(str(temporary).encode('utf-8')) + PACKER_SOCKET_SUFFIX_BYTES <= PACKER_SOCKET_PATH_BYTES):
        yield temporary
        return

    # Use literal /tmp, not its resolved spelling (notably /private/tmp on
    # macOS). Only this private directory and its symlink live on /tmp's disk.
    parent = Path(tempfile.mkdtemp(prefix='moxpack-', dir='/tmp'))
    parent.chmod(0o700)
    owner = parent.lstat()
    alias = parent / 'tmp'
    link = None
    try:
        alias.symlink_to(temporary, target_is_directory=True)
        link = alias.lstat()
        yield alias
    finally:
        current = parent.lstat()
        if (not stat.S_ISDIR(current.st_mode) or current.st_uid != os.getuid() or
                (current.st_dev, current.st_ino) != (owner.st_dev, owner.st_ino)):
            raise RuntimeError('Packer temporary alias parent ownership changed; leaving it untouched')
        if link is not None:
            current = alias.lstat()
            if (not stat.S_ISLNK(current.st_mode) or current.st_uid != os.getuid() or
                    (current.st_dev, current.st_ino) != (link.st_dev, link.st_ino) or
                    os.readlink(alias) != str(temporary)):
                raise RuntimeError('Packer temporary alias ownership changed; leaving it untouched')
            alias.unlink()
        # Never recursively remove this directory or follow the link into the
        # retained run. Unexpected entries make rmdir fail without deleting them.
        parent.rmdir()


def private_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(str(path), os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump(value, stream, indent=2)
        stream.write('\n')


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def profiles():
    # macOS archive/copy tools can add AppleDouble ._*.json metadata sidecars.
    # Hidden files are not OS profiles and need not contain JSON.
    return {p.stem: json.loads(p.read_text()) for p in sorted((ROOT / 'profiles').glob('*.json'))
            if not p.name.startswith('.')}


def selected(names):
    known = profiles()
    if not names or names == ['all']:
        return list(known)
    unknown = set(names) - set(known)
    if unknown:
        raise ValueError('Unknown profiles: ' + ', '.join(sorted(unknown)))
    if len(set(names)) != len(names):
        raise ValueError('Do not specify a profile more than once')
    return names


def reserved_vmids(config):
    """Preserve existing master IDs while allowing additional sparse profiles."""
    known = profiles()
    offsets = [profile['offset'] for profile in known.values()]
    if (not offsets or any(type(value) is not int or value < 0 for value in offsets)
            or len(offsets) != len(set(offsets))):
        raise ValueError('Profile VM-ID offsets must be distinct nonnegative integers')
    base = config.get('vmid_base', 9200)
    maximum = 999999999 - max(offsets)
    if type(base) is not int or not 100 <= base <= maximum:
        raise ValueError('vmid_base must be an integer between 100 and ' + str(maximum))
    masters = {name:base + profile['offset'] for name, profile in known.items()}
    smoke = config.get('smoke_vmid', base + 6)
    if type(smoke) is not int or not 100 <= smoke <= 999999999:
        raise ValueError('smoke_vmid must be an integer between 100 and 999999999')
    if smoke in masters.values():
        raise ValueError('smoke_vmid must be outside the template VM IDs')
    return masters, smoke


def preflight_build(config, targets):
    """Reject occupied IDs and missing create permissions before staging media."""
    masters, smoke = reserved_vmids(config)
    requested = [(name, masters[name]) for name in targets] + [('disposable smoke clone', smoke)]
    occupied = {int(vm['vmid']) for vm in api_get(config, '/cluster/resources?type=vm')}
    conflicts = ['{0} ({1})'.format(vmid, name) for name, vmid in requested if vmid in occupied]
    if conflicts:
        raise ValueError('Reserved VM ID already exists: ' + ', '.join(conflicts) + '. Existing VMs are never overwritten; choose free configured IDs.')
    missing = []
    for name, vmid in requested:
        path = '/vms/' + str(vmid)
        response = api_get(config, '/access/permissions?' + urllib.parse.urlencode({'path':path}))
        privileges = response.get(path, {}) if isinstance(response, dict) else {}
        if not isinstance(privileges, dict):
            privileges = {}
        # The API values are propagation flags: a present privilege with value0
        # is valid at this exact path. Check names, not boolean values.
        required = ('VM.Allocate',) if vmid == smoke else ('VM.Allocate', 'VM.Config.Options')
        absent = [permission for permission in required if permission not in privileges]
        if absent and vmid == smoke:
            # Deleting a VM removes its exact-path ACLs. Clone creation accepts
            # VM.Allocate on the explicitly supplied pool, so the reusable smoke
            # ID remains usable after its first successful cleanup.
            pool_path = '/pool/' + (config.get('proxmox_pool') or 'moxpack')
            pool_response = api_get(config, '/access/permissions?' + urllib.parse.urlencode({'path':pool_path}))
            pool_privileges = pool_response.get(pool_path, {}) if isinstance(pool_response, dict) else {}
            if isinstance(pool_privileges, dict) and 'VM.Allocate' in pool_privileges:
                absent = []
        if absent:
            missing.append(path + ': ' + ', '.join(absent))
    if missing:
        raise ValueError('API token lacks preallocation permissions (' + '; '.join(missing) + '). Grant the VM role at these exact reserved template VM-ID paths for both the user and its privilege-separated token; the smoke clone also accepts VM.Allocate on its configured pool. Deleting a VM removes its exact-path ACLs, so restore template grants before rebuilding a deleted ID.')
    return masters, smoke


def token_for(config):
    if config.get('token_file'):
        token = Path(config['token_file']).expanduser().read_text().strip()
    else:
        token = os.environ.get(config.get('token_env', 'PROXMOX_API_TOKEN'), '')
    if not token:
        raise ValueError('Set ' + config.get('token_env', 'PROXMOX_API_TOKEN') + ' or configure token_file')
    return token


def load_config(path):
    path = Path(path).expanduser().resolve()
    config = json.loads(path.read_text())
    if config.get('token_file') and not Path(config['token_file']).expanduser().is_absolute():
        config['token_file'] = str((path.parent / config['token_file']).resolve())
    for key in ('cd1_path', 'cd2_path', 'product_key_file'):
        media = config.get('media', {}).get('server2003r2', {})
        if media.get(key):
            value = Path(media[key]).expanduser()
            media[key] = str(value if value.is_absolute() else (path.parent / value).resolve())
    return config


def api_request(config, method, path, body=None):
    data = None if body is None else json.dumps(body).encode('utf-8')
    headers = {'Authorization': 'PVEAPIToken=' + config['proxmox_api_token_id'] + '=' + token_for(config)}
    if body is not None:
        headers['Content-Type'] = 'application/json'
    request = urllib.request.Request(config['proxmox_api_url'].rstrip('/') + path, data=data, method=method, headers=headers)
    context = ssl._create_unverified_context() if config.get('proxmox_skip_tls_verify') else ssl.create_default_context()
    try:
        with urllib.request.urlopen(request, context=context, timeout=60) as response:
            return json.load(response)['data']
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode('utf-8', errors='replace')[:1200]
        detail = redact(detail, [token_for(config)])
        raise RuntimeError('Proxmox {0} {1} failed ({2}): {3}'.format(method, path, exc.code, detail)) from exc


def api_get(config, path):
    return api_request(config, 'GET', path)


def validate_media(entry, label):
    if not re.fullmatch(r'[0-9a-fA-F]{64}', entry.get('sha256', '')):
        raise ValueError(label + ' requires an actual SHA-256 checksum')
    if not re.fullmatch(r'[A-Za-z0-9_.-]+:iso/[A-Za-z0-9_.-]+\.iso', entry.get('iso_file', '')):
        raise ValueError(label + ' requires a Proxmox ISO volume ID with a simple filename')


def resolve_patch_bundle(profile_id, locked=False):
    resolver = load_module('moxpack_catalog', ROOT / 'patches/resolve.py')
    destination = STATE / 'patches' / profile_id
    resolver.resolve(profile_id, destination, refresh=not locked)
    return destination


def merge_insider_bundle(patch_dir, supplement):
    manifest_path = supplement / 'post-install-updates.json'
    if not manifest_path.is_file():
        raise ValueError('Insider builds require the UUP post-install bundle: ' + str(manifest_path))
    bundle = json.loads(manifest_path.read_text(encoding='utf-8-sig'))
    if bundle.get('profile_id') != 'windows11-insider' or bundle.get('schema_version') != 1:
        raise ValueError('Unexpected UUP post-install manifest')
    if not re.fullmatch(r'\d+\.\d+', bundle.get('minimum_build', '')):
        raise ValueError('UUP bundle must pin the expected patched build')
    for package in bundle.get('packages', []):
        relative = Path(package['path'])
        if relative.is_absolute() or '..' in relative.parts:
            raise ValueError('UUP package escapes the bundle')
        source = supplement / relative
        checksum = hashlib.sha256()
        with source.open('rb') as stream:
            for block in iter(lambda: stream.read(4 * 1024 * 1024), b''):
                checksum.update(block)
        if checksum.hexdigest() != package.get('sha256', '').lower():
            raise ValueError('UUP package hash mismatch: ' + str(relative))
        destination = patch_dir / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        if source.resolve() != destination.resolve():
            shutil.copy2(source, destination)
    private_json(patch_dir / 'bundle.json', bundle)
    if (supplement / 'inbox-apps.json').is_file():
        merge_inbox_bundle(patch_dir, supplement, 'windows11-insider')
    return bundle


def merge_inbox_bundle(patch_dir, supplement, profile_id):
    """Merge only inbox applications; never replace the OS patch manifest."""
    if profile_id not in ('windows11-insider', 'server2025'):
        raise ValueError('Inbox-app supplements are unsupported for ' + profile_id)
    apps_path = supplement / 'inbox-apps.json'
    if not apps_path.is_file():
        raise ValueError('Missing inbox-app manifest: ' + str(apps_path))
    apps = json.loads(apps_path.read_text(encoding='utf-8-sig'))
    if apps.get('profile_id') != profile_id or apps.get('schema_version') != 1 or not apps.get('apps'):
        raise ValueError('Unexpected or empty UUP inbox-app manifest')
    app_lock_path = supplement / 'inbox-apps.lock.json'
    if not app_lock_path.is_file():
        raise ValueError('Inbox apps require their complete payload lock, including sparse-bundle resource sidecars')
    app_lock = json.loads(app_lock_path.read_text(encoding='utf-8-sig'))
    if app_lock.get('schema_version') != 1 or not app_lock.get('files') or app_lock.get('update_id') != apps.get('update_id'):
        raise ValueError('Inbox-app payload lock is empty or belongs to another UUP release')
    copied = {}

    def copy_app_payload(payload):
        relative = Path(payload['path'])
        if relative.is_absolute() or '..' in relative.parts or '\\' in str(relative) or ':' in str(relative):
            raise ValueError('Inbox-app payload escapes its bundle')
        expected = payload.get('sha256', '').lower()
        if not re.fullmatch(r'[0-9a-f]{64}', expected):
            raise ValueError('Inbox-app payload lacks SHA256: ' + str(relative))
        if str(relative) in copied:
            if copied[str(relative)] != expected:
                raise ValueError('Inbox-app payload has inconsistent hashes: ' + str(relative))
            return
        source = supplement / relative
        source.resolve().relative_to(supplement.resolve())
        checksum = hashlib.sha256()
        with source.open('rb') as stream:
            for block in iter(lambda: stream.read(4 * 1024 * 1024), b''):
                checksum.update(block)
        if checksum.hexdigest() != expected or ('bytes' in payload and source.stat().st_size != payload['bytes']):
            raise ValueError('Inbox-app payload hash mismatch: ' + str(relative))
        destination = patch_dir / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        if source.resolve() != destination.resolve():
            shutil.copy2(source, destination)
        copied[str(relative)] = expected

    # Sparse bundles resolve main/resource files by adjacent filename. Copy
    # the complete CompDB-verified composition, not just package arguments.
    for payload in app_lock['files']:
        name = payload['name']
        if not name or Path(name).is_absolute() or '..' in Path(name).parts or any(char in name for char in ('\\', ':')):
            raise ValueError('Invalid inbox-app payload filename')
        copy_app_payload({'path':'apps/'+name,'sha256':payload['sha256'],'bytes':payload['size']})
    for app in apps['apps']:
        if not re.fullmatch(r'[A-Za-z0-9_.-]+', app.get('name', '')):
            raise ValueError('Inbox app requires its actual package identity name')
        if bool(app.get('license')) == bool(app.get('skip_license')):
            raise ValueError('Each inbox app needs a license or explicit skip_license=true')
        payloads = [app['package']] + app.get('dependencies', [])
        if app.get('license'):
            payloads.append(app['license'])
        for payload in payloads:
            copy_app_payload(payload)
    private_json(patch_dir / 'inbox-apps.lock.json', app_lock)
    private_json(patch_dir / 'inbox-apps.json', apps)
    return apps


def prepare_seed_payloads(seed_dir):
    """Transport long Windows payload names through Packer's Joliet CD safely.

    Signed sparse bundles still require their original adjacent filenames.
    Bootstrap restores those names from this size/hash-checked map before any
    provisioning; the patch and inbox manifests remain unchanged.
    """
    seed_dir = Path(seed_dir)
    patches = seed_dir / 'patches'
    payload = seed_dir / 'payload'
    mapping = seed_dir / 'payload-map.json'
    if patches.is_symlink() or not patches.is_dir():
        raise ValueError('Seed patches must be an existing regular directory')
    if any(path.exists() or path.is_symlink() for path in (payload, mapping)):
        raise ValueError('Seed payload transport already exists; refusing to overwrite it')
    candidates = []
    seen = set()
    for path in sorted(patches.rglob('*')):
        relative = path.relative_to(patches)
        if path.is_symlink():
            raise ValueError('Seed patch payloads must not contain symbolic links')
        for component in relative.parts:
            if (component in ('.', '..') or component.endswith((' ', '.')) or
                    any(ord(char) < 32 or char in '\\:*?"<>|' for char in component) or
                    re.match(r'(?i)^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)', component)):
                raise ValueError('Unsafe Windows seed payload path: ' + str(relative))
        folded = relative.as_posix().casefold()
        if folded in seen:
            raise ValueError('Case-insensitive seed payload path collision: ' + str(relative))
        seen.add(folded)
        if path.is_dir():
            continue
        if not path.is_file():
            raise ValueError('Seed patch payload must be a regular file: ' + str(relative))
        if any(len(component.encode('utf-16-le')) // 2 > 64 for component in relative.parts):
            checksum = hashlib.sha256()
            size = 0
            with path.open('rb') as stream:
                for block in iter(lambda: stream.read(4 * 1024 * 1024), b''):
                    checksum.update(block)
                    size += len(block)
            if size != path.stat().st_size:
                raise ValueError('Seed payload changed while hashing: ' + str(relative))
            candidates.append((path, {'path':relative.as_posix(), 'bytes':size,
                                      'sha256':checksum.hexdigest()}))
    if len(candidates) > 1000000:
        raise ValueError('Too many seed payload aliases')
    manifest = {'schema_version':1, 'files':[]}
    emptied = set()
    if candidates:
        payload.mkdir(mode=0o700)
    for index, (source, entry) in enumerate(candidates):
        entry['alias'] = 'payload/p{0:06d}.bin'.format(index)
        source.rename(seed_dir / entry['alias'])
        manifest['files'].append(entry)
        parent = source.parent
        while parent != patches:
            emptied.add(parent)
            parent = parent.parent
    for directory in sorted(emptied, key=lambda path:len(path.parts), reverse=True):
        if directory.is_dir() and not any(directory.iterdir()):
            directory.rmdir()
    # Even profiles with no long filenames carry the map, allowing Bootstrap
    # to require the transport contract rather than silently skipping recovery.
    private_json(mapping, manifest)
    return manifest


def prepare_legacy_bootstrap(seed_dir, bundle, transport):
    """Give PS2 the exact verified payload paths without requiring JSON support."""
    if bundle.get('profile_id') != 'server2008r2':
        raise ValueError('Legacy bootstrap requires the Server 2008 R2 bundle')
    aliases = {item['path']: item['alias'] for item in transport['files']}
    root = ET.Element('moxpackLegacyBootstrap', schema_version='1', profile_id='server2008r2')
    seen = set()
    selected = [item for item in bundle['packages'] if item.get('stage') == 'bootstrap']
    for item in selected:
        identity = item.get('bootstrap_id', item.get('kb'))
        if not isinstance(identity, str) or not re.fullmatch(r'KB\d+|dotnet48|wmf51', identity) or identity in seen:
            raise ValueError('Invalid or duplicate legacy bootstrap package identity')
        seen.add(identity)
        kind = item.get('kind')
        if kind not in ('msu', 'exe') or (kind == 'exe') != (identity == 'dotnet48'):
            raise ValueError('Only the .NET bootstrap package may be executable')
        if type(item.get('reboot_after')) is not bool or not re.fullmatch(r'[a-f0-9]{64}', item.get('sha256', '')):
            raise ValueError('Invalid legacy bootstrap hash or reboot policy')
        relative = Path(item['path'])
        if relative.is_absolute() or '..' in relative.parts or '\\' in str(relative):
            raise ValueError('Legacy bootstrap package escapes its bundle')
        path = aliases.get(relative.as_posix(), 'patches/' + relative.as_posix())
        payload = seed_dir / path
        if payload.is_symlink() or not payload.is_file():
            raise ValueError('Legacy bootstrap payload is not a regular file')
        if hashlib.sha256(payload.read_bytes()).hexdigest() != item['sha256']:
            raise ValueError('Legacy bootstrap payload hash differs')
        ET.SubElement(root, 'package', id=identity, path=path.replace('/', '\\'),
                      sha256=item['sha256'], kind=kind, reboot_after=str(item['reboot_after']).lower())
    if (not {'dotnet48', 'wmf51'} <= seen or not selected or
            selected[-1].get('bootstrap_id') != 'wmf51' or not selected[-1]['reboot_after']):
        raise ValueError('Legacy bootstrap requires .NET 4.8 and a final WMF 5.1 reboot')
    target = seed_dir / 'legacy-bootstrap.xml'
    ET.ElementTree(root).write(target, encoding='utf-8', xml_declaration=True)
    target.chmod(0o600)
    shutil.copy2(ROOT / 'windows/seed/Bootstrap-Server2008R2.ps1', seed_dir)


def prepare(profile_id, config, run_dir, password=None):
    if profiles()[profile_id].get('backend') == 'nt5':
        return prepare_nt5(config, run_dir, password)
    profile = profiles()[profile_id]
    masters, _ = reserved_vmids(config)
    media = config.get('media', {}).get(profile_id)
    if not media:
        raise ValueError('Configure installation media for ' + profile_id)
    driver = config['virtio'][profile['virtio_family']]
    validate_media(media, profile_id)
    validate_media(driver, 'VirtIO')
    image_name = media.get('image_name', profile['image_name'])
    conversion = media.get('conversion')
    evaluation = bool(media.get('evaluation')) or 'eval' in image_name.lower()
    if evaluation and not conversion:
        raise ValueError('Evaluation media requires an explicit edition-conversion configuration')
    if conversion and (profile_id == 'windows11-insider' or not conversion.get('accept_eula')):
        raise ValueError('Server edition conversion requires explicit accept_eula=true and is unavailable for Windows clients')
    patch_dir = STATE / 'patches' / profile_id
    if not (patch_dir / 'bundle.json').is_file():
        raise ValueError('Resolve patch bundle first: ' + str(patch_dir))
    seed_dir = run_dir / 'seed'
    seed_dir.mkdir(parents=True, mode=0o700)
    password = password or secrets.token_urlsafe(30) + 'aA1!'
    renderer = load_module('moxpack_unattend', ROOT / 'tools/render_unattend.py')
    initial_key = '' if conversion else media.get('product_key', profile['product_key'])
    renderer.render_unattend(dict(profile, virtio_folder=profile['driver_os']), image_name, initial_key, password, seed_dir)
    shutil.copy2(ROOT / 'windows/seed/Bootstrap.ps1', seed_dir)
    shutil.copy2(ROOT / 'windows/seed/Moxpack.cmd', seed_dir)
    shutil.copytree(ROOT / 'scripts/windows', seed_dir / 'scripts')
    shutil.copytree(patch_dir, seed_dir / 'patches')
    if profile_id == 'windows11-insider':
        supplement = Path(media.get('post_install_bundle', STATE / 'uup/post-install')).expanduser()
        if not supplement.is_absolute():
            supplement = ROOT / supplement
        bundle = merge_insider_bundle(seed_dir / 'patches', supplement)
        if not (seed_dir / 'patches/inbox-apps.json').is_file() and not media.get('inbox_apps_embedded'):
            raise ValueError('Insider media requires the UUP inbox-app bundle, or explicit inbox_apps_embedded=true for media that already contains those applications')
    else:
        bundle = json.loads((seed_dir / 'patches/bundle.json').read_text(encoding='utf-8-sig'))
        if profile_id == 'server2025' and media.get('post_install_bundle'):
            supplement = Path(media['post_install_bundle']).expanduser()
            if not supplement.is_absolute():
                supplement = ROOT / supplement
            # The public complete UUP release can predate the newest Catalog CU.
            # Only apps come from this supplement; Catalog remains authoritative.
            merge_inbox_bundle(seed_dir / 'patches', supplement, profile_id)
    if conversion:
        target = conversion.get('target_edition', 'ServerStandard')
        if target not in ('ServerStandard', 'ServerDatacenter'):
            raise ValueError('Unsupported target edition')
        key = os.environ.get(conversion.get('product_key_env', 'MOXPACK_CONVERSION_KEY'), '')
        if conversion.get('product_key_file'):
            key = Path(conversion['product_key_file']).expanduser().read_text().strip()
        if not re.fullmatch(r'[A-Za-z0-9]{5}(?:-[A-Za-z0-9]{5}){4}', key):
            raise ValueError('Edition conversion needs an appropriate key in the configured private file/environment variable')
        key_path = seed_dir / 'scripts/edition-product-key.txt'
        key_path.write_text(key + '\n')
        key_path.chmod(0o600)
        bootstrap_path = seed_dir / 'bootstrap.json'
        bootstrap = json.loads(bootstrap_path.read_text())
        bootstrap['conversion'] = {'target_edition': target, 'accept_eula': True}
        private_json(bootstrap_path, bootstrap)
    transport = prepare_seed_payloads(seed_dir)
    if profile_id == 'server2008r2':
        prepare_legacy_bootstrap(seed_dir, bundle, transport)
    keys = ['proxmox_api_url', 'proxmox_api_token_id', 'proxmox_node', 'proxmox_storage_pool', 'proxmox_iso_storage_pool', 'network_bridge']
    values = {key: config[key] for key in keys}
    values.update({
        'proxmox_skip_tls_verify': config.get('proxmox_skip_tls_verify', False),
        'proxmox_storage_format': config.get('proxmox_storage_format', 'raw'),
        'proxmox_pool': config.get('proxmox_pool', ''), 'vlan_tag': config.get('vlan_tag', ''),
        'vm_cpu_cores': config.get('vm_cpu_cores', 4), 'vm_memory': config.get('vm_memory', 8192),
        'vm_id': masters[profile_id], 'vm_name': 'moxpack-' + profile_id,
        'profile_id': profile_id, 'os': profile['os'], 'bios': profile['bios'],
        'machine': 'q35' if profile['bios'] == 'ovmf' else 'pc', 'tpm': profile.get('tpm', False),
        'vm_disk_size': config.get('vm_disk_size', '80G'),
        'iso_file': media['iso_file'], 'iso_checksum': 'sha256:' + media['sha256'],
        'virtio_iso_file': driver['iso_file'], 'virtio_iso_checksum': 'sha256:' + driver['sha256'],
        'seed_dir': str(seed_dir), 'artifact_dir': str(run_dir),
        'expected_build': media.get('expected_build') or bundle.get('minimum_build') or profile.get('expected_build', ''),
        'update_cutoff': bundle.get('windows_update_cutoff') or '',
    })
    private_json(run_dir / 'credentials.json', {'username': 'Administrator', 'password': password})
    private_json(run_dir / 'build.pkrvars.json', values)
    safe_media = {k: v for k, v in media.items() if k not in ('product_key', 'conversion')}
    private_json(run_dir / 'input-manifest.json', {'profile': profile, 'media': safe_media, 'edition_conversion': bool(conversion), 'virtio': driver, 'created_at': dt.datetime.now(dt.timezone.utc).isoformat()})
    return values, password


def template_directory(profile_id):
    return ROOT / ('windows-nt5' if profiles()[profile_id].get('backend') == 'nt5' else 'windows')


def prepare_nt5(config, run_dir, password=None):
    masters, _ = reserved_vmids(config)
    password = password or secrets.token_urlsafe(30) + 'aA1!'
    helper = load_module('moxpack_prepare_nt5', ROOT / 'tools/prepare_nt5.py')
    keys = ['proxmox_api_url', 'proxmox_api_token_id', 'proxmox_node',
            'proxmox_storage_pool', 'proxmox_iso_storage_pool', 'network_bridge']
    values = {key: config[key] for key in keys}
    values.update(proxmox_skip_tls_verify=config.get('proxmox_skip_tls_verify', False),
                  proxmox_storage_format=config.get('proxmox_storage_format', 'raw'),
                  proxmox_pool=config.get('proxmox_pool', ''), vlan_tag=config.get('vlan_tag', ''),
                  vm_cpu_cores=config.get('nt5_cpu_cores', 2), vm_memory=config.get('nt5_memory', 4096),
                  vm_disk_size=config.get('nt5_disk_size', '40G'), vm_id=masters['server2003r2'],
                  vm_name='moxpack-server2003r2', artifact_dir=str(run_dir))
    values.update(helper.prepare(config, run_dir, values['vm_id'], password))
    prepared_manifest = json.loads(Path(values['nt5_manifest']).read_text())
    private_json(run_dir / 'credentials.json', {'username': 'Administrator', 'password': password})
    private_json(run_dir / 'build.pkrvars.json', values)
    private_json(run_dir / 'input-manifest.json', {
        'profile': profiles()['server2003r2'],
        'edition': prepared_manifest['edition'], 'channel': prepared_manifest['channel'],
        'private_installation_key': True, 'media_receipt': 'nt5/media-receipt.json'})
    return values, password


def redact(text, secrets_to_hide):
    for secret in sorted({str(s) for s in secrets_to_hide if s}, key=len, reverse=True):
        text = text.replace(secret, '[REDACTED]')
    # Keep custom product keys out of ordinary build output even if DISM echoes one.
    return re.sub(r'(?i)\b[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}\b', '[PRODUCT-KEY]', text)


def run_command(command, env=None, log=None, secrets_to_hide=()):
    stream = None
    if log:
        fd = os.open(str(log), os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
        stream = os.fdopen(fd, 'w')
    try:
        process = subprocess.Popen(command, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        for line in process.stdout:
            line = redact(line, secrets_to_hide)
            print(line, end='', flush=True)
            if stream:
                stream.write(line)
                stream.flush()
        return_code = process.wait()
        if return_code:
            raise RuntimeError('{0} exited with status {1}'.format(command[0], return_code))
    finally:
        if stream:
            stream.close()


def packer_binary(config=None):
    executable = (config or {}).get('packer_binary', 'packer')
    if not shutil.which(executable):
        raise ValueError('Packer is not installed. Install Packer 1.14+ and rerun ./moxpack.sh init')
    return executable


def wait_task(config, node, upid, timeout=1800):
    deadline = time.monotonic() + timeout
    path = '/nodes/{0}/tasks/{1}/status'.format(urllib.parse.quote(node, safe=''), urllib.parse.quote(upid, safe=''))
    while time.monotonic() < deadline:
        task = api_get(config, path)
        if task.get('status') == 'stopped':
            if task.get('exitstatus') != 'OK':
                raise RuntimeError('Proxmox task failed: ' + str(task.get('exitstatus')))
            return task
        time.sleep(3)
    raise TimeoutError('Proxmox task is still running after {0}s: {1}'.format(timeout, upid))


def wait_stopped(config, node, vmid, timeout=2700):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = api_get(config, '/nodes/{0}/qemu/{1}/status/current'.format(node, vmid))
        if status.get('status') == 'stopped':
            return status
        time.sleep(5)
    raise TimeoutError('VM {0} did not shut down after Sysprep within {1}s'.format(vmid, timeout))


def new_run(profile_id):
    name = dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + profile_id + '-' + secrets.token_hex(3)
    run_dir = STATE / 'runs' / name
    run_dir.mkdir(parents=True, mode=0o700)
    return run_dir


def cleanup_seed_secrets(run_dir):
    # Keep the one private credentials.json needed to use clones. The installer
    # answers and optional edition-conversion key are disposable build inputs.
    for relative in ('seed/Autounattend.xml', 'seed/final-unattend.xml', 'seed/scripts/edition-product-key.txt'):
        path = Path(run_dir) / relative
        if path.exists() or path.is_symlink():
            path.unlink()


def nt5_iso_volume(config, values):
    path = Path(values['iso_url'])
    if not re.fullmatch(r'moxpack-nt5-' + re.escape(str(values['vm_id'])) + r'-[a-f0-9]{6}\.iso', path.name):
        raise ValueError('Private NT5 ISO lacks its unique run filename')
    return config['proxmox_iso_storage_pool'] + ':iso/' + path.name


def prepare_nt5_upload(config, run_dir, values):
    if Path(values['iso_url']).absolute().parent != Path(run_dir).absolute():
        raise ValueError('Private NT5 ISO must belong to its build run directory')
    volume = nt5_iso_volume(config, values)
    prefix = '/nodes/' + config['proxmox_node'] + '/storage/' + config['proxmox_iso_storage_pool']
    if any(row.get('volid') == volume for row in api_get(config, prefix + '/content')):
        raise ValueError('Private NT5 ISO volume already exists; refusing to overwrite it')
    private_json(run_dir / 'nt5/upload-ownership.json', {'volume': volume, 'absent_before_build': True,
                  'iso_checksum': values['iso_checksum'], 'vm_id': values['vm_id']})


def cleanup_nt5_secrets(config, run_dir, values):
    if Path(values['iso_url']).absolute().parent != Path(run_dir).absolute():
        raise ValueError('Private NT5 ISO must belong to its build run directory')
    volume = nt5_iso_volume(config, values)
    ownership = json.loads((run_dir / 'nt5/upload-ownership.json').read_text())
    if ownership != {'volume': volume, 'absent_before_build': True,
                     'iso_checksum': values['iso_checksum'], 'vm_id': values['vm_id']}:
        raise ValueError('Private NT5 ISO cleanup lacks matching upload ownership')
    log = (run_dir / 'build.log').read_text()
    if 'Uploaded ISO to ' + volume not in log:
        raise ValueError('Packer did not confirm the owned private ISO upload')
    node = config['proxmox_node']
    prefix = '/nodes/' + node + '/storage/' + config['proxmox_iso_storage_pool']
    vm = api_get(config, '/nodes/' + node + '/qemu/' + str(values['vm_id']) + '/config')
    if not vm.get('template') or any(volume in str(item) for item in vm.values()):
        raise ValueError('Private ISO is still attached or the VM is not a template')
    rows = [row for row in api_get(config, prefix + '/content') if row.get('volid') == volume]
    if rows:
        receipt = json.loads((run_dir / 'nt5/media-receipt.json').read_text())
        if len(rows) != 1 or rows[0].get('size') != receipt['bytes']:
            raise ValueError('Uploaded private ISO no longer matches its recorded size')
        result = api_request(config, 'DELETE', prefix + '/content/' + urllib.parse.quote(volume, safe=''))
        if result:
            wait_task(config, node, result)
    if any(row.get('volid') == volume for row in api_get(config, prefix + '/content')):
        raise RuntimeError('Private NT5 ISO remains on Proxmox storage')
    for relative in ('nt5/rendered/overlay/AMD64/WINNT.SIF',
                     'nt5/rendered/overlay/$OEM$/$1/Moxpack/private/Sysprep.inf'):
        (run_dir / relative).unlink(missing_ok=True)
    Path(values['iso_url']).unlink()
    for relative in ('packer-cache', 'tmp'):
        directory = run_dir / relative
        if directory.is_symlink():
            raise ValueError('Private NT5 cleanup directory became a symbolic link')
        if directory.exists():
            shutil.rmtree(directory)
    private_json(run_dir / 'nt5/private-media-cleanup.json', {'passed': True, 'volume_removed': volume,
                  'private_answers_removed': True, 'private_iso_removed': True,
                  'private_packer_cache_removed': True})


def main():
    # Accept --config before or after the subcommand for shell-wrapper convenience.
    early = argparse.ArgumentParser(add_help=False)
    early.add_argument('--config', type=Path, default=Path(os.environ.get('MOXPACK_CONFIG', DEFAULT_CONFIG)))
    early_args, remaining = early.parse_known_args()
    parser = argparse.ArgumentParser(description=__doc__, epilog='Configuration: --config PATH (default .state/config.json), or MOXPACK_CONFIG. Credentials remain in private .state files and environment variables.')
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('profiles', help='List the supported operating systems')
    configure = commands.add_parser('configure', help='Create a private configuration from the example; never overwrite')
    configure.add_argument('--api-url')
    configure.add_argument('--token-id')
    configure.add_argument('--node')
    configure.add_argument('--storage')
    configure.add_argument('--iso-storage')
    configure.add_argument('--bridge')
    commands.add_parser('init', help='Install pinned Packer plugins')
    commands.add_parser('status', help='Show availability and current state of configured VM IDs')
    for name in ('prepare', 'validate', 'build'):
        child = commands.add_parser(name)
        child.add_argument('profiles', nargs='*', default=['all'])
        child.add_argument('--locked', action='store_true', help='Use checked-in Catalog snapshot instead of latest release metadata')
        if name == 'validate':
            child.add_argument('--syntax-only', action='store_true', help='Validate HCL syntax without media/configuration/downloads')
    stopped = commands.add_parser('wait-stopped', help=argparse.SUPPRESS)
    stopped.add_argument('--api-url', required=True)
    stopped.add_argument('--token-id', required=True)
    stopped.add_argument('--node', required=True)
    stopped.add_argument('--vm-id', required=True, type=int)
    stopped.add_argument('--insecure', action='store_true')
    stopped.add_argument('--timeout', default=2700, type=int)
    args = parser.parse_args(remaining)
    config_path = early_args.config.expanduser().resolve()
    config = {}
    try:
        if args.command == 'profiles':
            print(json.dumps(profiles(), indent=2))
            return 0
        if args.command == 'configure':
            if config_path.exists():
                raise ValueError('Configuration already exists; refusing to overwrite ' + str(config_path))
            config = json.loads((ROOT / 'config.example.json').read_text())
            for option, key in [('api_url','proxmox_api_url'),('token_id','proxmox_api_token_id'),('node','proxmox_node'),('storage','proxmox_storage_pool'),('iso_storage','proxmox_iso_storage_pool'),('bridge','network_bridge')]:
                if getattr(args, option):
                    config[key] = getattr(args, option)
            private_json(config_path, config)
            print('Created private configuration: ' + str(config_path))
            print('Set your token and supply the installation-media volume IDs and SHA-256 checksums, then run init and build.')
            return 0
        if args.command == 'wait-stopped':
            config = {'proxmox_api_url':args.api_url,'proxmox_api_token_id':args.token_id,'proxmox_skip_tls_verify':args.insecure}
            wait_stopped(config, args.node, args.vm_id, args.timeout)
            return 0
        if args.command == 'validate' and args.syntax_only:
            config = load_config(config_path) if config_path.is_file() else {}
            for directory in sorted({template_directory(profile) for profile in selected(args.profiles)}):
                run_command([packer_binary(config), 'validate', '-syntax-only', str(directory)])
            return 0
        if args.command == 'init':
            config = load_config(config_path) if config_path.is_file() else {}
            for directory in sorted({template_directory(profile) for profile in profiles()}):
                run_command([packer_binary(config), 'init', str(directory)])
            return 0
        if not config_path.is_file():
            raise ValueError('Configuration missing: ' + str(config_path) + '; run ./moxpack.sh configure')
        config = load_config(config_path)
        masters, smoke = reserved_vmids(config)
        if args.command == 'status':
            guests = {int(vm['vmid']):vm for vm in api_get(config, '/cluster/resources?type=vm')}
            for name, profile in profiles().items():
                vmid = masters[name]
                guest = guests.get(vmid)
                print(json.dumps({'profile':name,'vm_id':vmid,'status':guest.get('status') if guest else 'available','name':guest.get('name') if guest else None,'template':bool(guest and guest.get('template')),'node':guest.get('node') if guest else config['proxmox_node']}))
            guest = guests.get(smoke)
            print(json.dumps({'profile':'smoke-test','vm_id':smoke,'status':guest.get('status') if guest else 'available','name':guest.get('name') if guest else None,'node':guest.get('node') if guest else config['proxmox_node']}))
            return 0
        targets = selected(args.profiles)
        if args.command == 'build':
            preflight_build(config, targets)
            for directory in sorted({template_directory(profile) for profile in targets}):
                run_command([packer_binary(config), 'init', str(directory)])
        for index, profile_id in enumerate(targets):
            if args.command == 'build' and index:
                # Builds and their smoke clones run serially. Recheck the next
                # pair after each completed profile, before another large seed.
                preflight_build(config, [profile_id])
            is_nt5 = profiles()[profile_id].get('backend') == 'nt5'
            if not is_nt5:
                resolve_patch_bundle(profile_id, locked=args.locked)
            run_dir = new_run(profile_id)
            values, password = prepare(profile_id, config, run_dir, os.environ.get('MOXPACK_VM_PASSWORD'))
            print(json.dumps({'profile':profile_id,'run_dir':str(run_dir),'vm_id':values['vm_id'],'state':'prepared'}), flush=True)
            if args.command == 'prepare':
                continue
            env = os.environ.copy()
            env['PROXMOX_API_TOKEN'] = token_for(config)
            env['MOXPACK_VM_PASSWORD'] = password
            if is_nt5:
                # This ISO contains installation secrets. Its download cache
                # belongs to this run and is removed after clone verification.
                private_cache = run_dir / 'packer-cache'
                private_cache.mkdir(mode=0o700)
                env['PACKER_CACHE_DIR'] = str(private_cache)
            # Packer debug logs can contain request bodies; use the redacted log.
            env.pop('PACKER_LOG_PATH', None)
            env.pop('PACKER_LOG', None)
            hidden = [env['PROXMOX_API_TOKEN'], password]
            action = 'validate' if args.command == 'validate' else 'build'
            if action == 'build' and is_nt5:
                prepare_nt5_upload(config, run_dir, values)
            command = [packer_binary(config), action]
            if action == 'build':
                command += ['-on-error=abort']
            command += ['-var-file=' + str(run_dir / 'build.pkrvars.json'), str(template_directory(profile_id))]
            private_json(run_dir / 'state.json', {'profile_id':profile_id,'vm_id':values['vm_id'],'status':'running_' + action})
            try:
                with packer_tmpdir(run_dir) as temporary_dir:
                    env['TMPDIR'] = str(temporary_dir)
                    run_command(command, env=env, log=run_dir / (action + '.log'), secrets_to_hide=hidden)
                    if action == 'build':
                        audit = json.loads((run_dir / 'audit.json').read_text(encoding='utf-8-sig'))
                        if not audit.get('passed') or audit.get('profile_id') != profile_id:
                            raise RuntimeError('Packer completed without a matching successful Windows audit')
                        verifier = 'verify_nt5_clone.py' if is_nt5 else 'verify_clone.py'
                        run_command([sys.executable, str(ROOT / 'tools' / verifier), '--config', str(config_path), '--template', str(values['vm_id']), '--output', str(run_dir / 'clone-audit.json')], env=env, log=run_dir / 'clone-verify.log', secrets_to_hide=hidden)
                        clone_audit = json.loads((run_dir / 'clone-audit.json').read_text(encoding='utf-8-sig'))
                        if not clone_audit.get('passed') or clone_audit.get('template_vmid') != values['vm_id'] or not clone_audit.get('clone_removed'):
                            raise RuntimeError('Clone verification did not produce a matching successful audit and cleanup receipt')
                        cleanup_seed_secrets(run_dir)
                        if is_nt5:
                            cleanup_nt5_secrets(config, run_dir, values)
                private_json(run_dir / 'state.json', {'profile_id':profile_id,'vm_id':values['vm_id'],'status':action + '_passed','completed_at':dt.datetime.now(dt.timezone.utc).isoformat()})
            except Exception as exc:
                private_json(run_dir / 'state.json', {'profile_id':profile_id,'vm_id':values['vm_id'],'status':action + '_failed','error':redact(str(exc), hidden)})
                raise
            print(json.dumps({'profile':profile_id,'vm_id':values['vm_id'],'state':action + '_passed','run_dir':str(run_dir)}), flush=True)
        return 0
    except (OSError, ValueError, KeyError, RuntimeError, TimeoutError) as exc:
        hidden = [os.environ.get('PROXMOX_API_TOKEN'), os.environ.get('MOXPACK_VM_PASSWORD')]
        print('Moxpack: ' + redact(str(exc), hidden), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
