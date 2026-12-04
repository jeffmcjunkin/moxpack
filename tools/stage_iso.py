#!/usr/bin/env python3
"""Stage a verified local Windows ISO or pinned VirtIO ISO and update private config."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
STATE = ROOT / '.state'
PROFILES = tuple(sorted(path.stem for path in (ROOT / 'profiles').glob('*.json')
                        if not path.name.startswith('.') and
                        json.loads(path.read_text()).get('backend') != 'nt5'))
VIRTIO_RELEASES = {'modern': ('0.1.285', '1'), 'legacy': ('0.1.215', '1'), 'legacy2008': ('0.1.173', '4')}
ARCHIVE = 'https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/archive-virtio/'

# A single SSH command owns its temporary upload, verifies its bytes and links it
# into place atomically. link() cannot replace a target created by a racing job.
# Arguments are JSON data, never interpolated into Python or shell source.
REMOTE_FILE = r'''
import hashlib, json, os, re, stat, sys, tempfile
arg = json.loads(sys.argv[1])
path = arg['path']
if not os.path.isabs(path) or not re.fullmatch(r'moxpack-[a-z0-9-]+-[a-f0-9]{16}\.iso', os.path.basename(path)):
    raise ValueError('Invalid Moxpack ISO path')
def inspect():
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    with os.fdopen(descriptor, 'rb') as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError('Destination is not a regular file')
        digest = hashlib.sha256()
        size = 0
        for block in iter(lambda: stream.read(4 * 1024 * 1024), b''):
            digest.update(block)
            size += len(block)
    return {'sha256': digest.hexdigest(), 'bytes': size}
if arg['operation'] == 'inspect':
    print(json.dumps(inspect()))
elif arg['operation'] == 'upload':
    descriptor, temporary = tempfile.mkstemp(prefix='.moxpack-upload-', suffix='.part', dir=os.path.dirname(path))
    try:
        digest = hashlib.sha256()
        size = 0
        with os.fdopen(descriptor, 'wb') as target:
            for block in iter(lambda: sys.stdin.buffer.read(4 * 1024 * 1024), b''):
                size += len(block)
                if size > arg['bytes']:
                    raise ValueError('Upload exceeded the expected size')
                target.write(block)
                digest.update(block)
            target.flush()
            os.fsync(target.fileno())
        if size != arg['bytes'] or digest.hexdigest() != arg['sha256']:
            raise ValueError('Uploaded ISO checksum or size differs')
        try:
            os.link(temporary, path)
        except FileExistsError:
            if inspect() != {'sha256': arg['sha256'], 'bytes': arg['bytes']}:
                raise ValueError('Existing destination differs; refusing to overwrite it')
        print(json.dumps({'published': True}))
    finally:
        os.unlink(temporary)
else:
    raise ValueError('Invalid file operation')
'''


class StageError(RuntimeError):
    pass


class SSH:
    def __init__(self, args):
        self.prefix = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
                       '-o', 'ConnectTimeout=15', '-p', str(args.ssh_port)]
        if args.jump:
            self.prefix.extend(['-J', args.jump])
        if args.identity:
            self.prefix.extend(['-i', str(args.identity)])
        if args.known_hosts:
            known_hosts = str(args.known_hosts.expanduser().resolve())
            # OpenSSH parses -o as ssh_config syntax. Quote the filename there
            # as well as passing it as one argv item, so spaces stay literal.
            known_hosts = known_hosts.replace('\\', '\\\\').replace('"', '\\"')
            self.prefix.extend(['-o', 'UserKnownHostsFile="' + known_hosts + '"'])
        self.prefix.append(args.ssh_target)
        self.sudo = args.sudo

    def run(self, command, *, source=None):
        command = (['sudo', '-n'] if self.sudo else []) + list(command)
        try:
            result = subprocess.run(self.prefix + [shlex.join(command)], stdin=source,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    timeout=7200 if source is not None else 900)
        except (OSError, subprocess.TimeoutExpired):
            raise StageError('SSH transfer failed or timed out; configuration was not updated.') from None
        if result.returncode:
            raise StageError('Remote command failed; configuration was not updated. Check SSH access, storage space and existing media.')
        return result.stdout.decode('utf-8').strip()


def checksum(path):
    digest = hashlib.sha256()
    size = 0
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(4 * 1024 * 1024), b''):
            digest.update(block)
            size += len(block)
    return {'sha256': digest.hexdigest(), 'bytes': size}


def pinned_virtio(kind):
    entry = json.loads((ROOT / 'config.example.json').read_text())['virtio'][kind]
    version, release = VIRTIO_RELEASES[kind]
    filename = 'virtio-win-' + version + '.iso'
    if entry['iso_file'].split(':iso/')[-1] != filename or not re.fullmatch(r'[a-fA-F0-9]{64}', entry['sha256']):
        raise StageError('The example VirtIO pin and archive URL must be updated together.')
    return filename, ARCHIVE + 'virtio-win-' + version + '-' + release + '/' + filename, entry['sha256'].lower()


def fetch_virtio(kind):
    filename, url, expected = pinned_virtio(kind)
    directory = STATE / 'media'
    if directory.is_symlink():
        raise StageError('VirtIO cache directory must not be a symlink.')
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    directory.chmod(0o700)
    target = directory / filename
    if target.exists() or target.is_symlink():
        if target.is_symlink() or not target.is_file() or checksum(target)['sha256'] != expected:
            raise StageError('Existing VirtIO cache differs from its pinned checksum; it was not overwritten.')
        return target
    descriptor, temporary = tempfile.mkstemp(prefix='.virtio-', suffix='.part', dir=directory)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            request = urllib.request.Request(url, headers={'User-Agent': 'moxpack-media/1'})
            with urllib.request.urlopen(request, timeout=120) as response:
                final = urllib.parse.urlsplit(response.geturl())
                if final.scheme != 'https' or final.hostname != 'fedorapeople.org':
                    raise StageError('VirtIO download redirected outside its official HTTPS archive.')
                while True:
                    block = response.read(4 * 1024 * 1024)
                    if not block:
                        break
                    stream.write(block)
            stream.flush()
            os.fsync(stream.fileno())
        if checksum(temporary)['sha256'] != expected:
            raise StageError('VirtIO download did not match its pinned SHA-256; it was not staged.')
        try:
            os.link(temporary, target)
        except FileExistsError:
            if target.is_symlink() or checksum(target)['sha256'] != expected:
                raise StageError('Another download created different cache content; refusing to overwrite it.')
        return target
    finally:
        os.unlink(temporary)


def validate_options(args):
    if args.profile == 'server2003r2':
        raise StageError('Server 2003 R2 uses two local CD paths and a private key file; see docs/legacy-windows.md.')
    host = r'(?:[A-Za-z_][A-Za-z0-9_-]*@)?(?:[A-Za-z0-9][A-Za-z0-9.-]*|\[[0-9A-Fa-f:]+\])'
    for target in [args.ssh_target] + (args.jump.split(',') if args.jump else []):
        if not re.fullmatch(host, target):
            raise StageError('SSH targets must be hostnames or user@hostname, not shell options.')
    if not 1 <= args.ssh_port <= 65535:
        raise StageError('Invalid SSH port.')
    if args.known_hosts and (any(ord(c) < 32 for c in str(args.known_hosts)) or not args.known_hosts.expanduser().is_file()):
        raise StageError('--known-hosts must point to an existing file containing verified SSH host keys.')
    if args.profile and args.source is None:
        raise StageError('--profile requires --source pointing to your local installation ISO.')
    if args.sha256 and not re.fullmatch(r'[a-fA-F0-9]{64}', args.sha256):
        raise StageError('--sha256 must contain exactly 64 hexadecimal characters.')
    if args.image_name is not None and (not args.profile or not 1 <= len(args.image_name) <= 160 or any(ord(c) < 32 for c in args.image_name)):
        raise StageError('--image-name is only valid with a Windows profile and a nonempty image name.')


def remote_file(remote, operation, path, expected=None, source=None):
    argument = {'operation': operation, 'path': path}
    if expected:
        argument.update(expected)
    return json.loads(remote.run(['python3', '-c', REMOTE_FILE, json.dumps(argument)], source=source))


def update_config(path, original, config):
    descriptor, temporary = tempfile.mkstemp(prefix='.moxpack-config-', suffix='.tmp', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'w') as stream:
            json.dump(config, stream, indent=2)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        if path.is_symlink() or path.read_bytes() != original:
            raise StageError('Configuration changed during staging; verified ISO remains staged, but configuration was not overwritten.')
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def stage(args, remote=None):
    validate_options(args)
    config_path = args.config.expanduser().absolute()
    if config_path.is_symlink() or not config_path.is_file():
        raise StageError('Configuration must be an existing regular file, not a symlink.')
    config_path = config_path.resolve()
    lock = config_path.with_name(config_path.name + '.stage.lock')
    try:
        descriptor = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise StageError('A media stage may already be running; inspect the configuration staging lock before retrying.') from None
    os.close(descriptor)
    try:
        original = config_path.read_bytes()
        config = json.loads(original)
        node = config['proxmox_node']
        storage = config['proxmox_iso_storage_pool']
        if any(not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', value) for value in (node, storage)):
            raise StageError('Invalid node or ISO storage in configuration.')
        remote = remote or SSH(args)
        actual_node = remote.run(['hostname', '-s'])
        if actual_node != node:
            raise StageError('SSH reached node ' + actual_node + ', but configuration selects ' + node + '; refusing to stage media.')
        storages = json.loads(remote.run(['pvesh', 'get', '/nodes/' + node + '/storage', '--output-format', 'json']))
        if not any(row.get('storage') == storage and row.get('active') and 'iso' in row.get('content', '').split(',') for row in storages):
            raise StageError('Configured ISO storage is inactive or does not support ISO content on this node.')
        source = args.source.expanduser().resolve() if args.source else fetch_virtio(args.virtio)
        if not source.is_file() or source.suffix.lower() != '.iso':
            raise StageError('Source must be a regular .iso file.')
        expected = checksum(source)
        if expected['bytes'] == 0:
            raise StageError('Source ISO is empty.')
        if args.sha256 and expected['sha256'] != args.sha256.lower():
            raise StageError('Local ISO does not match --sha256; nothing was uploaded.')
        if args.virtio and expected['sha256'] != pinned_virtio(args.virtio)[2]:
            raise StageError('VirtIO ISO does not match the pin in config.example.json; nothing was uploaded.')
        key = args.profile or args.virtio
        label = args.profile or 'virtio-' + args.virtio
        volume = storage + ':iso/moxpack-' + label + '-' + expected['sha256'][:16] + '.iso'
        destination = remote.run(['pvesm', 'path', volume])
        if not destination.startswith('/') or any(c in destination for c in ('\n', '\r', '\x00')):
            raise StageError('Proxmox returned an invalid ISO storage path.')
        existing = remote_file(remote, 'inspect', destination)
        reused = existing is not None
        if reused and existing != expected:
            raise StageError('Existing destination differs from the source; refusing to overwrite it.')
        if not reused:
            with source.open('rb') as stream:
                remote_file(remote, 'upload', destination, expected, stream)
            if remote_file(remote, 'inspect', destination) != expected:
                raise StageError('Destination verification failed; configuration was not updated.')
        section = 'media' if args.profile else 'virtio'
        entry = config.setdefault(section, {}).setdefault(key, {})
        entry.update(iso_file=volume, sha256=expected['sha256'])
        if args.image_name is not None:
            entry['image_name'] = args.image_name
        update_config(config_path, original, config)
        return {'node': node, 'iso_file': volume, **expected, 'reused': reused, 'config_path': str(config_path)}
    finally:
        lock.unlink()


def parser():
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument('--config', type=Path, default=STATE / 'config.json')
    kind = result.add_mutually_exclusive_group(required=True)
    kind.add_argument('--profile', choices=PROFILES)
    kind.add_argument('--virtio', choices=tuple(VIRTIO_RELEASES))
    result.add_argument('--source', type=Path, help='Local ISO; required for Windows, optional for pinned VirtIO')
    result.add_argument('--sha256', help='Optional expected SHA-256 of the local ISO')
    result.add_argument('--image-name', help='Exact Windows install.wim image name')
    result.add_argument('--ssh-target', required=True, help='Existing SSH access to the configured build node')
    result.add_argument('--jump', help='Optional SSH jump host or comma-separated jump chain')
    result.add_argument('--ssh-port', type=int, default=22)
    result.add_argument('--identity', type=Path)
    result.add_argument('--known-hosts', type=Path, help='Existing verified host-key file for the destination; strict checking remains enabled')
    result.add_argument('--sudo', action='store_true', help='Use passwordless sudo for remote commands')
    return result


def main(argv=None):
    try:
        result = stage(parser().parse_args(argv))
    except (StageError, OSError, ValueError, KeyError, TypeError) as error:
        print('Media staging failed: ' + str(error), file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
