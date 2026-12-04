#!/usr/bin/env python3
"""Opt-in SSH setup of a dedicated Proxmox pool, scoped user and API token."""
from __future__ import annotations

import argparse
import copy
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
PROFILE_OFFSETS = tuple(sorted(json.loads(path.read_text())['offset']
                               for path in (ROOT / 'profiles').glob('*.json')
                               if not path.name.startswith('.')))
DEFAULT_SMOKE_OFFSET = 6
REQUIRED_ROLES = {
    'PVEAuditor', 'PVEVMAdmin', 'PVEPoolAdmin', 'PVEDatastoreAdmin',
    'PVEDatastoreUser', 'PVESDNUser',
}


class SetupError(RuntimeError):
    pass


class SSH:
    """Run fixed argv through SSH without exposing captured credential output."""
    def __init__(self, target, *, jump=None, port=22, identity=None, sudo=False):
        self.prefix = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
                       '-o', 'ConnectTimeout=15', '-p', str(port)]
        if jump:
            self.prefix.extend(['-J', jump])
        if identity:
            self.prefix.extend(['-i', str(identity)])
        self.target = target
        self.sudo = sudo

    def run(self, args, *, expect_json=False):
        remote = (['sudo', '-n'] if self.sudo else []) + list(args)
        try:
            result = subprocess.run(self.prefix + [self.target, shlex.join(remote)],
                                    text=True, capture_output=True, timeout=120)
        except (OSError, subprocess.TimeoutExpired):
            raise SetupError('SSH command could not complete; check SSH access and host-key trust.') from None
        if result.returncode:
            # Token generation returns a secret on stdout. Never forward raw
            # stdout/stderr or CalledProcessError objects to the terminal.
            raise SetupError('Remote %s command failed (exit %s); no remote output was printed.' %
                             (args[0], result.returncode))
        if expect_json:
            try:
                return json.loads(result.stdout)
            except (TypeError, ValueError):
                raise SetupError('Remote %s returned invalid JSON; output was withheld.' % args[0]) from None
        return None


def validate_options(args):
    simple = r'[A-Za-z0-9][A-Za-z0-9_.-]*'
    for field in ('node', 'pool', 'storage', 'iso_storage', 'bridge'):
        if not re.fullmatch(simple, getattr(args, field)):
            raise SetupError('Invalid %s identifier.' % field.replace('_', ' '))
    if not re.fullmatch(r'[A-Za-z][A-Za-z0-9_.-]*@pve', args.user):
        raise SetupError('Use a dedicated user in the Proxmox pve realm, such as moxpack-builder@pve.')
    if not re.fullmatch(r'[A-Za-z][A-Za-z0-9_.-]+', args.token_id):
        raise SetupError('Invalid API token identifier.')
    host = r'(?:[A-Za-z_][A-Za-z0-9_-]*@)?(?:[A-Za-z0-9][A-Za-z0-9.-]*|\[[0-9A-Fa-f:]+\])'
    for target in [args.ssh_target] + (args.jump.split(',') if args.jump else []):
        if not re.fullmatch(host, target):
            raise SetupError('SSH targets must be a hostname or user@hostname, not shell options.')
    if not 1 <= args.ssh_port <= 65535:
        raise SetupError('SSH port must be between 1 and 65535.')
    try:
        url = urlsplit(args.api_url)
        port = url.port
    except ValueError:
        raise SetupError('Invalid Proxmox API URL.') from None
    if (url.scheme != 'https' or not url.hostname or url.username or url.password or
            url.query or url.fragment or url.path.rstrip('/') != '/api2/json' or
            (port is not None and not 1 <= port <= 65535)):
        raise SetupError('API URL must be https://HOST:8006/api2/json without credentials or a query.')
    offsets = PROFILE_OFFSETS + ((DEFAULT_SMOKE_OFFSET,) if args.smoke_vmid is None else ())
    if (not offsets or any(type(value) is not int or value < 0 for value in offsets)
            or len(PROFILE_OFFSETS) != len(set(PROFILE_OFFSETS))):
        raise SetupError('Profile VM-ID offsets must be distinct nonnegative integers.')
    if args.vmid_base is not None and not 100 <= args.vmid_base <= 999999999 - max(offsets):
        raise SetupError('VMID base must leave room for the template and smoke-clone IDs within the Proxmox range.')
    if args.smoke_vmid is not None and not 100 <= args.smoke_vmid <= 999999999:
        raise SetupError('Smoke-clone VMID must be within the Proxmox range.')


def choose_vmid_base(used, requested=None, smoke_vmid=None):
    used = {int(value) for value in used}
    offsets = PROFILE_OFFSETS + ((DEFAULT_SMOKE_OFFSET,) if smoke_vmid is None else ())
    if len(offsets) != len(set(offsets)):
        raise SetupError('The default smoke-clone offset overlaps a template profile.')
    if smoke_vmid is not None:
        if smoke_vmid in used:
            raise SetupError('The requested smoke-clone VMID is already in use.')
        # Also keep the explicitly selected clone ID out of the template range.
        used.add(smoke_vmid)
    if requested is not None:
        if any(requested + offset in used for offset in offsets):
            raise SetupError('The requested template/smoke VMID range is in use or overlaps the smoke-clone ID.')
        return requested
    candidate = 10000
    while candidate <= 999999999 - max(offsets):
        conflicts = [candidate + offset for offset in offsets if candidate + offset in used]
        if not conflicts:
            return candidate
        candidate = max(conflicts) + 1
    raise SetupError('No available template/smoke VMID range was found.')


def acl_plan(args, vmids):
    result = {}
    for path, roles in [
        ('/', ['PVEAuditor']),
        ('/pool/' + args.pool, ['PVEVMAdmin', 'PVEPoolAdmin']),
        ('/storage/' + args.iso_storage, ['PVEDatastoreAdmin']),
        ('/storage/' + args.storage, ['PVEDatastoreUser']),
        ('/sdn/zones/localnetwork', ['PVESDNUser']),
    ]:
        result.setdefault(path, set()).update(roles)
    # Authorize initial configuration on these IDs without depending on pool
    # request handling or membership, which does not exist before VM creation.
    for vmid in vmids:
        result['/vms/' + str(vmid)] = {'PVEVMAdmin'}
    return [(path, ','.join(sorted(roles))) for path, roles in result.items()]


def inspect_cluster(args, remote):
    users = remote.run(['pveum', 'user', 'list', '--output-format', 'json'], expect_json=True)
    if any(user.get('userid') == args.user for user in users):
        raise SetupError('The requested user already exists. Choose a new dedicated user; existing accounts and tokens are never adopted or overwritten.')
    pools = remote.run(['pvesh', 'get', '/pools', '--output-format', 'json'], expect_json=True)
    if any(pool.get('poolid') == args.pool for pool in pools):
        raise SetupError('The requested pool already exists. Choose a new dedicated pool; existing pool membership is not changed.')
    roles = remote.run(['pveum', 'role', 'list', '--output-format', 'json'], expect_json=True)
    absent = REQUIRED_ROLES - {role.get('roleid') for role in roles}
    if absent:
        raise SetupError('This Proxmox installation lacks required built-in roles: ' + ', '.join(sorted(absent)))
    nodes = remote.run(['pvesh', 'get', '/nodes', '--output-format', 'json'], expect_json=True)
    if not any(node.get('node') == args.node and node.get('status') == 'online' for node in nodes):
        raise SetupError('The requested build node is not online.')
    storages = remote.run(['pvesh', 'get', '/nodes/' + args.node + '/storage', '--output-format', 'json'], expect_json=True)
    by_id = {storage['storage']: storage for storage in storages}
    for storage_id, content in [(args.storage, 'images'), (args.iso_storage, 'iso')]:
        storage = by_id.get(storage_id, {})
        if not storage.get('active') or content not in storage.get('content', '').split(','):
            raise SetupError('Storage %s is unavailable on the build node or does not allow %s.' % (storage_id, content))
    kind = by_id[args.storage].get('type')
    file_storage = kind in ('dir', 'nfs', 'cifs', 'cephfs')
    disk_format = args.disk_format or ('qcow2' if file_storage else 'raw')
    if disk_format == 'qcow2' and not file_storage:
        raise SetupError('QCOW2 requires file-backed VM storage; use raw for this storage backend.')
    networks = remote.run(['pvesh', 'get', '/nodes/' + args.node + '/network', '--output-format', 'json'], expect_json=True)
    if not any(network.get('iface') == args.bridge and network.get('active') and
               network.get('type') in ('bridge', 'OVSBridge') for network in networks):
        raise SetupError('The requested build bridge is not an active bridge on the node.')
    resources = remote.run(['pvesh', 'get', '/cluster/resources', '--type', 'vm', '--output-format', 'json'], expect_json=True)
    vmid_base = choose_vmid_base([resource['vmid'] for resource in resources], args.vmid_base, args.smoke_vmid)
    smoke_vmid = args.smoke_vmid if args.smoke_vmid is not None else vmid_base + DEFAULT_SMOKE_OFFSET
    masters = [vmid_base + offset for offset in PROFILE_OFFSETS]
    return {'vmid_base': vmid_base, 'template_vmids': masters, 'smoke_vmid': smoke_vmid,
            'disk_format': disk_format, 'acl': acl_plan(args, masters + [smoke_vmid])}


def private_write(path, text):
    """Create a new private file. Refuse symlinks and all existing files."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, 'O_NOFOLLOW'):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as stream:
        stream.write(text)
        stream.flush()
        os.fsync(stream.fileno())


def setup(args, remote=None):
    validate_options(args)
    state = args.state_dir.expanduser().resolve()
    config_path = state / 'config.json'
    token_path = state / 'proxmox-api.token'
    receipt_path = state / 'proxmox-setup-receipt.json'
    for path in (config_path, token_path, receipt_path):
        if path.exists() or path.is_symlink():
            raise SetupError('Setup output already exists at %s; existing configuration and credentials are never overwritten.' % path)
    remote = remote or SSH(args.ssh_target, jump=args.jump, port=args.ssh_port,
                           identity=args.identity, sudo=args.sudo)
    plan = inspect_cluster(args, remote)
    summary = {
        'dry_run': args.dry_run, 'node': args.node, 'pool': args.pool,
        'api_token_id': args.user + '!' + args.token_id,
        'config_path': str(config_path), 'token_file': str(token_path),
        'vmid_range': [min(plan['template_vmids']), max(plan['template_vmids'])],
        'template_vmids': plan['template_vmids'],
        'smoke_vmid': plan['smoke_vmid'],
        'permissions': [{'path': path, 'roles': roles.split(',')} for path, roles in plan['acl']],
    }
    if args.dry_run:
        return summary
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    state.chmod(0o700)
    lock = state / 'proxmox-setup.lock'
    try:
        private_write(lock, 'Setup in progress; credentials are never written to this lock.\n')
    except FileExistsError:
        raise SetupError('Another setup may be running; inspect the existing setup lock before retrying.') from None
    created = []
    try:
        remote.run(['pvesh', 'create', '/pools', '--poolid', args.pool, '--comment', 'Dedicated Moxpack image builds'])
        created.append('pool:' + args.pool)
        remote.run(['pveum', 'user', 'add', args.user, '--enable', '1', '--comment', 'Dedicated Moxpack API-only build user'])
        created.append('user:' + args.user)
        for path, roles in plan['acl']:
            remote.run(['pveum', 'acl', 'modify', path, '--users', args.user, '--roles', roles, '--propagate', '1'])
        token = remote.run(['pveum', 'user', 'token', 'add', args.user, args.token_id,
                            '--privsep', '1', '--comment', 'Moxpack scoped build token',
                            '--output-format', 'json'], expect_json=True)
        full_id = args.user + '!' + args.token_id
        value = token.get('value') if isinstance(token, dict) else None
        if not isinstance(token, dict) or token.get('full-tokenid') != full_id or not isinstance(value, str) or len(value) < 16 or re.search(r'\s', value):
            raise SetupError('Token creation returned an unexpected response; output was withheld. Inspect the newly created account before retrying.')
        created.append('token:' + full_id)
        private_write(token_path, value + '\n')
        # Both ACLs are needed: a privilege-separated token is the intersection
        # of its own permissions and its parent user's permissions.
        for path, roles in plan['acl']:
            remote.run(['pveum', 'acl', 'modify', path, '--tokens', full_id, '--roles', roles, '--propagate', '1'])
        config = copy.deepcopy(json.loads((ROOT / 'config.example.json').read_text(encoding='utf-8')))
        config.pop('token_env', None)
        config.update({
            'proxmox_api_url': args.api_url.rstrip('/'), 'proxmox_api_token_id': full_id,
            'token_file': str(token_path), 'proxmox_node': args.node, 'proxmox_pool': args.pool,
            'proxmox_storage_pool': args.storage, 'proxmox_iso_storage_pool': args.iso_storage,
            'proxmox_storage_format': plan['disk_format'], 'network_bridge': args.bridge,
            'proxmox_skip_tls_verify': args.insecure, 'vmid_base': plan['vmid_base'],
            'smoke_vmid': plan['smoke_vmid'],
        })
        private_write(config_path, json.dumps(config, indent=2) + '\n')
        private_write(receipt_path, json.dumps({'complete': True, 'created': created, **summary}, indent=2) + '\n')
        return summary
    except (SetupError, OSError, ValueError, TypeError):
        # Keep any already-saved token so the owner can revoke or inspect it.
        # Never delete remote resources automatically after a partial failure.
        if not receipt_path.exists():
            try:
                private_write(receipt_path, json.dumps({'complete': False, 'created': created, 'token_saved': token_path.exists()}, indent=2) + '\n')
            except OSError:
                pass
        raise SetupError('Setup did not complete. No existing resources were overwritten. Inspect %s and the dedicated account/pool before retrying; any saved token remains private.' % receipt_path) from None
    finally:
        lock.unlink(missing_ok=True)


def parser():
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument('--ssh-target', required=True, help='Existing root SSH access, e.g. root@pve.example.com')
    result.add_argument('--jump', help='Optional SSH jump host, or comma-separated jump chain')
    result.add_argument('--ssh-port', type=int, default=22)
    result.add_argument('--identity', type=Path, help='Optional SSH private key path')
    result.add_argument('--sudo', action='store_true', help='Use passwordless sudo for the remote Proxmox commands')
    result.add_argument('--api-url', required=True)
    result.add_argument('--node', required=True)
    result.add_argument('--storage', default='local-lvm', help='VM disk storage ID')
    result.add_argument('--iso-storage', default='local', help='ISO storage ID')
    result.add_argument('--bridge', default='vmbr0')
    result.add_argument('--pool', default='moxpack')
    result.add_argument('--user', default='moxpack-builder@pve')
    result.add_argument('--token-id', default='builder')
    result.add_argument('--vmid-base', type=int, help='Base for unused profile VM IDs; default searches from 10000 using the profile offsets')
    result.add_argument('--smoke-vmid', type=int, help='Dedicated unused clone-verification ID outside the template IDs; default is vmid-base + 6')
    result.add_argument('--disk-format', choices=('raw', 'qcow2'), help='Defaults to qcow2 for file storage and raw for block storage')
    result.add_argument('--state-dir', type=Path, default=ROOT / '.state')
    result.add_argument('--insecure', action='store_true', help='Opt in to skipping Proxmox HTTPS certificate verification in the generated config')
    result.add_argument('--dry-run', action='store_true', help='Read and validate the cluster, then show the plan without creating anything')
    return result


def main(argv=None):
    try:
        summary = setup(parser().parse_args(argv))
    except (SetupError, OSError) as error:
        print('Setup error: ' + str(error), file=sys.stderr)
        return 1
    print(json.dumps(summary, indent=2))
    if not summary['dry_run']:
        print('Created scoped access. Add installation-media hashes to the private config before building.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
