#!/usr/bin/env python3
"""Prove NT5 resealing through a fresh owned clone without changing its source."""
import argparse
import json
from pathlib import Path
import re
import secrets
import time

from build import api_request as request, load_config, private_json, reserved_vmids, STATE
from verify_clone import GuestAuditError, require_identity, transient_guest_agent_error, wait_task
from service_nt5 import (PROFILE, SHA256, boot_time, digest, guest_action, load_plan,
                         pause, read_guest_file, require, validate_audit,
                         validate_inventory_base, validate_runtime, validate_r2_receipt, validate_driver_receipt,
                         validate_r2_payload_receipt)


def source_evidence(run_dir, plan, template, node):
    run_dir = Path(run_dir)
    audit = json.loads((run_dir / 'audit.json').read_bytes())
    inventory_bytes = (run_dir / 'audit-inventory.json').read_bytes()
    wu_bytes = (run_dir / 'audit-windows-update.json').read_bytes()
    inventory, wu = json.loads(inventory_bytes), json.loads(wu_bytes)
    r2_payload_bytes = (run_dir / 'r2-payload.json').read_bytes()
    validate_r2_payload_receipt(json.loads(r2_payload_bytes), inventory, plan, digest(r2_payload_bytes))
    driver_bytes = (run_dir / 'driver-install.json').read_bytes()
    validate_driver_receipt(json.loads(driver_bytes), inventory, plan, digest(driver_bytes))
    r2_bytes = (run_dir / 'r2-install.json').read_bytes()
    validate_r2_receipt(json.loads(r2_bytes), inventory, plan, digest(r2_bytes))
    journal_bytes = (run_dir / 'service-nt5.json').read_bytes()
    journal = json.loads(journal_bytes)
    require(journal.get('schema_version') == 1 and journal.get('profile_id') == PROFILE and
            journal.get('passed') is True and journal.get('requires_fresh_clone_proof') is True and
            journal.get('vmid') == template and journal.get('node') == node and journal.get('plan') == plan,
            'NT5 source servicing provenance does not match this template')
    source_sid = journal.get('source_sid')
    checked = validate_audit(inventory, plan, source_sid, wu, digest(wu_bytes), digest(inventory_bytes))
    require({k: v for k, v in checked.items() if k != 'observed_at'} ==
            {k: v for k, v in audit.items() if k != 'observed_at'}, 'NT5 source audit differs from its measured evidence')
    before = json.loads((run_dir / 'audit-before-final-reboot.json').read_bytes())
    require(before.get('passed') is True and before.get('manifest_sha256') == plan['manifest_sha256'] and
            before.get('os', {}).get('machine_sid') == source_sid and
            boot_time(inventory['boot_time']) > boot_time(before.get('os', {}).get('boot_time')),
            'NT5 source lacks its audited normal reboot before sealing')
    shutdown = journal.get('shutdown', {})
    require(shutdown.get('status') == 'stopped' and shutdown.get('normal_sysprep_shutdown_observed') is True and
            shutdown.get('requires_fresh_clone_proof') is True, 'NT5 source lacks its observed Sysprep shutdown')
    audit_bytes = json.dumps(audit, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')
    audit_hash = digest(audit_bytes)
    require(journal.get('source_audit_sha256') == audit_hash, 'NT5 source audit byte binding changed')
    seals = [op for op in journal.get('operations', []) if op.get('action') == 'seal']
    require(len(seals) == 1 and seals[0].get('submitted') is True and seals[0].get('completed') is True,
            'NT5 source must have one completed seal submission')
    pointer = seals[0].get('result', {})
    require(isinstance(pointer.get('receipt_text'), str), 'NT5 seal lacks its pre-shutdown receipt')
    seal_bytes = pointer['receipt_text'].encode('ascii')
    require(pointer.get('receipt_sha256') == digest(seal_bytes), 'NT5 source seal receipt changed')
    seal = json.loads(seal_bytes)
    require(seal.get('schema_version') == 1 and seal.get('profile_id') == PROFILE and
            seal.get('action') == 'seal' and seal.get('stage') == 'seal-request' and
            seal.get('manifest_sha256') == plan['manifest_sha256'] and
            seal.get('source_sid') == source_sid and seal.get('source_boot') == inventory['boot_time'] and
            seal.get('boot_time') == inventory['boot_time'] and seal.get('source_audit_sha256') == audit_hash and
            seal.get('host_audit_passed') is True and seal.get('sysprep_completion_verified') is False and
            seal.get('requires_fresh_clone_proof') is True,
            'NT5 seal does not bind the audited source and pending clone proof')
    return {'audit': audit, 'audit_bytes': audit_bytes, 'audit_sha256': audit_hash,
            'inventory': inventory, 'inventory_bytes': inventory_bytes,
            'wu': wu, 'wu_bytes': wu_bytes, 'r2_bytes': r2_bytes, 'r2_payload_bytes': r2_payload_bytes,
            'driver_bytes': driver_bytes, 'seal': seal, 'seal_bytes': seal_bytes,
            'journal': journal, 'journal_sha256': digest(journal_bytes)}


def require_hardware(vm):
    # The unattended remaster contains licensed answers. Packer's unmount
    # setting is intent; both the actual master and clone must prove removal.
    for device, value in vm.items():
        if re.fullmatch(r'(?:ide|sata|scsi|virtio)\d+', device) and isinstance(value, str):
            volume = value.split(',', 1)[0]
            if volume == 'cdrom' or re.search(r'(?:^|,)media=cdrom(?:,|$)', value):
                require(volume == 'none', 'NT5 installation media remains attached: ' + device)
    require(vm.get('bios', 'seabios') == 'seabios' and vm.get('ostype') == 'w2k3' and
            re.fullmatch(r'pc(?:-i440fx-\d+\.\d+)?', vm.get('machine', 'pc')) is not None and
            not any(key.startswith('tpmstate') for key in vm), 'NT5 clone hardware is not BIOS/i440fx')
    require(isinstance(vm.get('ide0'), str) and 'media=cdrom' not in vm['ide0'] and ':' in vm['ide0'],
            'NT5 source lacks its IDE system disk')
    require(re.match(r'^(?:e1000|rtl8139)=[0-9A-Fa-f:]{17}(?:,|$)', vm.get('net0', '')) is not None,
            'NT5 source lacks its inbox emulated network device')


def require_master(vm):
    name, tags = vm.get('name'), set(vm.get('tags', '').split(';'))
    named = isinstance(name, str) and (name == 'moxpack-' + PROFILE or name.startswith('moxpack-' + PROFILE + '-'))
    tagged = {'moxpack', PROFILE}.issubset(tags)
    require(vm.get('template') and (named or tagged) and not vm.get('lock'),
            'Refusing to clone an unrecognized NT5 template')
    require(not (isinstance(name, str) and name.startswith('moxpack-') and not named),
            'NT5 template name contradicts its profile tags')
    require_hardware(vm)


def clone_ready(status, plan, source):
    require(status.get('schema_version') == 1 and status.get('profile_id') == PROFILE and
            status.get('action') == 'status' and status.get('manifest_sha256') == plan['manifest_sha256'],
            'NT5 clone readiness belongs to another build')
    require(boot_time(status.get('boot_time')) > boot_time(source['audit']['os']['boot_time']),
            'NT5 clone has not made a new boot')
    require(status.get('stage') in ('sealed', 'first-boot-complete'), 'NT5 clone did not start from a sealed source')
    for field in ('system_setup', 'mini_setup'):
        require(type(status.get(field)) is int and status[field] in (0, 1), 'NT5 setup readiness evidence is invalid')
    for field in ('first_boot_receipt_present', 'operation_lock_present'):
        require(type(status.get(field)) is bool, 'NT5 cleanup readiness evidence is absent')
    return (status['stage'] == 'first-boot-complete' and status['system_setup'] == status['mini_setup'] == 0 and
            status['first_boot_receipt_present'] and not status['operation_lock_present'])


def validate_clone(inventory, first_boot, plan, source):
    validate_inventory_base(inventory, plan)
    runtime = validate_runtime(inventory, plan)
    audit = source['audit']
    sid, original_sid = inventory['machine_sid'], audit['os']['machine_sid']
    require(sid != original_sid and boot_time(inventory['boot_time']) > boot_time(audit['os']['boot_time']),
            'NT5 clone did not regenerate its SID and boot identity')
    require(inventory.get('stage') == 'first-boot-complete' and
            inventory['patch_index'] == inventory['patch_count'], 'NT5 Mini-Setup or patch sequence is incomplete')
    require(inventory.get('kernel') == audit['os']['kernel'] and inventory.get('caption') == audit['os']['caption'] and
            runtime['installed_kbs'] == audit['installed_kbs'] and inventory.get('regional') == audit['regional'] and
            inventory.get('r2') == audit['r2'] and inventory.get('r2_payload') == audit['r2_payload'] and
            inventory.get('driver_setup') == audit['driver_setup'] and
            runtime['windows_installer'] == audit['windows_installer'] and
            runtime['internet_explorer'] == audit['internet_explorer'],
            'NT5 audited OS, installed updates, or regional settings changed after sealing')
    require(inventory.get('windows_update') == audit['windows_update'],
            'NT5 clone no longer preserves the source clean-scan receipt')
    cleanup = inventory.get('cleanup', {})
    require(cleanup.get('answer_files') == [] and cleanup.get('default_password_present') is False and
            cleanup.get('auto_admin_logon') == '0' and cleanup.get('resume_task_present') is False,
            'NT5 clone retains answer files, autologon credentials, or its startup task')
    require(first_boot.get('schema_version') == 1 and first_boot.get('profile_id') == PROFILE and
            first_boot.get('action') == 'resume' and first_boot.get('stage') == 'first-boot' and
            first_boot.get('passed') is True and first_boot.get('manifest_sha256') == plan['manifest_sha256'] and
            first_boot.get('machine_sid') == sid and first_boot.get('source_sid') == original_sid and
            first_boot.get('boot_time') == inventory['boot_time'] and first_boot.get('source_boot') == audit['os']['boot_time'] and
            first_boot.get('source_audit_sha256') == source['audit_sha256'] and
            first_boot.get('system_setup') == 0 and first_boot.get('mini_setup') == 0 and
            first_boot.get('cleanup') == cleanup,
            'NT5 first-boot evidence does not bind actual cleanup and resealing to the audited source')
    return runtime


def verify(config, template, output, timeout=2700, *, source_run=None, origin_node=None, origin_vmid=None):
    output = Path(output)
    require(not output.exists() and not output.is_symlink(), 'Preserve earlier clone receipts; choose a new output file')
    require(type(template) is int and 100 <= template <= 999999999 and type(timeout) is int and 60 <= timeout <= 7200,
            'Invalid NT5 clone verification bounds')
    node = config['proxmox_node']
    require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', node) is not None, 'Invalid Proxmox node')
    require((origin_node is None) == (origin_vmid is None),
            'Specify --origin-node and --origin-vmid together')
    if origin_node is None:
        origin_node, origin_vmid = node, template
    require(isinstance(origin_node, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', origin_node) is not None and
            type(origin_vmid) is int and 100 <= origin_vmid <= 999999999, 'Invalid NT5 origin identity')
    source_run = (Path(source_run).expanduser() if source_run is not None else output.parent).resolve()
    plan = load_plan(source_run / 'nt5/manifest.json', source_run / 'nt5/rendered/overlay/$OEM$/$1/Moxpack/bootstrap.ini')
    # A restore changes the Proxmox location, never the original build journal.
    # The clone must still contain the exact original audit/update/seal bytes.
    source = source_evidence(source_run, plan, origin_vmid, origin_node)
    _, vmid = reserved_vmids(config)
    require(vmid != template, 'Clone VMID must differ from the source template')
    base = '/nodes/' + node + '/qemu/'
    master = request(config, 'GET', base + str(template) + '/config')
    require_master(master)
    require(request(config, 'GET', base + str(template) + '/status/current').get('status') == 'stopped',
            'NT5 master must remain stopped')
    require(not any(int(vm['vmid']) == vmid for vm in request(config, 'GET', '/cluster/resources?type=vm')),
            'Reserved NT5 clone VMID is occupied; existing VMs are never reused')
    nonce = secrets.token_hex(16)
    name = 'moxpack-smoke-nt5-' + str(template) + '-' + nonce
    description = 'Moxpack disposable NT5 clone proof; source=' + str(template) + '; nonce=' + nonce
    prefix = base + str(vmid)
    evidence_dir = output.parent / ('clone-evidence-nt5-' + nonce)
    output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    evidence_dir.mkdir(mode=0o700)
    result = {'schema_version': 1, 'profile_id': PROFILE, 'passed': False, 'template_vmid': template,
              'clone_vmid': vmid, 'node': node, 'clone_name': name, 'clone_description': description,
              'source_audit_sha256': source['audit_sha256'], 'manifest_sha256': plan['manifest_sha256'],
              'origin': {'node': origin_node, 'vmid': origin_vmid, 'source_run': str(source_run),
                         'journal_sha256': source['journal_sha256']},
              'destination': {'node': node, 'vmid': template, 'identity': master},
              'evidence_directory': str(evidence_dir), 'sysprep_completion_verified': False}
    attempted, captured = False, None

    def owned():
        value = require_identity(config, prefix, name, description)
        if captured is not None:
            require(value == captured, 'Owned NT5 clone configuration changed; refusing to modify it')
        return value

    def save_file(name, content):
        path = evidence_dir / name
        path.write_bytes(content)
        path.chmod(0o600)
        return digest(content)

    try:
        attempted = True
        wait_task(config, node, request(config, 'POST', base + str(template) + '/clone',
                  {'newid': vmid, 'name': name, 'description': description, 'full': 0,
                   'pool': config.get('proxmox_pool') or 'moxpack'}))
        captured = owned()
        require_hardware(captured)
        wait_task(config, node, request(config, 'POST', prefix + '/status/start', {}))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            owned()
            status = guest_action(config, prefix, 'status', deadline, read_only=True)
            result['last_readiness'] = status
            if clone_ready(status, plan, source):
                break
            pause(deadline)
        else:
            raise TimeoutError('NT5 clone Mini-Setup or first-boot cleanup did not finish')
        owned()
        guest = guest_action(config, prefix, 'inventory', deadline, read_only=True)
        raw_inventory = read_guest_file(config, prefix, 'inventory.json')
        require(json.loads(raw_inventory) == guest, 'NT5 clone inventory changed while collecting evidence')
        for name_on_guest, expected in [('audit.json', source['audit_bytes']), ('windows-update.json', source['wu_bytes']),
                                        ('r2-payload.json', source['r2_payload_bytes']),
                                        ('r2-install.json', source['r2_bytes']), ('driver-install.json', source['driver_bytes']), ('seal-request.json', source['seal_bytes'])]:
            content = read_guest_file(config, prefix, name_on_guest)
            require(content == expected, 'NT5 cloned source evidence changed: ' + name_on_guest)
            save_file(name_on_guest, content)
        first_boot_bytes = read_guest_file(config, prefix, 'first-boot.json')
        first_boot = json.loads(first_boot_bytes)
        validate_clone(guest, first_boot, plan, source)
        result['inventory_sha256'] = save_file('inventory.json', raw_inventory)
        result['first_boot_sha256'] = save_file('first-boot.json', first_boot_bytes)
        result['guest'] = guest
        result['first_boot'] = first_boot
        require(request(config, 'GET', base + str(template) + '/config') == master and
                request(config, 'GET', base + str(template) + '/status/current').get('status') == 'stopped',
                'NT5 source template changed during disposable verification')
        result['source_unchanged'] = True
        result['sysprep_completion_verified'] = True
        result['passed'] = True
        return result
    except Exception as error:
        result['error'] = str(error)
        if isinstance(error, GuestAuditError):
            result['guest_execution_error'] = error.execution
        raise
    finally:
        cleanup_error = None
        if attempted:
            try:
                resources = request(config, 'GET', '/cluster/resources?type=vm')
                if any(int(vm['vmid']) == vmid for vm in resources):
                    owned()
                    status = request(config, 'GET', prefix + '/status/current').get('status')
                    require(status in ('running', 'stopped'), 'NT5 disposable clone power state is unknown')
                    if status == 'running':
                        owned()
                        wait_task(config, node, request(config, 'POST', prefix + '/status/stop', {}))
                    owned()
                    wait_task(config, node, request(config, 'DELETE', prefix + '?purge=1'))
                require(not any(int(vm['vmid']) == vmid for vm in request(config, 'GET', '/cluster/resources?type=vm')),
                        'NT5 disposable clone still exists after cleanup')
                result['clone_removed'] = True
            except Exception as error:
                cleanup_error = error
                result['cleanup_error'] = str(error)
        previously_passed = result['passed']
        if cleanup_error:
            result['passed'] = False
        private_json(output, result)
        if cleanup_error and previously_passed:
            raise RuntimeError('NT5 clone proof passed but owned-clone cleanup failed') from cleanup_error


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, default=STATE / 'config.json')
    parser.add_argument('--template', type=int, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--source-run', type=Path,
                        help='Original private build artifacts (defaults to the output directory)')
    parser.add_argument('--origin-node', help='Original build node recorded in the unchanged servicing journal')
    parser.add_argument('--origin-vmid', type=int, help='Original build VMID; requires --origin-node')
    args = parser.parse_args(argv)
    result = verify(load_config(args.config.expanduser().resolve()), args.template, args.output,
                    source_run=args.source_run, origin_node=args.origin_node, origin_vmid=args.origin_vmid)
    print(json.dumps({key: result[key] for key in ('passed', 'template_vmid', 'clone_removed')}))


if __name__ == '__main__':
    main()
