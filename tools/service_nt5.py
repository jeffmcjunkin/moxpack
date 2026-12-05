#!/usr/bin/env python3
"""Service a pristine NT5 build through fixed QGA actions; never replay mutations.

Template acceptance additionally requires a fresh clone to prove Sysprep and
unattended Mini-Setup completed. Keys and passwords are not inputs to this tool.
"""
import argparse
import base64
import configparser
import datetime as dt
import hashlib
import json
from pathlib import Path
import re
import time
import urllib.parse

from build import api_request as request, private_json
from verify_clone import GuestAuditError, transient_guest_agent_error

from build_nt5_driver import CERTIFICATES, HARDWARE_ID
from render_nt5 import R2_ARCHIVE, validate_cd2_archive, update_policy, PRE_WU_PACKAGES

PROFILE = 'server2003r2'
ROOT = r'C:\Moxpack'
ACTIONS = {'inventory', 'status', 'patch', 'windows-update', 'reboot', 'seal'}
SHA256 = re.compile(r'[0-9a-f]{64}')
SID = re.compile(r'S-1-5-21-\d+-\d+-\d+')
EXCLUSIONS = {'operating_system_upgrade_not_current_release_patch',
              'extended_security_update_entitlement',
              'release_month_after_ordinary_public_support'}
DEFAULT_SERVICING_SECONDS = 24 * 60 * 60
MSI_VERSIONS = {'KB942288-v4': '4.5.6001.22159', 'KB3072630': '4.5.6002.23731'}
IE8_ID = 'KB944036'
IE8_VERSION = '8.0.6001.18702'
IE8_VERSION_FIELDS = ('native_version', 'wow64_version',
                      'native_registry_version', 'wow64_registry_version')


def digest(content):
    return hashlib.sha256(content).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def version(value):
    require(isinstance(value, str) and re.fullmatch(r'\d+\.\d+\.\d+\.\d+', value),
            'Missing four-part NT5 file version')
    return tuple(int(part) for part in value.split('.'))


def boot_time(value):
    require(isinstance(value, str) and re.fullmatch(r'\d{14}\.\d{6}[+-]\d{3}', value),
            'Missing unambiguous WMI boot time')
    parsed = dt.datetime.strptime(value[:14], '%Y%m%d%H%M%S')
    return parsed.replace(microsecond=int(value[15:21]),
                          tzinfo=dt.timezone(dt.timedelta(minutes=int(value[21:]))))


def load_plan(manifest_path, bootstrap_path):
    manifest = json.loads(Path(manifest_path).read_text(encoding='utf-8-sig'))
    require(manifest.get('schema_version') == 1 and manifest.get('profile_id') == PROFILE,
            'Expected the Server 2003 R2 input manifest')
    require(manifest.get('architecture') == 'amd64' and
            manifest.get('edition') in ('Standard', 'Enterprise', 'Datacenter') and
            manifest.get('channel') in ('volume', 'retail', 'oem'), 'Unpinned NT5 edition/channel')
    require(manifest.get('patch_ceiling') == '2015-07-15', 'Unexpected NT5 public support ceiling')
    minimum = version(manifest.get('minimum_kernel_version'))
    require(minimum[:3] == (5, 2, 3790) and minimum >= (5, 2, 3790, 5583),
            'NT5 kernel floor must include the April 2015 public kernel update')
    patches = manifest.get('patches')
    require(isinstance(patches, list) and len(patches) > 1, 'An explicit bootstrap and public update plan is required')
    require(patches[0].get('id') == 'LegacyUpdate-1.14.1' and
            patches[0].get('kind') == 'legacy-update', 'LegacyUpdate must be the first pinned NT5 stage')
    ids = [item.get('id') for item in patches]
    require(len(set(ids)) == len(ids) and all(isinstance(kb, str) and (kb == 'KB942288-v4' or re.fullmatch(r'KB\d{6,8}', kb))
            for kb in ids[1:]), 'Invalid explicit NT5 patch identifiers')
    pre_wu, exceptions, pass_timeout = update_policy(manifest)
    required = manifest.get('required_kbs', [])
    require(isinstance(required, list) and all(isinstance(kb, str) and re.fullmatch(r'KB\d{6,8}', kb)
            for kb in required), 'Invalid NT5 required KB list')
    raw = Path(bootstrap_path).read_bytes()
    ini = configparser.ConfigParser(interpolation=None, strict=True)
    ini.read_string(raw.decode('ascii'))
    for key, expected in [('schema_version', '1'), ('profile_id', PROFILE), ('architecture', 'amd64'),
                          ('edition', manifest['edition']), ('channel', manifest['channel']),
                          ('patch_ceiling', '2015-07-15'), ('patch_count', str(len(patches))),
                          ('pre_wu_packages', ','.join(pre_wu)), ('pre_wu_patch_count', str(len(pre_wu))),
                          ('wu_pass_timeout_seconds', str(pass_timeout))]:
        require(ini.get('build', key) == expected, 'Bootstrap manifest differs from the input plan: ' + key)
    for index, patch in enumerate(patches):
        require(set(patch) == {'id', 'kind', 'path', 'reboot_after'}, 'Patch metadata cannot supply arbitrary commands')
        require(patch['kind'] in ('legacy-update', 'update-exe', 'msi', 'ie8') and type(patch['reboot_after']) is bool,
                'Unsupported patch installer or reboot policy')
        require((patch['kind'] == 'ie8') == (patch['id'] == IE8_ID) and
                (patch['kind'] != 'ie8' or patch['reboot_after'] is True),
                'Only the pinned IE8 component may use its dedicated installer and mandatory reboot')
        for key, expected in patch.items():
            expected = str(int(expected)) if type(expected) is bool else expected.replace('/', '\\') if key == 'path' else expected
            require(ini.get('patch' + str(index), key) == expected, 'Guest patch order differs from the host plan')
    require(ini.get('build', 'public_update_exceptions').split(',') == exceptions,
            'Guest public exceptions differ from the host plan')
    files = {}
    for index in range(ini.getint('build', 'file_count')):
        section = 'file' + str(index)
        path = ini.get(section, 'path').replace('\\', '/')
        require(path not in files, 'Duplicate NT5 bootstrap payload')
        files[path] = (ini.get(section, 'sha256'), ini.getint(section, 'bytes'))
    for row in manifest.get('files', []):
        require(files.get(row['destination']) == (row['sha256'], row['bytes']),
                'Guest payload hashes differ from the immutable input plan')
    cd2_rows = manifest.get('media', {}).get('cd2', {}).get('tree_files', [])
    r2_archive = validate_cd2_archive(Path(bootstrap_path).parent / R2_ARCHIVE, cd2_rows)
    require(files.get(R2_ARCHIVE) == (r2_archive['sha256'], r2_archive['bytes']) and
            ini.get('build', 'r2_archive_path') == R2_ARCHIVE.replace('/', '\\') and
            ini.get('build', 'r2_archive_sha256') == r2_archive['sha256'] and
            ini.getint('build', 'r2_archive_bytes') == r2_archive['bytes'] and
            ini.getint('build', 'r2_archive_members') == r2_archive['member_count'] and
            ini.getint('build', 'r2_archive_unpacked_bytes') == r2_archive['unpacked_bytes'],
            'CD2 archive binding differs from the original media')
    require({name[3:]: value for name, value in files.items() if name.startswith('R2/')} ==
            {row['path']: (row['sha256'], row['bytes']) for row in cd2_rows},
            'Extracted CD2 member pins differ from the complete original inventory')
    hash_tool = next((row for row in manifest.get('files', [])
                      if row.get('destination') == 'tools/7za.exe'), None)
    require(hash_tool is not None and
            ini.get('build', 'hash_tool_path') == r'tools\7za.exe' and
            ini.get('build', 'hash_tool_sha256') == hash_tool['sha256'] and
            ini.getint('build', 'hash_tool_bytes') == hash_tool['bytes'],
            'Native hashing tool differs from the immutable input plan')
    probe = next((row for row in manifest.get('files', [])
                  if row.get('destination') == 'tools/r2probe.exe'), None)
    require(probe is not None and ini.get('build', 'r2_probe_path') == r'tools\r2probe.exe' and
            ini.get('build', 'r2_probe_sha256') == probe['sha256'] and
            ini.getint('build', 'r2_probe_bytes') == probe['bytes'] and
            ini.getint('build', 'r2_build_number') == 3959,
            'Native R2 probe or expected R2 build differs from the immutable plan')
    driver_helper = next((row for row in manifest.get('files', [])
                          if row.get('destination') == 'tools/driverinstall.exe'), None)
    trust = [dict(name=name, **row) for name, row in CERTIFICATES.items()]
    trust_hash = digest(json.dumps(trust, sort_keys=True, separators=(',', ':')).encode())
    require(manifest.get('driver_trust') == trust, 'NT5 driver certificate identities or store roles differ')
    for name, row in CERTIFICATES.items():
        require(files.get('trust/' + name + '.cer') == (row['sha256'], row['bytes']),
                'NT5 driver trust input differs from its fixed certificate pin')
    require(driver_helper is not None and ini.get('build', 'driver_helper_path') == r'tools\driverinstall.exe' and
            ini.get('build', 'driver_helper_sha256') == driver_helper['sha256'] and
            ini.getint('build', 'driver_helper_bytes') == driver_helper['bytes'] and
            ini.get('build', 'driver_hardware_id') == HARDWARE_ID and
            ini.get('build', 'driver_trust_sha256') == trust_hash,
            'NT5 driver helper, hardware identity or trust binding differs')
    installers = [row for row in manifest.get('media', {}).get('cd2', {}).get('tree_files', [])
                  if row.get('path', '').casefold() == 'cmpnents/r2/setup2.exe']
    require(len(installers) == 1, 'Original R2 installer must have one pinned CD2 inventory entry')
    installer = installers[0]
    packaged = [value for name, value in files.items() if name.casefold() == 'r2/cmpnents/r2/setup2.exe']
    require(packaged == [(installer['sha256'], installer['bytes'])] and
            ini.get('build', 'r2_installer_sha256') == installer['sha256'],
            'R2 installer differs from the original CD2 inventory')
    for patch in patches:
        sources = [row for row in manifest.get('files', []) if row.get('destination') == patch['path']]
        require(len(sources) == 1 and files.get(patch['path']) == (sources[0]['sha256'], sources[0]['bytes']),
                'NT5 patch lacks an immutable payload hash')
    max_passes = ini.getint('build', 'wu_max_passes')
    require(1 <= max_passes <= 20, 'Unbounded NT5 Windows Update policy')
    driver = next((row for row in manifest.get('files', []) if row.get('destination') == 'drivers/vioserial/vioser.inf'), None)
    require(driver is not None, 'Missing pinned NT5 serial driver')
    driver_bytes = (Path(bootstrap_path).parent / driver['destination']).read_bytes()
    require(digest(driver_bytes) == driver.get('sha256'), 'NT5 serial INF changed after preparation')
    match = re.search(r'^DriverVer\s*=\s*[^,\r\n]+,\s*([0-9.]+)', driver_bytes.decode('utf-8-sig'), re.I | re.M)
    require(match is not None, 'Serial INF lacks its explicit version')
    require(ini.get('build', 'driver_version') == match.group(1), 'Guest serial driver version differs from original INF')
    driver_files = {}
    for name in ('vioser.inf', 'vioser.sys'):
        pinned = files.get('drivers/vioserial/' + name)
        source = [row for row in manifest.get('files', []) if row.get('destination') == 'drivers/vioserial/' + name]
        require(len(source) == 1 and pinned == (source[0]['sha256'], source[0]['bytes']) and
                SHA256.fullmatch(pinned[0]) is not None and pinned[1] > 0,
                'Missing immutable installed-driver file pin')
        driver_files[name] = {'sha256': pinned[0], 'bytes': pinned[1]}
    return {'profile_id': PROFILE, 'manifest_sha256': digest(raw),
            'input_manifest_sha256': digest(json.dumps(manifest, sort_keys=True, separators=(',', ':')).encode()),
            'minimum_kernel_version': manifest['minimum_kernel_version'], 'edition': manifest['edition'],
            'channel': manifest['channel'], 'patches': patches, 'pre_wu_packages': pre_wu,
            # IE8 is a component installer; actual native/WOW64 files and registry
            # versions prove installation without requiring a QFE entry.
            'required_kbs': sorted(set(required + [patch['id'] for patch in patches[1:]
                                      if not (patch['id'] == IE8_ID and patch['kind'] == 'ie8')])),
            'r2_build_number': 3959, 'r2_probe_sha256': probe['sha256'],
            'r2_archive': r2_archive,
            'r2_installer_sha256': installer['sha256'],
            'driver_helper_sha256': driver_helper['sha256'], 'driver_hardware_id': HARDWARE_ID,
            'driver_files': driver_files,
            'driver_trust_sha256': trust_hash, 'driver_certificates': [
                {key: row[key] for key in ('store', 'sha1', 'sha256')} for row in CERTIFICATES.values()],
            'public_update_exceptions': exceptions, 'driver_version': match.group(1),
            'wu_max_passes': max_passes, 'wu_pass_timeout_seconds': pass_timeout}


def identity(config, prefix, expected_name):
    vm = request(config, 'GET', prefix + '/config')
    require(vm.get('name') == expected_name and not vm.get('template') and not vm.get('lock'),
            'NT5 target is not the expected unlocked build VM')
    require(vm.get('description') == 'Packer ephemeral build VM', 'NT5 target lacks its build ownership marker')
    require(vm.get('bios', 'seabios') == 'seabios' and vm.get('ostype') == 'w2k3', 'NT5 target must use BIOS and w2k3')
    require(re.fullmatch(r'pc(?:-i440fx-\d+\.\d+)?', vm.get('machine', 'pc')) is not None,
            'NT5 target must use its i440fx machine')
    require(re.search(r'(?:^|,)uuid=[0-9a-fA-F-]{36}(?:,|$)', vm.get('smbios1', '')) is not None,
            'NT5 target lacks a unique SMBIOS identity')
    require(isinstance(vm.get('ide0'), str) and ':vm-' in vm['ide0'] and 'media=cdrom' not in vm['ide0'],
            'NT5 target lacks its owned IDE system disk')
    require(re.match(r'^(?:e1000|rtl8139)=[0-9A-Fa-f:]{17}(?:,|$)', vm.get('net0', '')) is not None,
            'NT5 target lacks its expected emulated network adapter')
    fields = ('name', 'description', 'smbios1', 'vmgenid', 'bios', 'machine', 'ostype',
              'ide0', 'ide1', 'ide2', 'ide3', 'net0', 'agent', 'serial0', 'boot')
    return {key: vm.get(key) for key in fields}


def pause(deadline, seconds=5):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError('NT5 servicing deadline exceeded')
    time.sleep(min(seconds, remaining))


def guest_result_unavailable(error):
    """Recognize QGA's missing exec metadata, not generic parameter failures."""
    status = getattr(error, 'code', None) or getattr(error.__cause__, 'code', None)
    if status is None:
        match = re.search(r'failed \((\d{3})\):', str(error))
        status = int(match.group(1)) if match else None
    if status not in (None, 500):
        return False
    # QEMU b665165 changed the same NULL guest_exec_info_find(pid) branch
    # from Invalid parameter 'pid' to PID ... does not exist.
    return re.search(r"\bagent error:\s*(?:invalid parameter 'pid'|pid \S+ does not exist)(?=$|[\r\n]|\\n|[\"}])",
                     str(error), re.I) is not None


def guest_action(config, prefix, action, deadline, *, read_only=False):
    require(action in ACTIONS and read_only == (action in ('inventory', 'status')), 'Unsupported NT5 guest action')
    pid = None
    while time.monotonic() < deadline:
        if pid is None:
            try:
                value = request(config, 'POST', prefix + '/agent/exec',
                                {'command': [r'C:\WINDOWS\System32\cscript.exe', '//B', '//NoLogo', ROOT + r'\Bootstrap.vbs', action]})
            except (RuntimeError, OSError) as error:
                if not read_only or not transient_guest_agent_error(error):
                    raise
                pause(deadline)
                continue
            pid = value.get('pid') if isinstance(value, dict) else None
            require(type(pid) is int and pid > 0, 'QGA execution outcome is ambiguous; do not replay it')
        if time.monotonic() >= deadline:
            break
        try:
            report = request(config, 'GET', prefix + '/agent/exec-status?pid=' + str(pid))
        except (RuntimeError, OSError) as error:
            # A completed guest-exec-status read consumes its result. A lost
            # result never proves success. Only a new status/inventory query
            # may replace it; a submitted mutation must never be restarted.
            unavailable = guest_result_unavailable(error)
            if unavailable and read_only:
                pid = None
                pause(deadline)
                continue
            missing_pid = re.search(r'\bpid\b.*(?:does not exist|not found)|\b(?:unknown|invalid)\s+pid\b',
                                    str(error), re.I)
            if unavailable or missing_pid:
                raise GuestAuditError('NT5 guest execution result is unavailable for QGA process ' + str(pid) +
                                      '; the action will not be replayed', {}) from error
            if not transient_guest_agent_error(error):
                raise
            pause(deadline)
            continue
        if time.monotonic() >= deadline:
            # The GET may already have reaped a completed process. Keep the
            # returned evidence, but never accept it outside the original bound.
            raise GuestAuditError('NT5 guest execution result arrived after its deadline; the action will not be replayed',
                                  report if isinstance(report, dict) else {})
        if report.get('exited'):
            if report.get('exitcode') != 0 or report.get('signal') or report.get('out-truncated') or report.get('err-truncated'):
                raise GuestAuditError('NT5 guest action failed or returned incomplete evidence', report)
            try:
                value = json.loads(report.get('out-data', '').lstrip('\ufeff'))
            except (ValueError, TypeError):
                raise GuestAuditError('NT5 guest action did not return JSON evidence', report) from None
            require(isinstance(value, dict), 'NT5 guest action must return an object')
            return value
        pause(deadline, 2)
    raise TimeoutError('NT5 guest action timed out; a mutation will not be replayed')


def read_guest_file(config, prefix, name):
    require(name in ('inventory.json', 'windows-update.json', 'audit.json', 'first-boot.json', 'r2-install.json', 'r2-payload.json', 'driver-install.json', 'private\\seal-approval.ini') or
            re.fullmatch(r'(?:patch-\d+|reboot-request|seal-request|audit-reboot)\.json', name),
            'Unsupported NT5 evidence filename')
    query = urllib.parse.urlencode({'file': ROOT + '\\' + name, 'decode': 0, 'count': 800000})
    value = request(config, 'GET', prefix + '/agent/file-read?' + query)
    require(isinstance(value, dict) and not value.get('truncated'), 'NT5 evidence file was truncated')
    content = base64.b64decode(value.get('content', ''), validate=True)
    require(0 < len(content) < 800000, 'NT5 evidence file is empty or exceeds its bound')
    return content


def validate_inventory_base(value, plan, source_sid=None):
    require(value.get('schema_version') == 1 and value.get('profile_id') == PROFILE and value.get('acceptance') is False,
            'NT5 inventory has the wrong schema or claims acceptance')
    require(value.get('manifest_sha256') == plan['manifest_sha256'], 'NT5 guest manifest changed')
    require(SID.fullmatch(value.get('machine_sid', '')) is not None, 'NT5 inventory lacks a machine SID')
    if source_sid is not None:
        require(value['machine_sid'] == source_sid, 'NT5 machine SID changed during servicing')
    boot_time(value.get('boot_time'))
    require(type(value.get('patch_index')) is int and type(value.get('patch_count')) is int and
            value['patch_count'] == len(plan['patches']) and 0 <= value['patch_index'] <= value['patch_count'],
            'NT5 patch progress differs from the immutable plan')
    return value


def validate_wu(receipt, inventory, plan, content_hash, *, require_clean=False):
    require(receipt.get('schema_version') == 1 and receipt.get('profile_id') == PROFILE and
            receipt.get('action') == 'windows-update' and receipt.get('manifest_sha256') == plan['manifest_sha256'],
            'Windows Update receipt belongs to a different NT5 operation')
    require(receipt.get('passed') is True and receipt.get('search_result') == 2 and
            type(receipt.get('pass')) is int and 1 <= receipt['pass'] <= plan['wu_max_passes'],
            'NT5 Windows Update did not completely succeed')
    policy = receipt.get('installer_policy')
    require(isinstance(policy, dict) and policy.get('force_quiet') is True and
            policy.get('allow_source_prompts') is False,
            'NT5 Windows Update lacks verified unattended installer settings')
    source = receipt.get('source', {})
    require(source.get('online') is True and source.get('server_selection') in (0, 1, 2, 3),
            'NT5 Windows Update lacks an online provider scan')
    server = urllib.parse.urlsplit(source.get('wu_server', ''))
    if server.netloc:
        require(server.scheme in ('http', 'https') and server.hostname == 'legacyupdate.net' and
                not server.username and not server.password, 'Unexpected NT5 update provider')
    else:
        require(source.get('server_selection') in (2, 3) and source.get('service_id', '').lower() in
                ('', '7971f918-a847-4430-9279-4a52d1efe18d', '9482f4b4-e343-43b6-b170-9a65bc822c77'),
                'NT5 update provider could not be established')
    offers, selected = receipt.get('offers'), receipt.get('selected')
    require(isinstance(offers, list) and len(offers) <= 1000 and isinstance(selected, list) and
            len(selected) == receipt.get('selected_count') and len(selected) == len(set(selected)),
            'Incomplete NT5 update classification evidence')
    included = []
    offer_ids = set()
    for offer in offers:
        require(isinstance(offer, dict) and isinstance(offer.get('update_id'), str) and
                type(offer.get('revision')) is int and isinstance(offer.get('kbs'), list) and
                type(offer.get('can_request_user_input')) is bool,
                'Malformed NT5 update offer')
        require(offer['update_id'] not in offer_ids, 'Duplicate NT5 update offers')
        offer_ids.add(offer['update_id'])
        decision = offer.get('decision')
        if decision == 'include':
            require(offer.get('is_hidden') is False, 'An applicable public NT5 update is hidden')
            reason, title = offer.get('reason'), offer.get('title', '')
            if reason == 'explicit_public_package':
                require(bool(set(offer['kbs']) & set(plan['public_update_exceptions'])),
                        'NT5 public exception is not a pinned exception')
            elif reason == 'independently_serviced_public_tool_or_definitions':
                require(re.search(r'Security Intelligence|Definition Update|Malicious Software Removal Tool', title, re.I),
                        'NT5 independently serviced update lacks matching evidence')
            elif reason == 'ordinary_public_release_month':
                month = re.match(r'^(20\d{2}-(?:0[1-9]|1[0-2]))\b', title)
                require(month is not None and month.group(1) <= '2015-07', 'NT5 update exceeds its public release ceiling')
            elif reason == 'published_before_end_of_public_support':
                date = offer.get('last_deployment_change_time', '')
                require(re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z', date) is not None and
                        dt.datetime.fromisoformat(date.replace('Z', '+00:00')) < dt.datetime(2015, 7, 15, tzinfo=dt.timezone.utc),
                        'NT5 update publication exceeds ordinary public support')
            else:
                raise ValueError('NT5 update lacks an allowed public inclusion reason')
            included.append(offer['update_id'])
        else:
            require(decision == 'exclude' and offer.get('reason') in EXCLUSIONS,
                    'An NT5 update still requires public-applicability review')
    exclusive = receipt.get('exclusive_update_id')
    if exclusive is not None:
        matches = [offer['update_id'] for offer in offers if offer.get('decision') == 'include' and
                   offer.get('installation_impact') == 2]
        require(matches and exclusive == matches[0] and selected == [exclusive],
                'NT5 exclusive update selection lacks matching package evidence')
    else:
        require(included == selected, 'NT5 update selection differs from the classified public offers')
    for phase in ('download', 'install'):
        results = receipt.get(phase + '_results')
        require(isinstance(results, list), 'NT5 update receipt lacks per-package results')
        if results:
            require(receipt.get(phase + '_result') == 2 and receipt.get(phase + '_hresult') == 0,
                    'NT5 aggregate update result failed')
            require(sorted(row.get('update_id') for row in results) == sorted(selected) and
                    all(row.get('result_code') == 2 and row.get('hresult') == 0 for row in results),
                    'An individual NT5 update failed')
    require(type(receipt.get('reboot_required')) is bool and type(receipt.get('complete')) is bool,
            'NT5 update result lacks explicit completion/reboot flags')
    if selected and not receipt['reboot_required']:
        require(len(receipt['download_results']) == len(selected) and len(receipt['install_results']) == len(selected),
                'Selected NT5 updates were not completely downloaded and installed')
    if require_clean:
        summary = inventory.get('windows_update', {})
        require(receipt.get('complete') is True and receipt.get('reboot_required') is False and included == [] and selected == [] and
                receipt.get('clean_scan_boot') == inventory['boot_time'] and
                summary.get('complete') is True and summary.get('pass') == receipt['pass'] and
                summary.get('clean_scan_boot') == inventory['boot_time'] and summary.get('receipt_sha256') == content_hash,
                'NT5 requires a clean public-update scan on the audited boot')


def validate_driver_setup(inventory, plan):
    driver = inventory.get('driver_setup', {})
    require(driver.get('helper_sha256') == plan['driver_helper_sha256'] and
            driver.get('trust_sha256') == plan['driver_trust_sha256'] and
            driver.get('setup_manifest_sha256') == plan['manifest_sha256'] and
            SHA256.fullmatch(driver.get('setup_receipt_sha256', '')) is not None and
            type(driver.get('setup_exit_code')) is int and driver['setup_exit_code'] == 0 and
            boot_time(driver.get('setup_boot_time')) < boot_time(inventory.get('r2', {}).get('setup_boot_time')) <
            boot_time(inventory['boot_time']),
            'NT5 signed driver setup lacks its pinned receipt and separate normal reboot before R2')
    return driver


def validate_r2_payload(inventory, plan):
    payload = inventory.get('r2_payload', {})
    archive = plan['r2_archive']
    require(payload.get('manifest_sha256') == plan['manifest_sha256'] and
            payload.get('archive_sha256') == archive['sha256'] and
            all(type(payload.get(field)) is int and payload[field] == archive[source]
                for field, source in [('archive_bytes', 'bytes'), ('member_count', 'member_count'), ('unpacked_bytes', 'unpacked_bytes')]) and
            SHA256.fullmatch(payload.get('extraction_receipt_sha256', '')) is not None and
            payload.get('extraction_boot_time') == inventory.get('driver_setup', {}).get('setup_boot_time'),
            'NT5 CD2 extraction lacks its original archive/manifest and initial-boot binding')
    return payload


def validate_r2_payload_receipt(receipt, inventory, plan, content_hash):
    payload = validate_r2_payload(inventory, plan)
    require(receipt.get('schema_version') == 1 and receipt.get('profile_id') == PROFILE and
            receipt.get('action') == 'bootstrap' and receipt.get('stage') == 'r2-payload' and receipt.get('passed') is True and
            receipt.get('manifest_sha256') == plan['manifest_sha256'] and receipt.get('boot_time') == payload['extraction_boot_time'] and
            content_hash == payload['extraction_receipt_sha256'] and
            all(receipt.get(field) == payload[field] and type(receipt.get(field)) is type(payload[field])
                for field in ('archive_sha256', 'archive_bytes', 'member_count', 'unpacked_bytes')),
            'NT5 original CD2 extraction receipt differs')


def validate_driver_receipt(receipt, inventory, plan, content_hash):
    driver = validate_driver_setup(inventory, plan)
    require(receipt.get('schema_version') == 1 and receipt.get('profile_id') == PROFILE and
            receipt.get('action') == 'bootstrap' and receipt.get('stage') == 'driver-install' and
            receipt.get('passed') is True and receipt.get('manifest_sha256') == plan['manifest_sha256'] and
            receipt.get('helper_sha256') == plan['driver_helper_sha256'] and
            type(receipt.get('exit_code')) is int and receipt['exit_code'] == 0 and
            receipt.get('boot_time') == driver['setup_boot_time'] and content_hash == driver['setup_receipt_sha256'],
            'NT5 original driver installer receipt differs')
    helper = receipt.get('helper', {})
    require(helper.get('schema_version') == 1 and helper.get('action') == 'driver-install' and
            helper.get('passed') is True and helper.get('stage') == 'complete' and
            type(helper.get('win32_error')) is int and helper['win32_error'] == 0 and
            type(helper.get('install_flags')) is int and helper['install_flags'] == 4 and
            helper.get('hardware_id') == plan['driver_hardware_id'] and
            helper.get('inf_path') == r'C:\Moxpack\drivers\vioserial\vioser.inf' and
            helper.get('authenticode_trusted') is True and
            type(helper.get('signature_result')) is int and helper['signature_result'] in (0, 0xE0000241) and
            type(helper.get('reboot_required')) is bool and
            helper.get('certificates') == plan['driver_certificates'],
            'NT5 driver helper did not prove exact trusted noninteractive installation')


def validate_driver_verification(inventory, plan):
    verification = inventory.get('driver_verification', {})
    require(verification.get('schema_version') == 1 and verification.get('profile_id') == PROFILE and
            verification.get('action') == 'driver-verify' and verification.get('passed') is True and
            type(verification.get('exit_code')) is int and verification['exit_code'] == 0 and
            verification.get('manifest_sha256') == plan['manifest_sha256'] and
            verification.get('helper_sha256') == plan['driver_helper_sha256'] and
            verification.get('trust_sha256') == plan['driver_trust_sha256'] and
            verification.get('boot_time') == inventory['boot_time'],
            'NT5 installed driver lacks fresh manifest-bound verification on the audited boot')
    helper = verification.get('helper', {})
    require(helper.get('schema_version') == 1 and helper.get('action') == 'driver-verify' and
            helper.get('passed') is True and helper.get('stage') == 'complete' and
            type(helper.get('win32_error')) is int and helper['win32_error'] == 0 and
            type(helper.get('install_flags')) is int and helper['install_flags'] == 0 and
            helper.get('read_only') is True and helper.get('store_writes') is False and
            helper.get('hardware_id') == plan['driver_hardware_id'] and
            helper.get('inf_path') == r'C:\Moxpack\drivers\vioserial\vioser.inf' and
            helper.get('installed_sys_path') == r'C:\WINDOWS\System32\drivers\vioser.sys' and
            helper.get('source_catalog_trusted') is True and helper.get('installed_sys_trusted') is True and
            helper.get('authenticode_trusted') is True and
            type(helper.get('signature_result')) is int and helper['signature_result'] in (0, 0xE0000241) and
            helper.get('reboot_required') is False and helper.get('certificates') == plan['driver_certificates'],
            'NT5 installed driver did not pass read-only native catalog verification')
    return verification


def validate_r2(inventory, plan):
    r2 = inventory.get('r2', {})
    require(type(r2.get('installed_marker')) is int and r2['installed_marker'] == 0 and
            r2.get('installed_marker_type') == 'REG_DWORD' and
            type(r2.get('build_number')) is int and r2['build_number'] == plan['r2_build_number'] and
            r2.get('build_number_type') == 'REG_DWORD', 'NT5 R2 completion registry evidence differs')
    require(type(r2.get('sm_serverr2')) is int and 0 < r2['sm_serverr2'] <= 2147483647 and
            r2.get('probe_sha256') == plan['r2_probe_sha256'], 'NT5 native metric does not prove R2')
    require(r2.get('setup_manifest_sha256') == plan['manifest_sha256'] and
            SHA256.fullmatch(r2.get('setup_receipt_sha256', '')) is not None and
            type(r2.get('setup_exit_code')) is int and r2['setup_exit_code'] in (0, 3010) and
            boot_time(r2.get('setup_boot_time')) < boot_time(inventory['boot_time']),
            'NT5 R2 installation lacks a successful manifest-bound receipt and later boot')
    return r2


def validate_r2_receipt(receipt, inventory, plan, content_hash):
    r2 = validate_r2(inventory, plan)
    require(receipt.get('schema_version') == 1 and receipt.get('profile_id') == PROFILE and
            receipt.get('action') == 'resume' and receipt.get('stage') == 'r2-install' and
            receipt.get('passed') is True and receipt.get('manifest_sha256') == plan['manifest_sha256'] and
            receipt.get('installer_sha256') == plan['r2_installer_sha256'] and
            type(receipt.get('exit_code')) is int and receipt['exit_code'] == r2['setup_exit_code'] and
            receipt.get('boot_time') == r2['setup_boot_time'] and
            content_hash == r2['setup_receipt_sha256'], 'NT5 original R2 installer receipt differs')


def validate_activation(activation, channel):
    """Accept only documented or corroborated NT5 non-evaluation sentinels."""
    require(isinstance(activation, dict) and type(activation.get('instances')) is int and
            activation['instances'] == 1 and type(activation.get('remaining_evaluation_period')) is int and
            type(activation.get('activation_required')) is int and
            activation['activation_required'] in (0, 1), 'NT5 non-evaluation media was not proved')
    evaluation = activation['remaining_evaluation_period']
    # Microsoft documents UINT_MAX. Original SP2 x64 LICWMI forwards the raw
    # GetExpirationInfo DWORDs and recognizes INT_MAX as no activation needed.
    # The untouched pinned VL media reports INT_MAX for both periods; admit
    # that exact combination only, without treating other large values as safe.
    documented = evaluation == 0xffffffff
    volume_sentinel = (channel == 'volume' and evaluation == 0x7fffffff and
                       activation['activation_required'] == 0 and
                       type(activation.get('remaining_grace_period')) is int and
                       activation['remaining_grace_period'] == 0x7fffffff)
    require(documented or volume_sentinel, 'NT5 non-evaluation media was not proved')
    return activation


def validate_windows_installer(inventory):
    value = inventory.get('windows_installer', {})
    require(isinstance(value, dict), 'NT5 Windows Installer version evidence is missing')
    native, wow64 = value.get('native_version'), value.get('wow64_version')
    require(version(native) == version(wow64) and version(native) >= version(MSI_VERSIONS['KB3072630']),
            'NT5 Windows Installer prerequisite binaries are incomplete or inconsistent')
    return value


def validate_internet_explorer(inventory, *, exact_baseline=False):
    value = inventory.get('internet_explorer')
    require(isinstance(value, dict) and set(value) == (set(IE8_VERSION_FIELDS) | {'setup_pending'}),
            'NT5 Internet Explorer native/WOW64 version evidence is incomplete')
    require(value['setup_pending'] is False,
            'NT5 Internet Explorer setup or reboot completion is still pending')
    baseline = version(IE8_VERSION)
    for field in IE8_VERSION_FIELDS:
        actual = version(value[field])
        require(actual == baseline if exact_baseline else actual[0] == 8 and actual >= baseline,
                'NT5 Internet Explorer prerequisite version differs: ' + field)
    return value


def validate_regional(inventory):
    """Require measured English/US/Pacific settings before servicing and sealing."""
    regional = inventory.get('regional')
    english = {'0409', '00000409', 'en-us'}
    require(isinstance(regional, dict) and type(regional.get('timezone_bias')) is int and
            regional['timezone_bias'] == 480 and regional.get('timezone_standard_name') == 'Pacific Standard Time' and
            all(isinstance(regional.get(key), str) and regional[key].lower() in english
                for key in ('system_locale', 'culture')) and
            isinstance(regional.get('keyboard_layouts'), list) and regional['keyboard_layouts'] and
            all(isinstance(layout, str) for layout in regional['keyboard_layouts']) and
            set(regional['keyboard_layouts']) == {'00000409'},
            'NT5 locale, keyboard or Pacific time zone differs')
    return regional


def validate_runtime(inventory, plan):
    """Validate actual runtime facts shared by the source and a fresh clone."""
    require(inventory.get('version') == '5.2.3790' and inventory.get('service_pack') == 2 and
            inventory.get('product_type') == 3 and inventory.get('architecture', '').lower() == 'amd64',
            'NT5 guest is not the required Server 2003 R2 x64 SP2 member server')
    driver_setup = validate_driver_setup(inventory, plan)
    r2_payload = validate_r2_payload(inventory, plan)
    driver_verification = validate_driver_verification(inventory, plan)
    r2 = validate_r2(inventory, plan)
    caption = inventory.get('caption', '')
    require(plan['edition'].lower() in caption.lower() and 'eval' not in caption.lower(), 'NT5 installed edition differs')
    kernel = inventory.get('kernel', {})
    require(version(kernel.get('file_version'))[:3] == (5, 2, 3790) and
            version(kernel.get('file_version')) >= version(plan['minimum_kernel_version']) and
            SHA256.fullmatch(kernel.get('sha256', '')) is not None, 'NT5 actual kernel is below its pinned floor')
    activation = validate_activation(inventory.get('activation'), plan['channel'])
    regional = validate_regional(inventory)
    pending = inventory.get('pending_reboot', {})
    for key in ('wua', 'pending_file_rename', 'update_exe_volatile', 'system_setup', 'mini_setup'):
        require(key in pending and type(pending[key]) in (int, bool) and pending[key] == 0,
                'NT5 has pending reboot/setup work: ' + key)
    qga = inventory.get('qga', {})
    require(qga.get('instances') == 1 and qga.get('state') == 'Running' and qga.get('start_mode') == 'Auto' and
            'qemu-ga.exe' in qga.get('path', '').lower(), 'NT5 QGA service is not persistent and running')
    drivers = inventory.get('signed_vioserial')
    require(isinstance(drivers, list) and drivers and all(type(row.get('is_signed')) is bool and
            row.get('driver_version') == plan['driver_version'] and
            isinstance(row.get('device_id'), str) and row['device_id'].upper().startswith(plan['driver_hardware_id'] + '\\') and
            type(row.get('config_manager_error_code')) is int and row['config_manager_error_code'] == 0 for row in drivers),
            'NT5 signed serial driver does not match the pinned version and healthy device')
    require(len({row['device_id'].upper() for row in drivers}) == len(drivers),
            'NT5 serial device evidence contains duplicate identities')
    for row in drivers:
        inf = row.get('inf_name')
        require(isinstance(inf, str) and re.fullmatch(r'oem[0-9]+\.inf', inf) is not None,
                'NT5 installed serial INF identity differs')
        for field, path, name in [('installed_inf', 'C:\\WINDOWS\\INF\\' + inf, 'vioser.inf'),
                                 ('installed_sys', r'C:\WINDOWS\System32\drivers\vioser.sys', 'vioser.sys')]:
            actual = row.get(field, {})
            expected = plan['driver_files'][name]
            require(actual.get('path') == path and actual.get('sha256') == expected['sha256'] and
                    type(actual.get('bytes')) is int and actual['bytes'] == expected['bytes'],
                    'NT5 installed serial driver bytes differ from the immutable source: ' + field)
    kbs = inventory.get('hotfix_ids')
    require(isinstance(kbs, list) and all(isinstance(kb, str) for kb in kbs) and
            set(plan['required_kbs']).issubset(kbs), 'NT5 explicit public KB requirements are not installed')
    return {'os': {'caption': caption, 'version': inventory['version'], 'architecture': 'amd64',
                   'edition': plan['edition'], 'channel': plan['channel'], 'service_pack': 2,
                   'machine_sid': inventory['machine_sid'], 'boot_time': inventory['boot_time'], 'kernel': kernel},
            'r2': r2, 'r2_payload': r2_payload, 'driver_setup': driver_setup, 'driver_verification': driver_verification,
            'activation': activation, 'regional': regional, 'pending_reboot': pending,
            'qga': qga, 'signed_vioserial': drivers, 'installed_kbs': sorted(set(kbs)),
            'windows_installer': validate_windows_installer(inventory),
            'internet_explorer': validate_internet_explorer(inventory),
            'required_kbs': plan['required_kbs'], 'public_update_exceptions': plan['public_update_exceptions']}


def validate_audit(inventory, plan, source_sid, wu_receipt, wu_hash, inventory_hash):
    validate_inventory_base(inventory, plan, source_sid)
    require(inventory.get('stage') == 'ready' and inventory['patch_index'] == inventory['patch_count'],
            'NT5 bootstrap or explicit patch stages are incomplete')
    runtime = validate_runtime(inventory, plan)
    cleanup = inventory.get('cleanup', {})
    require(cleanup.get('default_password_present') is False and cleanup.get('auto_admin_logon') == '0' and
            cleanup.get('resume_task_present') is True and isinstance(cleanup.get('answer_files'), list),
            'NT5 bootstrap credentials or first-boot cleanup are not ready for sealing')
    validate_wu(wu_receipt, inventory, plan, wu_hash, require_clean=True)
    return {'schema_version': 1, 'passed': True, 'profile_id': PROFILE,
            'observed_at': dt.datetime.now(dt.timezone.utc).isoformat(),
            'manifest_sha256': plan['manifest_sha256'], 'input_manifest_sha256': plan['input_manifest_sha256'],
            'inventory_sha256': inventory_hash, 'windows_update_receipt_sha256': wu_hash,
            **runtime, 'cleanup': cleanup,
            'windows_update': inventory['windows_update']}


class Session:
    """One immutable build attempt, with durable intent recorded before mutation."""

    def __init__(self, config, vmid, name, plan, output, *, timeout=DEFAULT_SERVICING_SECONDS):
        node = config['proxmox_node']
        require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', node) is not None and
                re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', name) is not None and
                type(vmid) is int and 100 <= vmid <= 999999999, 'Invalid NT5 target identity')
        require(type(timeout) is int and 60 <= timeout <= 172800, 'Unbounded NT5 servicing deadline')
        self.config, self.name, self.plan = config, name, plan
        self.prefix = '/nodes/' + node + '/qemu/' + str(vmid)
        self.captured = identity(config, self.prefix, name)
        self.output = Path(output)
        require(not self.output.is_symlink(), 'NT5 output must not be a symlink')
        self.output.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.journal_path = self.output / 'service-nt5.json'
        with self.journal_path.open('x', encoding='ascii') as stream:
            stream.write('{}\n')
        self.journal_path.chmod(0o600)
        self.journal = {'schema_version': 1, 'profile_id': PROFILE, 'passed': False,
                        'requires_fresh_clone_proof': True, 'vmid': vmid, 'node': node,
                        'identity': self.captured, 'plan': plan, 'operations': []}
        self.deadline = time.monotonic() + timeout
        self.source_sid = None
        self.last_inventory_bytes = None
        self.save()

    def save(self):
        private_json(self.journal_path, self.journal)

    def check_identity(self):
        require(identity(self.config, self.prefix, self.name) == self.captured,
                'NT5 VM identity changed; refusing further servicing')

    def read(self, name, *, deadline=None):
        deadline = min(deadline or self.deadline, self.deadline)
        while time.monotonic() < deadline:
            self.check_identity()
            try:
                return read_guest_file(self.config, self.prefix, name)
            except (RuntimeError, OSError) as error:
                if not transient_guest_agent_error(error):
                    raise
                pause(deadline)
        raise TimeoutError('NT5 evidence could not be read')

    def inventory(self, *, deadline=None):
        # Native catalog verification is bounded to 120 seconds in the guest;
        # leave time for independent hashes, WMI and receipt reads without
        # extending the original servicing deadline.
        deadline = min(deadline or self.deadline, self.deadline, time.monotonic() + 240)
        self.check_identity()
        value = guest_action(self.config, self.prefix, 'inventory', deadline, read_only=True)
        validate_inventory_base(value, self.plan, self.source_sid)
        content = self.read('inventory.json', deadline=deadline)
        require(json.loads(content) == value, 'NT5 inventory changed between execution and file evidence')
        for name, validator in [('r2-payload.json', validate_r2_payload_receipt), ('driver-install.json', validate_driver_receipt), ('r2-install.json', validate_r2_receipt)]:
            receipt_bytes = self.read(name, deadline=deadline)
            validator(json.loads(receipt_bytes), value, self.plan, digest(receipt_bytes))
            retained = self.output / name
            if retained.exists():
                require(retained.read_bytes() == receipt_bytes, 'NT5 original installer receipt changed during servicing: ' + name)
            else:
                retained.write_bytes(receipt_bytes)
                retained.chmod(0o600)
        self.last_inventory_bytes = content
        return value

    def ready(self, previous_boot=None, *, timeout=1800):
        deadline = min(self.deadline, time.monotonic() + timeout)
        while time.monotonic() < deadline:
            try:
                self.check_identity()
                status = guest_action(self.config, self.prefix, 'status',
                                      min(deadline, time.monotonic() + 120), read_only=True)
            except (RuntimeError, OSError, TimeoutError) as error:
                if not isinstance(error, TimeoutError) and not transient_guest_agent_error(error):
                    raise
                pause(deadline)
                continue
            require(status.get('schema_version') == 1 and status.get('profile_id') == PROFILE and
                    status.get('action') == 'status' and status.get('manifest_sha256') == self.plan['manifest_sha256'] and
                    type(status.get('operation_lock_present')) is bool,
                    'NT5 readiness lacks its immutable guest identity')
            boot_time(status.get('boot_time'))
            if (status.get('stage') == 'ready' and status['operation_lock_present'] is False and
                    status.get('system_setup') == 0 and status.get('mini_setup') == 0 and (previous_boot is None or
                    boot_time(status['boot_time']) > boot_time(previous_boot))):
                value = self.inventory(deadline=deadline)
                require(value.get('stage') == 'ready' and value.get('boot_time') == status['boot_time'],
                        'NT5 inventory changed after the ready observation')
                require(value.get('qga', {}).get('state') == 'Running',
                        'NT5 unattended bootstrap did not establish R2 and QGA')
                return value
            require(status.get('stage') in ('bootstrap', 'driver-installing', 'driver-reboot', 'bootstrap-reboot', 'r2-installing', 'r2-reboot', 'qga-installing',
                    'patch-reboot', 'windows-update-reboot', 'audit-reboot', 'ready'),
                    'NT5 guest is not in an expected unattended boot stage')
            pause(deadline)
        raise TimeoutError('NT5 guest did not become ready after a normal boot')

    def receipt(self, pointer, action, boot, *, depth=0):
        require(depth <= 1, 'NT5 receipt chain is recursive')
        path, expected = pointer.get('receipt_path'), pointer.get('receipt_sha256')
        require(isinstance(path, str) and path.startswith(ROOT + '\\') and
                SHA256.fullmatch(expected or '') is not None, 'NT5 action lacks a bound receipt')
        name = path[len(ROOT) + 1:]
        if action == 'seal' and depth == 0:
            require(name == 'seal-request.json' and isinstance(pointer.get('receipt_text'), str),
                    'NT5 sealing needs its receipt before QGA shuts down')
            content = pointer['receipt_text'].encode('ascii')
        else:
            content = self.read(name)
        require(digest(content) == expected, 'NT5 operation receipt SHA-256 differs')
        value = json.loads(content)
        require(value.get('schema_version') == 1 and value.get('profile_id') == PROFILE and
                value.get('manifest_sha256') == self.plan['manifest_sha256'] and
                value.get('action') == action and value.get('boot_time') == boot,
                'NT5 operation receipt identity differs')
        local = self.output / ('operation-%03d-' % len(self.journal['operations']) + name)
        require(local.parent == self.output, 'NT5 receipt filename is invalid')
        local.write_bytes(content)
        local.chmod(0o600)
        if name == 'reboot-request.json':
            require(value.get('passed') is True and value.get('reboot_required') is True and
                    isinstance(value.get('operation'), dict), 'NT5 reboot lacks its preceding operation receipt')
            return self.receipt(value['operation'], action, boot, depth=depth + 1)
        return value, content

    def mutate(self, action, before, *, timeout=7200):
        require(action in ACTIONS - {'inventory', 'status'}, 'Unsupported NT5 mutation')
        self.check_identity()
        op = {'action': action, 'boot_time': before['boot_time'], 'submitted': True, 'completed': False}
        self.journal['operations'].append(op)
        self.save()
        summary = guest_action(self.config, self.prefix, action,
                               min(self.deadline, time.monotonic() + timeout))
        require(summary.get('schema_version') == 1 and summary.get('profile_id') == PROFILE and
                summary.get('action') == action and summary.get('manifest_sha256') == self.plan['manifest_sha256'] and
                summary.get('boot_time') == before['boot_time'] and summary.get('passed') is True and
                type(summary.get('reboot_required')) is bool, 'NT5 action did not return complete identity-bound evidence')
        op['result'] = summary
        self.save()
        receipt, content = self.receipt(summary, action, before['boot_time'])
        op['completed'] = True
        self.save()
        return summary, receipt, content

    def patch(self, before):
        index = before['patch_index']
        require(index < len(self.plan['patches']), 'NT5 patch queue is already complete')
        summary, receipt, _ = self.mutate('patch', before)
        expected = self.plan['patches'][index]['id']
        require(receipt.get('passed') is True and receipt.get('kb') == expected and
                receipt.get('patch_index_before') == index and receipt.get('patch_index_after') == index + 1 and
                summary.get('patch_index') == index + 1, 'NT5 patch receipt has the wrong package or index')
        if receipt.get('skipped_installed') is True:
            require(expected in before.get('hotfix_ids', []) and receipt.get('evidence') == 'Win32_QuickFixEngineering',
                    'NT5 skipped package lacks prior installed evidence')
        else:
            require(receipt.get('exit_code') in (0, 3010), 'NT5 explicit package did not succeed')
        require(type(receipt.get('reboot_required')) is bool and
                receipt['reboot_required'] == summary['reboot_required'], 'NT5 patch reboot evidence differs')
        if expected == IE8_ID:
            require(self.plan['patches'][index]['kind'] == 'ie8' and
                    type(receipt.get('exit_code')) is int and receipt['exit_code'] in (0, 3010) and
                    receipt.get('skipped_installed') is not True and summary['reboot_required'] is True,
                    'NT5 IE8 component requires its dedicated installer and normal reboot')
        if index < len(self.plan['pre_wu_packages']):
            require(receipt.get('skipped_installed') is not True and summary['reboot_required'] is True,
                    'NT5 pre-WUA prerequisites require installation and a normal reboot')
        after = self.ready(before['boot_time'] if summary['reboot_required'] else None)
        require(after['patch_index'] == index + 1, 'NT5 patch progress changed unexpectedly')
        if expected in MSI_VERSIONS:
            require(expected in after.get('hotfix_ids', []) and after.get('windows_installer') ==
                    {'native_version': MSI_VERSIONS[expected], 'wow64_version': MSI_VERSIONS[expected]},
                    'NT5 prerequisite reboot did not establish its actual Windows Installer binaries')
        if expected == IE8_ID:
            require(boot_time(after['boot_time']) > boot_time(before['boot_time']),
                    'NT5 IE8 component requires a successful installer and observed normal reboot')
            validate_internet_explorer(after, exact_baseline=True)
        return after

    def converge(self, before):
        require(before['patch_index'] >= len(self.plan['pre_wu_packages']),
                'NT5 Windows Update cannot start before its pinned prerequisite prefix')
        validate_windows_installer(before)
        validate_internet_explorer(before)
        repeated = {}
        while before.get('windows_update', {}).get('pass', 0) < self.plan['wu_max_passes']:
            previous_pass = before.get('windows_update', {}).get('pass', 0)
            summary, receipt, content = self.mutate('windows-update', before,
                                                   timeout=self.plan['wu_pass_timeout_seconds'] + 60)
            validate_wu(receipt, before, self.plan, digest(content))
            require(receipt['pass'] == previous_pass + 1 and summary.get('pass') == receipt['pass'] and
                    summary['reboot_required'] == receipt['reboot_required'], 'NT5 update pass or reboot identity changed')
            selected = tuple(sorted(receipt['selected']))
            if selected:
                repeated[selected] = repeated.get(selected, 0) + 1
                require(repeated[selected] < 3, 'NT5 update offers repeated without convergence')
            after = self.ready(before['boot_time'] if summary['reboot_required'] else None)
            require(after['patch_index'] == before['patch_index'], 'Windows Update changed the explicit patch queue')
            if receipt['complete']:
                validate_wu(receipt, after, self.plan, digest(content), require_clean=True)
                return after
            before = after
        raise RuntimeError('NT5 Windows Update exceeded its bounded pass count')

    def audit(self, label):
        inventory = self.inventory()
        inventory_bytes = self.last_inventory_bytes
        wu_bytes = self.read('windows-update.json')
        report = validate_audit(inventory, self.plan, self.source_sid,
                                json.loads(wu_bytes), digest(wu_bytes), digest(inventory_bytes))
        for suffix, content in [('inventory.json', inventory_bytes), ('windows-update.json', wu_bytes)]:
            path = self.output / (label + '-' + suffix)
            path.write_bytes(content)
            path.chmod(0o600)
        private_json(self.output / (label + '.json'), report)
        return report, inventory

    def write_approval_file(self, name, content):
        require(name in ('audit.json', 'private\\seal-approval.ini') and isinstance(content, bytes) and
                0 < len(content) <= 60000, 'Unsupported NT5 approval write')
        text = content.decode('ascii')
        self.check_identity()
        op = {'action': 'write-' + name, 'sha256': digest(content), 'submitted': True, 'completed': False}
        self.journal['operations'].append(op)
        self.save()
        request(self.config, 'POST', self.prefix + '/agent/file-write',
                {'file': ROOT + '\\' + name, 'content': text, 'encode': 1})
        require(self.read(name) == content, 'NT5 approval file did not persist byte-for-byte')
        op['completed'] = True
        self.save()

    def wait_shutdown(self, *, timeout=1800):
        deadline = min(self.deadline, time.monotonic() + timeout)
        while time.monotonic() < deadline:
            self.check_identity()
            status = request(self.config, 'GET', self.prefix + '/status/current')
            if status.get('status') == 'stopped':
                return {'status': 'stopped', 'observed_at': dt.datetime.now(dt.timezone.utc).isoformat(),
                        'normal_sysprep_shutdown_observed': True, 'requires_fresh_clone_proof': True}
            require(status.get('status') == 'running', 'NT5 VM entered an unexpected power state')
            pause(deadline)
        raise TimeoutError('NT5 Sysprep did not shut down; the host will not force-stop it')

    def run(self):
        try:
            first = self.ready(timeout=5400)
            require(first['patch_index'] == 0 and first.get('windows_update', {}).get('pass') == 0,
                    'NT5 servicing requires a pristine unattended bootstrap; partial attempts cannot resume')
            validate_regional(first)
            self.source_sid = first['machine_sid']
            self.journal['source_sid'] = self.source_sid
            self.journal['bootstrap_boot'] = first['boot_time']
            self.save()
            print('NT5 unattended R2 bootstrap and QGA ready', flush=True)
            current = first
            while current['patch_index'] < len(self.plan['pre_wu_packages']):
                current = self.patch(current)
            current = self.converge(current)
            while current['patch_index'] < current['patch_count']:
                current = self.patch(current)
            self.converge(current)
            preboot, current = self.audit('audit-before-final-reboot')
            self.journal['audit_before_final_reboot'] = {'passed': preboot['passed'], 'boot_time': current['boot_time']}
            self.save()
            summary, receipt, _ = self.mutate('reboot', current, timeout=120)
            require(summary['reboot_required'] is True and receipt.get('passed') is True and
                    receipt.get('reboot_required') is True and receipt.get('stage') == 'audit-reboot',
                    'NT5 final audit reboot was not explicitly requested')
            after_boot = self.ready(current['boot_time'])
            self.converge(after_boot)
            final, current = self.audit('audit')
            require(boot_time(current['boot_time']) > boot_time(preboot['os']['boot_time']),
                    'NT5 final audit did not follow its mandatory normal reboot')
            audit_bytes = json.dumps(final, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')
            self.write_approval_file('audit.json', audit_bytes)
            approval = ('[audit]\r\npassed=true\r\nmanifest_sha256=' + self.plan['manifest_sha256'] +
                        '\r\ninventory_sha256=' + final['inventory_sha256'] +
                        '\r\naudit_sha256=' + digest(audit_bytes) + '\r\nmachine_sid=' + self.source_sid +
                        '\r\nboot_time=' + current['boot_time'] + '\r\n').encode('ascii')
            self.write_approval_file('private\\seal-approval.ini', approval)
            # Do not rewrite the inventory between its bound approval and Seal.
            # Sealing rechecks the entire pinned payload. Allow slower NT5
            # script hosts while retaining the session's overall deadline.
            summary, receipt, _ = self.mutate('seal', current, timeout=600)
            require(summary['reboot_required'] is False and receipt.get('stage') == 'seal-request' and
                    receipt.get('host_audit_passed') is True and receipt.get('source_sid') == self.source_sid and
                    receipt.get('source_audit_sha256') == digest(audit_bytes) and
                    receipt.get('sysprep_completion_verified') is False and receipt.get('requires_fresh_clone_proof') is True,
                    'NT5 sealing lacks its explicit audit and clone-proof boundary')
            self.journal['shutdown'] = self.wait_shutdown()
            self.journal['passed'] = True
            self.journal['source_audit_sha256'] = digest(audit_bytes)
            self.save()
            print('NT5 audited source shut down; fresh-clone verification remains required', flush=True)
            return self.journal
        except Exception as error:
            self.journal['error'] = str(error)
            if isinstance(error, GuestAuditError):
                self.journal['guest_execution'] = error.execution
            self.save()
            raise


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--api-url', required=True)
    parser.add_argument('--token-id', required=True)
    parser.add_argument('--node', required=True)
    parser.add_argument('--vm-id', required=True, type=int)
    parser.add_argument('--vm-name', required=True)
    parser.add_argument('--manifest', required=True, type=Path)
    parser.add_argument('--bootstrap-manifest', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--insecure', action='store_true')
    parser.add_argument('--timeout', type=int, default=DEFAULT_SERVICING_SECONDS)
    args = parser.parse_args(argv)
    plan = load_plan(args.manifest, args.bootstrap_manifest)
    config = {'proxmox_api_url': args.api_url, 'proxmox_api_token_id': args.token_id,
              'proxmox_node': args.node, 'proxmox_skip_tls_verify': args.insecure}
    result = Session(config, args.vm_id, args.vm_name, plan, args.output, timeout=args.timeout).run()
    print(json.dumps({'passed': result['passed'], 'vmid': args.vm_id, 'requires_fresh_clone_proof': True}))


if __name__ == '__main__':
    main()
