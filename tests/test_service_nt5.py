"""Fail closed at NT5 transport, immutable-plan, audit and sealing boundaries."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import service_nt5 as nt5

BOOT = '20261203180000.000000-480'
SID = 'S-1-5-21-111-222-333'
HASH = 'a' * 64
SETUP_BOOT = '20261203170000.000000-480'
DRIVER_BOOT = '20261203160000.000000-480'
TRUST = [dict(name=name, **row) for name, row in nt5.CERTIFICATES.items()]
TRUST_HASH = nt5.digest(json.dumps(TRUST, sort_keys=True, separators=(',', ':')).encode())
CERTIFICATES = [{key: row[key] for key in ('store', 'sha1', 'sha256')} for row in nt5.CERTIFICATES.values()]


def r2_receipt():
    return dict(schema_version=1, profile_id='server2003r2', action='resume', stage='r2-install',
                manifest_sha256=HASH, boot_time=SETUP_BOOT, passed=True, exit_code=0, installer_sha256='2'*64)


def r2_bytes():
    return json.dumps(r2_receipt(), sort_keys=True, separators=(',', ':')).encode()


def driver_receipt():
    return dict(schema_version=1, profile_id='server2003r2', action='bootstrap', stage='driver-install',
                manifest_sha256=HASH, boot_time=DRIVER_BOOT, passed=True, exit_code=0, helper_sha256='3'*64,
                helper=dict(schema_version=1, action='driver-install', passed=True, stage='complete', win32_error=0,
                            install_flags=4, hardware_id=nt5.HARDWARE_ID,
                            inf_path=r'C:\Moxpack\drivers\vioserial\vioser.inf', signature_result=0xE0000241,
                            authenticode_trusted=True, reboot_required=False, certificates=copy.deepcopy(CERTIFICATES)))


def driver_bytes():
    return json.dumps(driver_receipt(), sort_keys=True, separators=(',', ':')).encode()


def driver_verification(boot=BOOT):
    helper = copy.deepcopy(driver_receipt()['helper'])
    helper.update(action='driver-verify', install_flags=0, read_only=True, store_writes=False,
                  source_catalog_trusted=True, installed_sys_trusted=True,
                  installed_sys_path=r'C:\WINDOWS\System32\drivers\vioser.sys', reboot_required=False)
    return dict(schema_version=1, profile_id='server2003r2', action='driver-verify', passed=True,
                exit_code=0, boot_time=boot, manifest_sha256=HASH, helper_sha256='3'*64,
                trust_sha256=TRUST_HASH, helper=helper)


R2_ARCHIVE = dict(path='packages/r2-cd2.zip', sha256='6'*64, bytes=300,
                  member_count=1, unpacked_bytes=100, format='zip-stored')


def r2_payload_receipt():
    return dict(schema_version=1, profile_id='server2003r2', action='bootstrap', stage='r2-payload',
                passed=True, boot_time=DRIVER_BOOT, manifest_sha256=HASH, archive_sha256='6'*64,
                archive_bytes=300, member_count=1, unpacked_bytes=100)


def r2_payload_bytes():
    return json.dumps(r2_payload_receipt(), sort_keys=True, separators=(',', ':')).encode()


def fixture():
    plan = dict(profile_id='server2003r2', manifest_sha256=HASH, input_manifest_sha256='b'*64,
                minimum_kernel_version='5.2.3790.5583', edition='Enterprise', channel='retail',
                driver_version='52.73.104.12600', driver_helper_sha256='3'*64, driver_hardware_id=nt5.HARDWARE_ID,
                driver_files={'vioser.inf': {'sha256': '4'*64, 'bytes': 100},
                              'vioser.sys': {'sha256': '5'*64, 'bytes': 200}},
                r2_archive=copy.deepcopy(R2_ARCHIVE),
                driver_trust_sha256=TRUST_HASH, driver_certificates=copy.deepcopy(CERTIFICATES), r2_build_number=3959, r2_probe_sha256='1'*64,
                r2_installer_sha256='2'*64, wu_max_passes=20, wu_pass_timeout_seconds=28800,
                pre_wu_packages=list(nt5.PRE_WU_PACKAGES),
                patches=[dict(id=name, kind='ie8' if name == nt5.IE8_ID else
                              'legacy-update' if name.startswith('LegacyUpdate') else 'update-exe')
                         for name in (*nt5.PRE_WU_PACKAGES, 'KB4500331')],
                required_kbs=['KB942288-v4', 'KB3072630', 'KB4500331'], public_update_exceptions=['KB4500331'])
    wu = dict(schema_version=1, profile_id='server2003r2', action='windows-update', stage='windows-update-pass-2',
              manifest_sha256=HASH, boot_time=BOOT, passed=True, search_result=2, **{'pass': 2},
              installer_policy=dict(force_quiet=True, allow_source_prompts=False),
              source=dict(online=True, server_selection=0, service_id='', wu_server='http://legacyupdate.net/v6'),
              offers=[], selected=[], selected_count=0, download_results=[], install_results=[], history=[],
              complete=True, reboot_required=False, clean_scan_boot=BOOT)
    inventory = dict(schema_version=1, profile_id='server2003r2', acceptance=False, stage='ready',
                     manifest_sha256=HASH, machine_sid=SID, boot_time=BOOT,
                     patch_index=len(plan['patches']), patch_count=len(plan['patches']),
                     version='5.2.3790', service_pack=2, product_type=3, architecture='AMD64',
                     r2=dict(installed_marker=0, installed_marker_type='REG_DWORD', build_number=3959,
                             build_number_type='REG_DWORD', sm_serverr2=3959, probe_sha256='1'*64,
                             setup_receipt_sha256=nt5.digest(r2_bytes()), setup_boot_time=SETUP_BOOT,
                             setup_exit_code=0, setup_manifest_sha256=HASH),
                     driver_setup=dict(helper_sha256='3'*64, trust_sha256=TRUST_HASH,
                                       setup_receipt_sha256=nt5.digest(driver_bytes()), setup_boot_time=DRIVER_BOOT,
                                       setup_exit_code=0, setup_manifest_sha256=HASH),
                     driver_verification=driver_verification(),
                     r2_payload=dict(archive_sha256='6'*64, archive_bytes=300, member_count=1, unpacked_bytes=100,
                                     manifest_sha256=HASH, extraction_boot_time=DRIVER_BOOT,
                                     extraction_receipt_sha256=nt5.digest(r2_payload_bytes())),
                     caption='Microsoft Windows Server 2003 R2 Enterprise x64 Edition',
                     kernel=dict(file_version='5.2.3790.5583', sha256='c'*64),
                     activation=dict(instances=1, remaining_evaluation_period=4294967295, activation_required=0),
                     regional=dict(timezone_bias=480, timezone_standard_name='Pacific Standard Time',
                                   system_locale='0409', culture='00000409', keyboard_layouts=['00000409']),
                     pending_reboot=dict(wua=False, pending_file_rename=False, update_exe_volatile=0,
                                         system_setup=0, mini_setup=0),
                     qga=dict(instances=1, state='Running', start_mode='Auto', path='C:\\qemu-ga.exe'),
                     signed_vioserial=[dict(device_id=nt5.HARDWARE_ID+r'\3&123&0&50', is_signed=False,
                                            driver_version='52.73.104.12600', config_manager_error_code=0,
                                            inf_name='oem0.inf',
                                            installed_inf=dict(path=r'C:\WINDOWS\INF\oem0.inf', sha256='4'*64, bytes=100),
                                            installed_sys=dict(path=r'C:\WINDOWS\System32\drivers\vioser.sys', sha256='5'*64, bytes=200))],
                     hotfix_ids=['KB942288-v4', 'KB3072630', 'KB4500331'],
                     windows_installer=dict(native_version='4.5.6002.23731', wow64_version='4.5.6002.23731'),
                     internet_explorer=dict({field: nt5.IE8_VERSION for field in nt5.IE8_VERSION_FIELDS},
                                            setup_pending=False),
                     cleanup=dict(answer_files=['C:\\Moxpack\\private\\Sysprep.inf'], default_password_present=False,
                                  auto_admin_logon='0', resume_task_present=True),
                     windows_update=dict(complete=True, clean_scan_boot=BOOT, receipt_sha256='d'*64, **{'pass': 2}))
    return plan, inventory, wu


class ActivationTests(unittest.TestCase):
    def volume(self):
        return dict(instances=1, remaining_evaluation_period=0x7fffffff,
                    activation_required=0, remaining_grace_period=0x7fffffff)

    def test_documented_sentinel_preserves_raw_values_and_activation_state(self):
        for channel in ('retail', 'volume', 'oem'):
            for required in (0, 1):
                activation = dict(instances=1, remaining_evaluation_period=0xffffffff,
                                  activation_required=required)
                with self.subTest(channel=channel, required=required):
                    before = copy.deepcopy(activation)
                    self.assertIs(nt5.validate_activation(activation, channel), activation)
                    self.assertEqual(activation, before)

    def test_observed_volume_sentinel_preserves_raw_values(self):
        activation = self.volume()
        before = copy.deepcopy(activation)
        self.assertIs(nt5.validate_activation(activation, 'volume'), activation)
        self.assertEqual(activation, before)

    def test_volume_sentinel_requires_exact_channel_and_corroborating_values(self):
        for channel in ('retail', 'oem', '', None, 'Volume'):
            with self.subTest(channel=channel), self.assertRaisesRegex(ValueError, 'non-evaluation'):
                nt5.validate_activation(self.volume(), channel)
        cases = {
            'instances': (0, 2, True, False, 1.0, '1', None),
            'activation_required': (1, -1, False, True, 0.0, '0', None),
            'remaining_grace_period': (0, 180, 0x7ffffffe, 0x80000000, 0xffffffff,
                                       True, False, float(0x7fffffff), str(0x7fffffff), None),
            'remaining_evaluation_period': (0, 1, 180, 0x7ffffffe, 0x80000000, 0xfffffffe,
                                            0x100000000, -1, True, False,
                                            float(0x7fffffff), str(0x7fffffff), None),
        }
        for field, values in cases.items():
            for value in values:
                activation = self.volume()
                activation[field] = value
                with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, 'non-evaluation'):
                    nt5.validate_activation(activation, 'volume')
            activation = self.volume()
            del activation[field]
            with self.subTest(missing=field), self.assertRaisesRegex(ValueError, 'non-evaluation'):
                nt5.validate_activation(activation, 'volume')

    def test_documented_path_also_rejects_missing_or_noninteger_evidence(self):
        for field, values in {'instances': (True, 1.0, '1', None),
                              'activation_required': (False, True, 0.0, '0', None),
                              'remaining_evaluation_period': (float(0xffffffff), str(0xffffffff), None)}.items():
            for value in values:
                activation = dict(instances=1, remaining_evaluation_period=0xffffffff, activation_required=0)
                activation[field] = value
                with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, 'non-evaluation'):
                    nt5.validate_activation(activation, 'retail')
        for activation in (None, {}, [], 'missing'):
            with self.subTest(activation=activation), self.assertRaisesRegex(ValueError, 'non-evaluation'):
                nt5.validate_activation(activation, 'volume')


class RegionalTests(unittest.TestCase):
    def test_supported_english_representations_preserve_measured_values(self):
        _, inventory, _ = fixture()
        for locale in ('0409', '00000409', 'en-US'):
            inventory['regional'].update(system_locale=locale, culture=locale)
            before = copy.deepcopy(inventory)
            self.assertIs(nt5.validate_regional(inventory), inventory['regional'])
            self.assertEqual(inventory, before)

    def test_missing_malformed_or_wrong_regional_evidence_is_rejected(self):
        _, inventory, _ = fixture()
        expected = inventory['regional']
        cases = [None, {}, [], 'en-US']
        cases += [{k: v for k, v in expected.items() if k != missing} for missing in expected]
        for key, values in {
                'timezone_bias': (0, 480.0, '480', None, False),
                'timezone_standard_name': ('Mountain Standard Time', '', None),
                'system_locale': ('0407', 1033, None),
                'culture': ('0407', 1033, '', None),
                'keyboard_layouts': ([], ['00000407'], ['00000409', '00000407'], ['00000409', None], '00000409')}.items():
            cases += [dict(expected, **{key: value}) for value in values]
        for regional in cases:
            with self.subTest(regional=regional), self.assertRaisesRegex(ValueError, 'locale, keyboard'):
                nt5.validate_regional(dict(inventory, regional=regional))
        inventory.pop('regional')
        with self.assertRaisesRegex(ValueError, 'locale, keyboard'):
            nt5.validate_regional(inventory)


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.plan, self.inv, self.wu = fixture()

    def audit(self):
        return nt5.validate_audit(self.inv, self.plan, SID, self.wu, 'd'*64, 'e'*64)

    def test_complete_non_eval_current_boot_evidence_passes(self):
        audit = self.audit()
        self.assertTrue(audit['passed'])
        self.assertEqual(audit['os']['machine_sid'], SID)
        self.assertEqual(audit['required_kbs'], self.plan['required_kbs'])

    def test_final_audit_rejects_missing_null_or_wrong_culture(self):
        expected = self.inv['regional']
        cases = [{k: v for k, v in expected.items() if k != 'culture'},
                 dict(expected, culture=None), dict(expected, culture='0407')]
        for regional in cases:
            self.inv['regional'] = regional
            with self.subTest(regional=regional), self.assertRaisesRegex(ValueError, 'locale, keyboard'):
                self.audit()

    def test_final_audit_requires_native_and_wow64_public_msi_security_baseline(self):
        self.assertEqual(self.audit()['windows_installer'], self.inv['windows_installer'])
        for value in [None, {}, {'native_version':'4.5.6002.23731'},
                      dict(native_version='3.1.4000.3959', wow64_version='3.1.4000.3959'),
                      dict(native_version='4.5.6001.22159', wow64_version='4.5.6001.22159'),
                      dict(native_version='4.5.6002.23731', wow64_version='4.5.6001.22159')]:
            self.inv['windows_installer'] = value
            with self.subTest(value=value), self.assertRaises(ValueError): self.audit()

    def test_final_audit_requires_actual_ie8_files_and_both_registry_views(self):
        expected = dict(self.inv['internet_explorer'], native_version='8.0.6001.23588',
                        wow64_version='8.0.6001.23588')
        self.inv['internet_explorer'] = expected
        self.assertEqual(self.audit()['internet_explorer'], expected)
        for field in nt5.IE8_VERSION_FIELDS:
            for value in [None, True, 8, '8.0', '8.0.6001.18701', '7.0.6001.99999', '9.0.6001.18702']:
                self.inv['internet_explorer'] = dict(expected, **{field: value})
                with self.subTest(field=field, value=value), self.assertRaises(ValueError): self.audit()
            self.inv['internet_explorer'] = {k: v for k, v in expected.items() if k != field}
            with self.subTest(missing=field), self.assertRaises(ValueError): self.audit()
        for value in [None, {}, []]:
            self.inv['internet_explorer'] = value
            with self.subTest(section=value), self.assertRaises(ValueError): self.audit()
        for value in [True, 0, 1, None, 'false']:
            self.inv['internet_explorer'] = dict(expected, setup_pending=value)
            with self.subTest(setup_pending=value), self.assertRaises(ValueError): self.audit()
        self.inv['internet_explorer'] = {k: v for k, v in expected.items() if k != 'setup_pending'}
        with self.assertRaises(ValueError): self.audit()

    def test_volume_sentinel_passes_full_source_audit_without_changing_raw_evidence(self):
        self.plan['channel'] = 'volume'
        self.inv['activation'] = ActivationTests().volume()
        before = copy.deepcopy(self.inv['activation'])
        audit = self.audit()
        self.assertTrue(audit['passed'])
        self.assertEqual(audit['activation'], before)
        self.assertEqual(self.inv['activation'], before)
        self.inv['kernel']['file_version'] = '5.2.3790.3959'
        with self.assertRaisesRegex(ValueError, 'kernel'):
            self.audit()

    def test_driver_install_requires_exact_trust_noninteractive_success_and_separate_boot(self):
        nt5.validate_driver_receipt(driver_receipt(), self.inv, self.plan, nt5.digest(driver_bytes()))
        for field, value in [('helper_sha256', 'f'*64), ('trust_sha256', 'f'*64),
                             ('setup_exit_code', 1), ('setup_exit_code', False),
                             ('setup_manifest_sha256', 'f'*64), ('setup_receipt_sha256', ''),
                             ('setup_boot_time', SETUP_BOOT), ('setup_boot_time', BOOT)]:
            changed = copy.deepcopy(self.inv)
            changed['driver_setup'][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                nt5.validate_driver_receipt(driver_receipt(), changed, self.plan, nt5.digest(driver_bytes()))
        for field, value in [('passed', False), ('stage', 'verify-inf'), ('win32_error', 5),
                             ('install_flags', 5), ('hardware_id', r'PCI\VEN_1AF4'),
                             ('inf_path', r'C:\other.inf'), ('signature_result', 0xE0000242),
                             ('authenticode_trusted', False), ('reboot_required', 1),
                             ('certificates', CERTIFICATES[:2]),
                             ('certificates', [dict(CERTIFICATES[2], store='ROOT')])]:
            receipt = driver_receipt()
            receipt['helper'][field] = value
            with self.subTest(helper=field), self.assertRaisesRegex(ValueError, 'trusted noninteractive'):
                nt5.validate_driver_receipt(receipt, self.inv, self.plan, nt5.digest(driver_bytes()))
        with self.assertRaisesRegex(ValueError, 'installer receipt'):
            nt5.validate_driver_receipt(driver_receipt(), self.inv, self.plan, 'f'*64)

    def test_original_cd2_extraction_receipt_is_bound_to_original_archive_and_first_boot(self):
        nt5.validate_r2_payload_receipt(r2_payload_receipt(),self.inv,self.plan,nt5.digest(r2_payload_bytes()))
        for key,value in [('archive_sha256','f'*64),('archive_bytes',301),('member_count',2),
                          ('unpacked_bytes',0),('manifest_sha256','f'*64),('extraction_boot_time',BOOT)]:
            changed=copy.deepcopy(self.inv);changed['r2_payload'][key]=value
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,'CD2 extraction'):
                nt5.validate_runtime(changed,self.plan)
        receipt=r2_payload_receipt();receipt['passed']=False
        with self.assertRaisesRegex(ValueError,'original CD2 extraction'):
            nt5.validate_r2_payload_receipt(receipt,self.inv,self.plan,nt5.digest(r2_payload_bytes()))

    def test_installed_serial_requires_exact_device_and_healthy_configuration_manager_state(self):
        for field, value in [('device_id', r'PCI\VEN_1AF4&DEV_1001\other'),
                             ('config_manager_error_code', 28), ('config_manager_error_code', None),
                             ('config_manager_error_code', False), ('is_signed', None), ('is_signed', 0),
                             ('driver_version', '1.0.0.0')]:
            changed = copy.deepcopy(self.inv)
            changed['signed_vioserial'][0][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'signed serial'):
                nt5.validate_runtime(changed, self.plan)

    def test_actual_false_wmi_flag_requires_independent_native_trust_and_pinned_bytes(self):
        runtime = nt5.validate_runtime(self.inv, self.plan)
        self.assertIs(runtime['signed_vioserial'][0]['is_signed'], False)
        self.assertTrue(runtime['driver_verification']['helper']['installed_sys_trusted'])
        for field, value in [('manifest_sha256', 'f'*64), ('helper_sha256', 'f'*64),
                             ('trust_sha256', 'f'*64), ('boot_time', SETUP_BOOT),
                             ('action', 'driver-install'), ('exit_code', 1), ('exit_code', False)]:
            changed = copy.deepcopy(self.inv)
            changed['driver_verification'][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'fresh manifest-bound'):
                nt5.validate_runtime(changed, self.plan)
        for field, value in [('action', 'driver-install'), ('read_only', False), ('store_writes', True),
                             ('install_flags', 4), ('source_catalog_trusted', False), ('installed_sys_trusted', False),
                             ('installed_sys_path', r'C:\other.sys'), ('authenticode_trusted', False),
                             ('signature_result', 0xE0000242), ('win32_error', 5), ('reboot_required', True),
                             ('certificates', CERTIFICATES[:2])]:
            changed = copy.deepcopy(self.inv)
            changed['driver_verification']['helper'][field] = value
            with self.subTest(helper=field), self.assertRaisesRegex(ValueError, 'read-only native'):
                nt5.validate_runtime(changed, self.plan)

    def test_installed_driver_file_hash_size_and_fixed_paths_are_mandatory(self):
        for field in ('installed_inf', 'installed_sys'):
            for key, value in [('sha256', 'f'*64), ('bytes', 0), ('bytes', True), ('path', r'C:\elsewhere')]:
                changed = copy.deepcopy(self.inv)
                changed['signed_vioserial'][0][field][key] = value
                with self.subTest(field=field, key=key), self.assertRaisesRegex(ValueError, 'immutable source'):
                    nt5.validate_runtime(changed, self.plan)
        changed = copy.deepcopy(self.inv)
        changed['signed_vioserial'][0]['inf_name'] = r'..\vioser.inf'
        with self.assertRaisesRegex(ValueError, 'INF identity'):
            nt5.validate_runtime(changed, self.plan)

    def test_r2_zero_marker_requires_type_native_metric_and_bound_reboot(self):
        nt5.validate_r2_receipt(r2_receipt(), self.inv, self.plan, nt5.digest(r2_bytes()))
        for key, value in [('installed_marker', None), ('installed_marker', False), ('installed_marker', 1),
                           ('installed_marker_type', 'REG_SZ'), ('build_number', 3790),
                           ('build_number_type', 'REG_SZ'), ('sm_serverr2', 0), ('sm_serverr2', True),
                           ('sm_serverr2', -1), ('probe_sha256', 'f'*64), ('setup_exit_code', 1),
                           ('setup_exit_code', False), ('setup_manifest_sha256', 'f'*64),
                           ('setup_receipt_sha256', ''), ('setup_boot_time', BOOT),
                           ('setup_boot_time', '20261204180000.000000-480')]:
            with self.subTest(field=key, value=value):
                changed = copy.deepcopy(self.inv)
                changed['r2'][key] = value
                with self.assertRaises(ValueError):
                    nt5.validate_runtime(changed, self.plan)

    def test_r2_receipt_must_prove_actual_success_for_this_installer_and_boot(self):
        for key, value in [('schema_version', 2), ('action', 'inventory'), ('stage', 'ready'),
                           ('passed', False), ('exit_code', 3010), ('exit_code', True),
                           ('installer_sha256', 'f'*64), ('manifest_sha256', 'f'*64),
                           ('boot_time', BOOT), ('profile_id', 'server2022')]:
            with self.subTest(field=key):
                receipt = r2_receipt()
                receipt[key] = value
                with self.assertRaisesRegex(ValueError, 'installer receipt'):
                    nt5.validate_r2_receipt(receipt, self.inv, self.plan, nt5.digest(r2_bytes()))
        with self.assertRaisesRegex(ValueError, 'installer receipt'):
            nt5.validate_r2_receipt(r2_receipt(), self.inv, self.plan, 'f'*64)
        receipt = r2_receipt()
        receipt['exit_code'] = 3010
        changed = copy.deepcopy(self.inv)
        changed['r2']['setup_exit_code'] = 3010
        content = json.dumps(receipt).encode()
        changed['r2']['setup_receipt_sha256'] = nt5.digest(content)
        nt5.validate_r2_receipt(receipt, changed, self.plan, nt5.digest(content))

    def test_material_audit_failures_cannot_be_downgraded(self):
        failures = [('acceptance', True), ('stage', 'patch-installing'), ('manifest_sha256', 'f'*64),
                    ('machine_sid', SID+'-1'), ('boot_time', 'unknown'), ('patch_index', 1),
                    ('version', '5.2.3800'), ('service_pack', 1), ('product_type', 2),
                    ('architecture', 'x86'), ('r2', {}), ('caption', 'Standard'), ('hotfix_ids', [])]
        for key, value in failures:
            with self.subTest(key=key):
                old = self.inv[key]; self.inv[key] = value
                with self.assertRaises(ValueError): self.audit()
                self.inv[key] = old

    def test_runtime_evidence_must_be_complete_and_exact(self):
        cases = [('kernel', 'file_version', '5.2.3790.5582'), ('kernel', 'sha256', ''),
                 ('activation', 'instances', 0), ('activation', 'remaining_evaluation_period', 180),
                 ('regional', 'timezone_bias', 0), ('regional', 'culture', '0407'),
                 ('regional', 'keyboard_layouts', ['00000409', '00000407']), ('qga', 'state', 'Stopped'),
                 ('qga', 'start_mode', 'Manual'), ('cleanup', 'default_password_present', True),
                 ('cleanup', 'auto_admin_logon', '1'), ('cleanup', 'resume_task_present', False),
                 ('windows_update', 'clean_scan_boot', '20261202180000.000000-480'),
                 ('windows_update', 'receipt_sha256', 'f'*64)]
        cases += [('pending_reboot', key, 1) for key in self.inv['pending_reboot']]
        for section, key, value in cases:
            with self.subTest(section=section, key=key):
                old = self.inv[section][key]; self.inv[section][key] = value
                with self.assertRaises(ValueError): self.audit()
                self.inv[section][key] = old
        self.inv['signed_vioserial'][0]['is_signed'] = None
        with self.assertRaises(ValueError): self.audit()

    def test_unknown_review_hidden_and_failed_updates_block(self):
        offer = dict(update_id='id', revision=1, title='2015-06 Security Update', kbs=['KB1234567'],
                     last_deployment_change_time='2015-06-09T00:00:00Z', decision='include',
                     reason='ordinary_public_release_month', is_hidden=False, can_request_user_input=True)
        self.wu.update(offers=[offer], selected=['id'], selected_count=1, complete=False,
                       download_results=[dict(update_id='id', result_code=2, hresult=0)], download_result=2,
                       download_hresult=0, install_results=[dict(update_id='id', result_code=2, hresult=0)],
                       install_result=2, install_hresult=0)
        nt5.validate_wu(self.wu, self.inv, self.plan, 'd'*64)
        for key, value in [('decision', 'review'), ('is_hidden', True), ('reason', 'unknown'),
                           ('title', '2016-06 Security Update'), ('can_request_user_input', None),
                           ('can_request_user_input', 1), ('can_request_user_input', 'true')]:
            old = offer[key]; offer[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                nt5.validate_wu(self.wu, self.inv, self.plan, 'd'*64)
            offer[key] = old
        self.wu['install_results'][0]['result_code'] = 3
        with self.assertRaises(ValueError): nt5.validate_wu(self.wu, self.inv, self.plan, 'd'*64)
        self.wu['install_results'][0]['result_code'] = 2
        self.wu['install_results'][0]['hresult'] = -2145116156  # WU_E_UH_DOESNOTSUPPORTACTION
        with self.assertRaises(ValueError): nt5.validate_wu(self.wu, self.inv, self.plan, 'd'*64)

    def test_unattended_installer_policy_requires_exact_boolean_readbacks(self):
        original = self.wu['installer_policy']
        for policy in [None, {}, dict(force_quiet=False, allow_source_prompts=False),
                       dict(force_quiet=True, allow_source_prompts=True),
                       dict(force_quiet=1, allow_source_prompts=False),
                       dict(force_quiet=True, allow_source_prompts=0),
                       dict(force_quiet='true', allow_source_prompts='false')]:
            self.wu['installer_policy'] = policy
            with self.subTest(policy=policy), self.assertRaisesRegex(ValueError, 'unattended installer'):
                self.audit()
        del self.wu['installer_policy']
        with self.assertRaisesRegex(ValueError, 'unattended installer'):
            self.audit()
        self.wu['installer_policy'] = original
        self.assertTrue(self.audit()['passed'])

    def test_untrusted_update_provider_is_rejected(self):
        for server in ['http://example.com', 'http://legacyupdate.net.example.com', 'http://user@legacyupdate.net']:
            self.wu['source']['wu_server'] = server
            with self.subTest(server=server), self.assertRaises(ValueError): self.audit()

    def test_exclusive_selection_requires_explicit_matching_evidence(self):
        offers = [dict(update_id=value, revision=1, title='2015-06 Security Update', kbs=[],
                       decision='include', reason='ordinary_public_release_month', is_hidden=False,
                       can_request_user_input=False,
                       installation_impact=impact) for value, impact in [('ordinary', 0), ('exclusive', 2)]]
        self.wu.update(offers=offers, selected=['exclusive'], selected_count=1,
                       exclusive_update_id='exclusive', complete=False, reboot_required=True,
                       download_result=2, download_hresult=0,
                       download_results=[dict(update_id='exclusive', result_code=2, hresult=0)])
        nt5.validate_wu(self.wu, self.inv, self.plan, 'd'*64)
        for exclusive in [None, 'ordinary', 'missing']:
            self.wu['exclusive_update_id'] = exclusive
            with self.subTest(exclusive=exclusive), self.assertRaises(ValueError):
                nt5.validate_wu(self.wu, self.inv, self.plan, 'd'*64)
        self.wu['exclusive_update_id'] = 'exclusive'
        with self.assertRaises(ValueError): nt5.validate_wu(self.wu, self.inv, self.plan, 'd'*64, require_clean=True)


class TransportTests(unittest.TestCase):
    def test_mutation_is_never_replayed_after_lost_response(self):
        for error in [RuntimeError('QEMU guest agent is not running'), TimeoutError('request timed out')]:
            with self.subTest(error=error), patch.object(nt5, 'request', side_effect=error) as api:
                with self.assertRaises(type(error)):
                    nt5.guest_action({}, '/owned', 'patch', time.monotonic()+30)
                self.assertEqual([call.args[1] for call in api.call_args_list], ['POST'])

    def test_status_transport_failure_retries_only_the_original_pid(self):
        failures = [
            RuntimeError("Proxmox GET /owned/agent/exec-status?pid=1652 failed (500): "
                         "VM 9253 qga command 'guest-exec-status' failed - got timeout"),
            RuntimeError("QMP command 'guest-exec-status' failed: timed out"),
            RuntimeError('QEMU guest agent is not running'),
            ConnectionResetError('Connection reset by peer'),
            TimeoutError('request timed out'),
        ]
        for action, read_only in [('windows-update', False), ('inventory', True)]:
            for error in failures:
                replies = [{'pid': 1652}, error, {'exited': False},
                           dict(exited=True, exitcode=0, **{'out-data': '{"ok":true}'})]
                with self.subTest(action=action, error=error), \
                        patch.object(nt5, 'request', side_effect=replies) as api, patch.object(nt5, 'pause'):
                    self.assertEqual(nt5.guest_action({}, '/owned', action, time.monotonic()+30,
                                                     read_only=read_only), {'ok': True})
                self.assertEqual([(c.args[1], c.args[2]) for c in api.call_args_list],
                                 [('POST', '/owned/agent/exec')] +
                                 [('GET', '/owned/agent/exec-status?pid=1652')] * 3)

    def test_missing_mutation_result_is_fatal_without_replaying(self):
        for message in ['Agent error: PID 1652 does not exist', 'Unknown PID 1652', 'PID 1652 not found',
                        "Proxmox GET /owned/agent/exec-status?pid=1652 failed (500): "
                        "{\"data\":null,\"message\":\"Agent error: Invalid parameter 'pid'\\n\"}"]:
            for prior_timeout in [False, True]:
                for action in ['windows-update', 'patch', 'reboot', 'seal']:
                    replies = [{'pid': 1652}]
                    if prior_timeout:
                        replies.append(TimeoutError('lost status response'))
                    replies.append(RuntimeError(message))
                    with self.subTest(message=message, prior_timeout=prior_timeout, action=action), \
                            patch.object(nt5, 'request', side_effect=replies) as api, patch.object(nt5, 'pause'):
                        with self.assertRaisesRegex(nt5.GuestAuditError, 'result is unavailable') as caught:
                            nt5.guest_action({}, '/owned', action, time.monotonic()+30)
                    self.assertIn('1652', str(caught.exception))
                    self.assertEqual(str(caught.exception.__cause__), message)
                    self.assertFalse(nt5.transient_guest_agent_error(caught.exception))
                    self.assertEqual(sum(c.args[1] == 'POST' for c in api.call_args_list), 1)
                    self.assertEqual(api.call_count, len(replies))

    def test_read_only_missing_result_requires_a_new_execution_and_result(self):
        messages = ['Agent error: PID 304 does not exist',
                    "Proxmox GET /owned/agent/exec-status?pid=304 failed (500): "
                    "{\"data\":null,\"message\":\"Agent error: Invalid parameter 'pid'\\n\"}"]
        for message in messages:
            for action in ['status', 'inventory']:
                for prior_timeout in [False, True]:
                    replies = [{'pid': 304}] + ([TimeoutError('lost status response')] if prior_timeout else [])
                    replies += [RuntimeError(message), {'pid': 305}, {'exited': False},
                                dict(exited=True, exitcode=0, **{'out-data': '{"fresh":true}'})]
                    with self.subTest(message=message, action=action, prior_timeout=prior_timeout), \
                            patch.object(nt5, 'request', side_effect=replies) as api, patch.object(nt5, 'pause'):
                        self.assertEqual(nt5.guest_action({}, '/owned', action, time.monotonic()+30,
                                                         read_only=True), {'fresh': True})
                    expected = [('POST', '/owned/agent/exec'), ('GET', '/owned/agent/exec-status?pid=304')]
                    if prior_timeout:
                        expected += [('GET', '/owned/agent/exec-status?pid=304')]
                    expected += [('POST', '/owned/agent/exec'), ('GET', '/owned/agent/exec-status?pid=305'),
                                 ('GET', '/owned/agent/exec-status?pid=305')]
                    self.assertEqual([(c.args[1], c.args[2]) for c in api.call_args_list], expected)

    def test_read_only_missing_result_retries_keep_original_deadline(self):
        now = [0.0]
        executions = [0]
        def request(config, method, path, body=None):
            if method == 'POST':
                executions[0] += 1
                return {'pid': executions[0]}
            raise RuntimeError("Agent error: Invalid parameter 'pid'")
        def sleep(seconds):
            now[0] += seconds
        with patch.object(nt5, 'request', side_effect=request) as api, \
                patch.object(nt5.time, 'monotonic', side_effect=lambda: now[0]), \
                patch.object(nt5.time, 'sleep', side_effect=sleep):
            with self.assertRaises(TimeoutError):
                nt5.guest_action({}, '/owned', 'status', 12, read_only=True)
        self.assertEqual(now[0], 12)
        self.assertEqual(executions[0], 3)
        self.assertEqual([c.args[2] for c in api.call_args_list if c.args[1] == 'GET'],
                         ['/owned/agent/exec-status?pid=' + str(pid) for pid in [1, 2, 3]])

    def test_unrelated_parameter_or_authorization_failure_never_resubmits_read_only(self):
        for message in ["Proxmox GET /owned failed (403): Agent error: Invalid parameter 'pid'",
                        "Proxmox GET /owned failed (400): Agent error: Invalid parameter 'pid'",
                        "Agent error: Invalid parameter 'file'", "Invalid parameter 'pid'",
                        "Agent error: Invalid parameter 'pid_other'", 'Unknown PID 304']:
            with self.subTest(message=message), \
                    patch.object(nt5, 'request', side_effect=[{'pid': 304}, RuntimeError(message)]) as api, \
                    patch.object(nt5, 'pause') as pause:
                with self.assertRaises(RuntimeError):
                    nt5.guest_action({}, '/owned', 'status', time.monotonic()+30, read_only=True)
            self.assertEqual([c.args[1] for c in api.call_args_list], ['POST', 'GET'])
            pause.assert_not_called()

    def test_new_read_only_execution_failure_is_not_hidden_by_lost_old_result(self):
        for report in [dict(exited=True, exitcode=1),
                       dict(exited=True, exitcode=0, **{'out-truncated': True}),
                       dict(exited=True, exitcode=0, **{'out-data': 'invalid json'})]:
            replies = [{'pid': 304}, RuntimeError("Agent error: Invalid parameter 'pid'"), {'pid': 305}, report]
            with self.subTest(report=report), patch.object(nt5, 'request', side_effect=replies) as api, \
                    patch.object(nt5, 'pause'):
                with self.assertRaises(nt5.GuestAuditError):
                    nt5.guest_action({}, '/owned', 'status', time.monotonic()+30, read_only=True)
            self.assertEqual([c.args[1] for c in api.call_args_list], ['POST', 'GET', 'POST', 'GET'])

    def test_status_authorization_and_unrecognized_failures_are_not_retried(self):
        for error in [RuntimeError("Proxmox GET /owned failed (403): qga command 'guest-exec-status' failed - got timeout"),
                      RuntimeError('Proxmox GET /owned failed (500): unexpected server failure')]:
            with self.subTest(error=error), patch.object(nt5, 'request', side_effect=[{'pid': 7}, error]) as api, \
                    patch.object(nt5, 'pause') as pause:
                with self.assertRaises(RuntimeError):
                    nt5.guest_action({}, '/owned', 'windows-update', time.monotonic()+30)
            self.assertEqual([c.args[1] for c in api.call_args_list], ['POST', 'GET'])
            pause.assert_not_called()

    def test_status_retries_preserve_the_original_deadline(self):
        now = [0.0]
        def request(config, method, path, body=None):
            if method == 'POST':
                return {'pid': 7}
            raise TimeoutError('status transport timeout')
        def sleep(seconds):
            now[0] += seconds
        with patch.object(nt5, 'request', side_effect=request) as api, \
                patch.object(nt5.time, 'monotonic', side_effect=lambda: now[0]), \
                patch.object(nt5.time, 'sleep', side_effect=sleep):
            with self.assertRaisesRegex(TimeoutError, 'timed out; a mutation will not be replayed'):
                nt5.guest_action({}, '/owned', 'windows-update', 12)
        self.assertEqual(now[0], 12)
        self.assertEqual([c.args[1] for c in api.call_args_list], ['POST', 'GET', 'GET', 'GET'])

    def test_response_arriving_after_deadline_cannot_pass(self):
        for delayed_method in ['POST', 'GET']:
            now = [0.0]
            def request(config, method, path, body=None):
                if method == delayed_method:
                    now[0] = 13
                return {'pid': 7} if method == 'POST' else dict(exited=True, exitcode=0, **{'out-data': '{"ok":true}'})
            with self.subTest(delayed_method=delayed_method), patch.object(nt5, 'request', side_effect=request) as api, \
                    patch.object(nt5.time, 'monotonic', side_effect=lambda: now[0]):
                expected_error = TimeoutError if delayed_method == 'POST' else nt5.GuestAuditError
                with self.assertRaises(expected_error) as caught:
                    nt5.guest_action({}, '/owned', 'windows-update', 12)
                if delayed_method == 'GET':
                    self.assertIn('after its deadline', str(caught.exception))
                    self.assertFalse(nt5.transient_guest_agent_error(caught.exception))
                    execution = caught.exception.execution
                    self.assertTrue(execution['exited'])
                    self.assertEqual(execution['exitcode'], 0)
                    self.assertEqual(execution['out-data'], '{"ok":true}')
                    self.assertEqual(execution['out-data-sha256'], nt5.digest(b'{"ok":true}'))
            self.assertEqual([c.args[1] for c in api.call_args_list],
                             ['POST'] if delayed_method == 'POST' else ['POST', 'GET'])

    def test_mutation_requires_real_pid_and_complete_result(self):
        for pid in [None, False, 0, -1, '7']:
            with patch.object(nt5, 'request', return_value={'pid': pid}) as api:
                with self.subTest(pid=pid), self.assertRaises(ValueError):
                    nt5.guest_action({}, '/owned', 'seal', time.monotonic()+30)
                self.assertEqual(api.call_count, 1)
        for report in [dict(exited=True, exitcode=1), dict(exited=True, exitcode=0, signal=9),
                       dict(exited=True, exitcode=0, **{'out-truncated': True}),
                       dict(exited=True, exitcode=0, **{'out-data': 'not json'})]:
            for prior_timeout in [False, True]:
                replies = [{'pid': 7}] + ([TimeoutError('lost status response')] if prior_timeout else []) + [report]
                with self.subTest(report=report, prior_timeout=prior_timeout), \
                        patch.object(nt5, 'request', side_effect=replies) as api, patch.object(nt5, 'pause'):
                    with self.assertRaises(nt5.GuestAuditError):
                        nt5.guest_action({}, '/owned', 'patch', time.monotonic()+30)
                self.assertEqual(sum(c.args[1] == 'POST' for c in api.call_args_list), 1)

    def test_fixed_actions_and_private_file_allowlist(self):
        with patch.object(nt5, 'request') as api:
            for action in ['cmd.exe', 'patch & whoami', 'inventory']:
                with self.assertRaises(ValueError): nt5.guest_action({}, '/owned', action, time.monotonic()+30)
            for name in ['private\\Sysprep.inf', '..\\password', 'C:\\key.txt']:
                with self.assertRaises(ValueError): nt5.read_guest_file({}, '/owned', name)
            api.assert_not_called()

    def test_inventory_can_retry_a_transient_read_only_failure(self):
        replies = [RuntimeError('QEMU guest agent is not running'), {'pid': 7},
                   dict(exited=True, exitcode=0, **{'out-data': '{"ok":true}'})]
        with patch.object(nt5, 'request', side_effect=replies) as api, patch.object(nt5, 'pause'):
            self.assertEqual(nt5.guest_action({}, '/owned', 'inventory', time.monotonic()+30, read_only=True), {'ok': True})
            self.assertEqual(sum(c.args[1] == 'POST' for c in api.call_args_list), 2)


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.plan, self.inv, self.wu = fixture()
        with patch.object(nt5, 'identity', return_value={'name': 'nt5-build'}):
            self.session = nt5.Session({'proxmox_node': 'node'}, 9209, 'nt5-build', self.plan, self.tmp.name)

    def test_durable_intent_survives_ambiguous_mutation_and_blocks_restart(self):
        with patch.object(self.session, 'check_identity'), patch.object(nt5, 'guest_action', side_effect=RuntimeError('lost reply')):
            with self.assertRaises(RuntimeError): self.session.mutate('patch', self.inv)
        saved = json.loads(self.session.journal_path.read_text())
        self.assertTrue(saved['operations'][0]['submitted'])
        self.assertFalse(saved['operations'][0]['completed'])
        with patch.object(nt5, 'identity', return_value={'name': 'nt5-build'}):
            with self.assertRaises(FileExistsError):
                nt5.Session({'proxmox_node': 'node'}, 9209, 'nt5-build', self.plan, self.tmp.name)

    def test_invalid_initial_regional_evidence_blocks_every_servicing_submission(self):
        first = copy.deepcopy(self.inv)
        first['patch_index'] = 0; first['windows_update']['pass'] = 0
        expected = first['regional']
        cases = [None, {}, dict(expected, culture=None), dict(expected, culture='0407'),
                 dict(expected, timezone_bias=0), dict(expected, timezone_standard_name='Mountain Standard Time'),
                 dict(expected, system_locale='0407'), dict(expected, keyboard_layouts=['00000407'])]
        cases += [{k: v for k, v in expected.items() if k != missing} for missing in expected]
        for regional in cases:
            with self.subTest(regional=regional), \
                    patch.object(self.session, 'ready', return_value=dict(first, regional=regional)), \
                    patch.object(self.session, 'patch') as install, \
                    patch.object(self.session, 'converge') as update, \
                    patch.object(self.session, 'mutate') as mutate, \
                    patch.object(self.session, 'write_approval_file') as approval:
                with self.assertRaisesRegex(ValueError, 'locale, keyboard'):
                    self.session.run()
                install.assert_not_called(); update.assert_not_called()
                mutate.assert_not_called(); approval.assert_not_called()
                journal = json.loads(self.session.journal_path.read_text())
                self.assertFalse(journal['passed'])
                self.assertEqual(journal['operations'], [])

    def test_initial_regional_check_does_not_require_post_update_runtime(self):
        first = copy.deepcopy(self.inv)
        first['patch_index'] = 0; first['windows_update']['pass'] = 0
        first['kernel']['file_version'] = '5.2.3790.3959'; first['hotfix_ids'] = []
        first['windows_installer'] = dict(native_version='3.1.4000.3959', wow64_version='3.1.4000.3959')
        first['internet_explorer'] = {field: '6.0.3790.3959' for field in nt5.IE8_VERSION_FIELDS}
        with patch.object(self.session, 'ready', return_value=first), \
                patch.object(self.session, 'patch', side_effect=RuntimeError('first prerequisite reached')) as install, \
                patch.object(self.session, 'converge') as update:
            with self.assertRaisesRegex(RuntimeError, 'first prerequisite reached'):
                self.session.run()
            install.assert_called_once_with(first)
            update.assert_not_called()

    def test_prerequisite_patch_requires_install_success_new_boot_and_exact_msi_versions(self):
        for index, expected in [(1, '4.5.6001.22159'), (2, '4.5.6002.23731')]:
            before = dict(self.inv, patch_index=index)
            after = dict(self.inv, patch_index=index+1, boot_time='20261203190000.000000-480',
                         windows_installer=dict(native_version=expected, wow64_version=expected))
            summary = dict(patch_index=index+1, reboot_required=True)
            receipt = dict(passed=True, kb=self.plan['patches'][index]['id'], exit_code=0,
                           patch_index_before=index, patch_index_after=index+1, reboot_required=True)
            with patch.object(self.session, 'mutate', return_value=(summary, receipt, b'')), \
                    patch.object(self.session, 'ready', return_value=after) as ready:
                self.assertEqual(self.session.patch(before), after)
                ready.assert_called_once_with(BOOT)
            for changed in [dict(after, windows_installer=dict(native_version=expected, wow64_version='3.1.4000.3959')),
                            dict(after, hotfix_ids=[]), dict(after, patch_index=index)]:
                with patch.object(self.session, 'mutate', return_value=(summary, receipt, b'')), \
                        patch.object(self.session, 'ready', return_value=changed), self.assertRaises(ValueError):
                    self.session.patch(before)
            for change in [dict(skipped_installed=True, evidence='Win32_QuickFixEngineering'),
                           dict(reboot_required=False), dict(exit_code=1603)]:
                changed = dict(receipt, **change)
                changed_summary = dict(summary, reboot_required=changed['reboot_required'])
                with patch.object(self.session, 'mutate', return_value=(changed_summary, changed, b'')), \
                        patch.object(self.session, 'ready') as ready, self.assertRaises(ValueError):
                    self.session.patch(before)
                ready.assert_not_called()

    def test_first_scan_is_blocked_until_entire_prerequisite_prefix_and_actual_binaries(self):
        for before in [dict(self.inv, patch_index=i) for i in range(len(nt5.PRE_WU_PACKAGES))] + [
                dict(self.inv, windows_installer=dict(native_version='3.1.4000.3959', wow64_version='3.1.4000.3959')),
                dict(self.inv, internet_explorer={field: '6.0.3790.3959' for field in nt5.IE8_VERSION_FIELDS}),
                dict(self.inv, internet_explorer=None)]:
            with patch.object(self.session, 'mutate') as mutate, self.assertRaises(ValueError):
                self.session.converge(before)
            mutate.assert_not_called()

    def test_prefix_precedes_first_scan_and_public_extras_follow_it(self):
        first = copy.deepcopy(self.inv); first['patch_index'] = 0; first['windows_update']['pass'] = 0
        events = []
        def installed(before):
            events.append(('patch', before['patch_index']))
            return dict(before, patch_index=before['patch_index']+1)
        def scan(before):
            events.append(('scan', before['patch_index']))
            return before
        with patch.object(self.session, 'ready', return_value=first), \
                patch.object(self.session, 'patch', side_effect=installed), \
                patch.object(self.session, 'converge', side_effect=scan), \
                patch.object(self.session, 'audit', side_effect=RuntimeError('stop after ordering proof')):
            with self.assertRaisesRegex(RuntimeError, 'ordering proof'): self.session.run()
        self.assertEqual(events, [('patch',0),('patch',1),('patch',2),('patch',3),('scan',4),('patch',4),('scan',5)])

    def test_ie8_prerequisite_requires_real_installer_then_new_boot_and_exact_baseline(self):
        index = self.plan['pre_wu_packages'].index(nt5.IE8_ID)
        before = dict(self.inv, patch_index=index)
        after = dict(self.inv, patch_index=index+1, boot_time='20261203190000.000000-480')
        summary = dict(patch_index=index+1, reboot_required=True)
        receipt = dict(passed=True, kb=nt5.IE8_ID, exit_code=3010, patch_index_before=index,
                       patch_index_after=index+1, reboot_required=True)
        for exit_code in (0, 3010):
            with patch.object(self.session, 'mutate', return_value=(summary, dict(receipt, exit_code=exit_code), b'')), \
                    patch.object(self.session, 'ready', return_value=after) as ready:
                self.assertEqual(self.session.patch(before), after)
                ready.assert_called_once_with(BOOT)
        for change in [dict(exit_code=1603), dict(exit_code=False), dict(exit_code='0'),
                       dict(skipped_installed=True, evidence='Win32_QuickFixEngineering'),
                       dict(reboot_required=False)]:
            changed = dict(receipt, **change)
            with patch.object(self.session, 'mutate', return_value=(dict(summary, reboot_required=changed['reboot_required']), changed, b'')), \
                    patch.object(self.session, 'ready') as ready, self.assertRaises(ValueError):
                self.session.patch(before)
            ready.assert_not_called()
        for field in nt5.IE8_VERSION_FIELDS:
            for value in [None, '6.0.3790.3959', '8.0.6001.18701', '8.0.6001.23588']:
                changed = dict(after, internet_explorer=dict(after['internet_explorer'], **{field: value}))
                with patch.object(self.session, 'mutate', return_value=(summary, receipt, b'')), \
                        patch.object(self.session, 'ready', return_value=changed), \
                        self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    self.session.patch(before)
        for changed in [dict(after, boot_time=BOOT), dict(after, patch_index=index)] + [
                dict(after, internet_explorer=dict(after['internet_explorer'], setup_pending=value))
                for value in (True, 0, None, 'false')]:
            with patch.object(self.session, 'mutate', return_value=(summary, receipt, b'')), \
                    patch.object(self.session, 'ready', return_value=changed), self.assertRaises(ValueError):
                self.session.patch(before)

    def test_eight_hour_action_never_extends_original_whole_build_deadline(self):
        self.assertEqual(nt5.DEFAULT_SERVICING_SECONDS, 86400)
        self.session.deadline = 500
        with patch.object(self.session, 'check_identity'), patch.object(nt5.time, 'monotonic', return_value=100), \
                patch.object(nt5, 'guest_action', side_effect=TimeoutError('bounded fixture')) as guest:
            with self.assertRaises(TimeoutError):
                self.session.mutate('windows-update', self.inv, timeout=28860)
        self.assertEqual(guest.call_args.args[3], 500)

    def test_identity_drift_blocks_before_any_mutation(self):
        with patch.object(nt5, 'identity', return_value={'name': 'replacement'}), patch.object(nt5, 'guest_action') as guest:
            with self.assertRaisesRegex(ValueError, 'identity changed'): self.session.mutate('patch', self.inv)
            guest.assert_not_called()
        self.assertEqual(self.session.journal['operations'], [])

    def test_readiness_waits_for_new_boot_before_full_inventory(self):
        status = dict(schema_version=1, profile_id='server2003r2', action='status', stage='ready',
                      manifest_sha256=HASH, boot_time=BOOT, operation_lock_present=False, system_setup=0, mini_setup=0)
        newer = dict(status, boot_time='20261203190000.000000-480')
        inventory = dict(self.inv, boot_time=newer['boot_time'])
        with patch.object(self.session, 'check_identity'), patch.object(nt5, 'pause'), \
                patch.object(nt5, 'guest_action', side_effect=[status, newer]) as action, \
                patch.object(self.session, 'inventory', return_value=inventory) as full:
            self.assertEqual(self.session.ready(BOOT), inventory)
            self.assertEqual(action.call_count, 2)
            full.assert_called_once()

    def test_unexpected_readiness_script_failure_is_fatal(self):
        with patch.object(self.session, 'check_identity'), \
                patch.object(nt5, 'guest_action', side_effect=nt5.GuestAuditError('NT5 status failed', {'exitcode': 1})) as action:
            with self.assertRaises(nt5.GuestAuditError): self.session.ready()
            action.assert_called_once()

    def test_seal_receipt_is_verified_without_guest_reads_during_shutdown(self):
        receipt = dict(schema_version=1, profile_id='server2003r2', manifest_sha256=HASH,
                       action='seal', stage='seal-request', boot_time=BOOT)
        raw = json.dumps(receipt).encode('ascii')
        pointer = dict(receipt_path=nt5.ROOT+'\\seal-request.json', receipt_sha256=nt5.digest(raw), receipt_text=raw.decode())
        with patch.object(self.session, 'read') as read:
            self.assertEqual(self.session.receipt(pointer, 'seal', BOOT)[0], receipt)
            read.assert_not_called()
            pointer['receipt_text'] += ' '
            with self.assertRaisesRegex(ValueError, 'SHA-256'): self.session.receipt(pointer, 'seal', BOOT)

    def test_shutdown_wait_observes_stopped_and_never_force_stops(self):
        with patch.object(self.session, 'check_identity'), patch.object(nt5, 'pause'), \
                patch.object(nt5, 'request', side_effect=[{'status': 'running'}, {'status': 'stopped'}]) as api:
            result = self.session.wait_shutdown()
        self.assertTrue(result['normal_sysprep_shutdown_observed'])
        self.assertTrue(result['requires_fresh_clone_proof'])
        self.assertTrue(all(call.args[1] == 'GET' for call in api.call_args_list))

    def test_shutdown_timeout_cannot_claim_success_or_force_power_off(self):
        self.session.deadline = 100
        with patch.object(self.session, 'check_identity'), patch.object(nt5.time, 'monotonic', side_effect=[0, 0, 11]), \
                patch.object(nt5, 'pause'), patch.object(nt5, 'request', return_value={'status': 'running'}) as api:
            with self.assertRaisesRegex(TimeoutError, 'will not force-stop'): self.session.wait_shutdown(timeout=10)
        self.assertFalse(self.session.journal['passed'])
        self.assertTrue(all(call.args[1] == 'GET' for call in api.call_args_list))

    def test_ambiguous_approval_write_is_never_replayed(self):
        with patch.object(self.session, 'check_identity'), patch.object(nt5, 'request', side_effect=RuntimeError('lost reply')) as api:
            with self.assertRaises(RuntimeError): self.session.write_approval_file('audit.json', b'{}')
        self.assertEqual(api.call_count, 1)
        saved = json.loads(self.session.journal_path.read_text())
        self.assertTrue(saved['operations'][0]['submitted'])
        self.assertFalse(saved['operations'][0]['completed'])

    def test_failed_second_audit_cannot_issue_seal_approval(self):
        first = copy.deepcopy(self.inv); first['patch_index'] = 0; first['windows_update']['pass'] = 0
        final = copy.deepcopy(self.inv); final['boot_time'] = '20261203190000.000000-480'
        audit = nt5.validate_audit(self.inv, self.plan, SID, self.wu, 'd'*64, 'e'*64)
        with patch.object(self.session, 'ready', side_effect=[first, final]), \
                patch.object(self.session, 'patch', return_value=self.inv), \
                patch.object(self.session, 'converge', return_value=self.inv), \
                patch.object(self.session, 'audit', side_effect=[(audit, self.inv), ValueError('pending reboot')]), \
                patch.object(self.session, 'mutate', return_value=({'reboot_required': True},
                             {'passed': True, 'reboot_required': True, 'stage': 'audit-reboot'}, b'')) as mutate, \
                patch.object(self.session, 'write_approval_file') as write:
            with self.assertRaisesRegex(ValueError, 'pending reboot'): self.session.run()
            write.assert_not_called()
            self.assertEqual([call.args[0] for call in mutate.call_args_list], ['reboot'])
        self.assertFalse(json.loads(self.session.journal_path.read_text())['passed'])


class PlanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        driver = self.base/'drivers/vioserial/vioser.inf'; driver.parent.mkdir(parents=True)
        driver.write_bytes(b'[Version]\r\nDriverVer=07/17/2016,52.73.104.12600\r\n')
        files = [dict(destination='drivers/vioserial/vioser.inf', source='/removed/original',
                      sha256=nt5.digest(driver.read_bytes()), bytes=driver.stat().st_size)]
        files.append(dict(destination='drivers/vioserial/vioser.sys', source='/removed/original', sha256='5'*64, bytes=200))
        files += [dict(destination='patches/'+name+'.exe', source='/removed/original', sha256=HASH, bytes=10)
                  for name in ('legacy', 'KB942288-v4', 'KB3072630', 'KB944036', 'KB4500331')]
        files.append(dict(destination='tools/7za.exe', source='/removed/original', sha256='e'*64, bytes=20))
        files.append(dict(destination='tools/r2probe.exe', source='/removed/original', sha256='1'*64, bytes=30))
        files.append(dict(destination='tools/driverinstall.exe', source='/removed/original', sha256='3'*64, bytes=50))
        files.extend(dict(destination='trust/'+name+'.cer', source='/removed/original', sha256=row['sha256'], bytes=row['bytes'])
                     for name,row in nt5.CERTIFICATES.items())
        source_r2 = self.base/'original-cd2/CMPNENTS/R2/SETUP2.EXE'
        source_r2.parent.mkdir(parents=True);source_r2.write_bytes(b'original R2 installer fixture')
        r2_row = dict(path='CMPNENTS/R2/SETUP2.EXE',sha256=nt5.digest(source_r2.read_bytes()),bytes=source_r2.stat().st_size)
        from render_nt5 import pack_cd2
        archive = pack_cd2(self.base/'original-cd2',[r2_row],self.base/'packages/r2-cd2.zip')
        self.manifest = dict(driver_trust=copy.deepcopy(TRUST), schema_version=1, profile_id='server2003r2', architecture='amd64', edition='Enterprise',
                             channel='retail', media={'cd2': {'tree_files': [r2_row]}},
                             minimum_kernel_version='5.2.3790.5583', patch_ceiling='2015-07-15', files=files,
                             pre_wu_packages=list(nt5.PRE_WU_PACKAGES), wu_pass_timeout_seconds=28800,
                             public_update_exceptions=['KB4500331'], patches=[
                                 dict(id='LegacyUpdate-1.14.1', kind='legacy-update', path='patches/legacy.exe', reboot_after=True),
                                 dict(id='KB942288-v4', kind='update-exe', path='patches/KB942288-v4.exe', reboot_after=True),
                                 dict(id='KB3072630', kind='update-exe', path='patches/KB3072630.exe', reboot_after=True),
                                 dict(id='KB944036', kind='ie8', path='patches/KB944036.exe', reboot_after=True),
                                 dict(id='KB4500331', kind='update-exe', path='patches/KB4500331.exe', reboot_after=True)])
        ini = '[build]\nschema_version=1\nprofile_id=server2003r2\narchitecture=amd64\nedition=Enterprise\nchannel=retail\npatch_ceiling=2015-07-15\npatch_count=5\npre_wu_packages=LegacyUpdate-1.14.1,KB942288-v4,KB3072630,KB944036\npre_wu_patch_count=4\npublic_update_exceptions=KB4500331\nwu_max_passes=20\nwu_pass_timeout_seconds=28800\nfile_count=15\n'
        ini += 'hash_tool_path=tools\\7za.exe\nhash_tool_sha256=' + 'e'*64 + '\nhash_tool_bytes=20\n'
        ini += 'r2_probe_path=tools\\r2probe.exe\nr2_probe_sha256=' + '1'*64 + '\nr2_probe_bytes=30\nr2_build_number=3959\nr2_installer_sha256=' + r2_row['sha256'] + '\n'
        ini += 'driver_helper_path=tools\\driverinstall.exe\ndriver_helper_sha256=' + '3'*64 + '\ndriver_helper_bytes=50\n'
        ini += 'driver_hardware_id=' + nt5.HARDWARE_ID + '\ndriver_version=52.73.104.12600\ndriver_trust_sha256=' + TRUST_HASH + '\n'
        ini += ('r2_archive_path=packages\\r2-cd2.zip\nr2_archive_sha256='+archive['sha256']+
                '\nr2_archive_bytes='+str(archive['bytes'])+'\nr2_archive_members=1\nr2_archive_unpacked_bytes='+str(r2_row['bytes'])+'\n')
        packaged = files + [dict(destination='R2/CMPNENTS/R2/SETUP2.EXE', sha256=r2_row['sha256'], bytes=r2_row['bytes']),
                            dict(destination='packages/r2-cd2.zip',sha256=archive['sha256'],bytes=archive['bytes'])]
        for index, row in enumerate(packaged):
            ini += '\n[file%d]\npath=%s\nsha256=%s\nbytes=%s\n' % (index, row['destination'].replace('/', '\\'), row['sha256'], row['bytes'])
        for index, row in enumerate(self.manifest['patches']):
            ini += '\n[patch%d]\n' % index
            ini += ''.join(key+'='+('1' if value is True else value.replace('/', '\\'))+'\n' for key, value in row.items())
        self.bootstrap = self.base/'bootstrap.ini'; self.bootstrap.write_text(ini)
        self.path = self.base/'manifest.json'

    def load(self):
        self.path.write_text(json.dumps(self.manifest))
        return nt5.load_plan(self.path, self.bootstrap)

    def test_retained_overlay_survives_deleted_original_sources(self):
        result = self.load()
        self.assertEqual(result['driver_version'], '52.73.104.12600')
        self.assertEqual(result['required_kbs'], ['KB3072630', 'KB4500331', 'KB942288-v4'])
        self.assertEqual(result['driver_files']['vioser.sys'], {'sha256': '5'*64, 'bytes': 200})

    def test_only_dedicated_ie8_component_avoids_automatic_qfe_requirement(self):
        result = self.load()
        self.assertNotIn('KB944036', result['required_kbs'])
        self.assertEqual(result['pre_wu_packages'], list(nt5.PRE_WU_PACKAGES))
        self.manifest['required_kbs'] = ['KB944036']
        self.assertIn('KB944036', self.load()['required_kbs'])
        self.manifest.pop('required_kbs')
        for index, change in [(3, dict(kind='update-exe')), (3, dict(reboot_after=False)),
                              (4, dict(kind='ie8'))]:
            original = copy.deepcopy(self.manifest)
            self.manifest['patches'][index].update(change)
            with self.subTest(index=index, change=change), self.assertRaises(ValueError): self.load()
            self.manifest = original

    def test_ie8_payload_requires_its_original_input_manifest_pin(self):
        self.manifest['files'] = [row for row in self.manifest['files']
                                  if row['destination'] != 'patches/KB944036.exe']
        with self.assertRaisesRegex(ValueError, 'immutable payload'):
            self.load()

    def test_bootstrap_prefix_and_timeout_must_match_immutable_plan(self):
        original = self.bootstrap.read_text()
        for before, after in [('pre_wu_patch_count=4', 'pre_wu_patch_count=1'),
                              ('pre_wu_packages=LegacyUpdate-1.14.1,KB942288-v4,KB3072630',
                               'pre_wu_packages=LegacyUpdate-1.14.1,KB3072630,KB942288-v4'),
                              ('wu_pass_timeout_seconds=28800', 'wu_pass_timeout_seconds=7200')]:
            self.bootstrap.write_text(original.replace(before, after))
            with self.subTest(field=before), self.assertRaisesRegex(ValueError, 'differs'):
                self.load()

    def test_installed_sys_pin_must_belong_to_the_original_input_manifest(self):
        self.manifest['files'] = [row for row in self.manifest['files']
                                  if row['destination'] != 'drivers/vioserial/vioser.sys']
        with self.assertRaisesRegex(ValueError, 'immutable installed-driver'):
            self.load()

    def test_cd2_archive_and_complete_member_pins_cannot_drift(self):
        original = self.bootstrap.read_text()
        for before,after in [('r2_archive_members=1','r2_archive_members=2'),
                             ('r2_archive_path=packages\\r2-cd2.zip','r2_archive_path=packages\\other.zip'),
                             ('path=R2\\CMPNENTS\\R2\\SETUP2.EXE','path=R2\\extra.exe')]:
            self.bootstrap.write_text(original.replace(before,after))
            with self.subTest(field=before),self.assertRaisesRegex(ValueError,'CD2'):
                self.load()
        self.bootstrap.write_text(original)

    def test_plan_drift_and_arbitrary_commands_are_rejected(self):
        for mutation in [lambda: self.manifest['patches'][0].update(arguments='/unsafe'),
                         lambda: self.manifest.update(minimum_kernel_version='5.2.3790.1'),
                         lambda: self.manifest['files'][1].update(sha256='f'*64),
                         lambda: self.manifest.update(edition='Standard')]:
            old = copy.deepcopy(self.manifest); mutation()
            with self.assertRaises(ValueError): self.load()
            self.manifest = old

    def test_native_hash_tool_binding_cannot_drift(self):
        original = self.bootstrap.read_text()
        for before, after in [('hash_tool_path=tools\\7za.exe', 'hash_tool_path=other.exe'),
                              ('hash_tool_sha256=' + 'e'*64, 'hash_tool_sha256=' + 'f'*64),
                              ('hash_tool_bytes=20', 'hash_tool_bytes=21')]:
            self.bootstrap.write_text(original.replace(before, after))
            with self.subTest(field=before.split('=')[0]), self.assertRaisesRegex(ValueError, 'hashing tool'):
                self.load()
        self.bootstrap.write_text(original)
        self.manifest['files'] = [row for row in self.manifest['files'] if row['destination'] != 'tools/7za.exe']
        with self.assertRaisesRegex(ValueError, 'hashing tool'):
            self.load()

    def test_driver_trust_roles_helper_and_hardware_identity_cannot_drift(self):
        original = self.bootstrap.read_text()
        for before, after in [('driver_helper_path=tools\\driverinstall.exe', 'driver_helper_path=other.exe'),
                              ('driver_helper_sha256='+'3'*64, 'driver_helper_sha256='+'f'*64),
                              ('driver_hardware_id='+nt5.HARDWARE_ID, 'driver_hardware_id=PCI\\VEN_1AF4'),
                              ('driver_trust_sha256='+TRUST_HASH, 'driver_trust_sha256='+'f'*64),
                              ('driver_version=52.73.104.12600', 'driver_version=1.0.0.0')]:
            with self.subTest(field=before):
                self.bootstrap.write_text(original.replace(before, after))
                with self.assertRaises(ValueError): self.load()
        self.bootstrap.write_text(original)
        self.manifest['driver_trust'][-1]['store'] = 'ROOT'
        with self.assertRaisesRegex(ValueError, 'store roles'): self.load()

    def test_r2_probe_and_original_installer_bindings_cannot_drift(self):
        original = self.bootstrap.read_text()
        for before, after in [('r2_probe_path=tools\\r2probe.exe', 'r2_probe_path=other.exe'),
                              ('r2_probe_sha256=' + '1'*64, 'r2_probe_sha256=' + 'f'*64),
                              ('r2_probe_bytes=30', 'r2_probe_bytes=31'),
                              ('r2_build_number=3959', 'r2_build_number=3790'),
                              ('r2_installer_sha256=' + self.manifest['media']['cd2']['tree_files'][0]['sha256'], 'r2_installer_sha256=' + 'f'*64)]:
            self.bootstrap.write_text(original.replace(before, after))
            with self.subTest(field=before.split('=')[0]), self.assertRaisesRegex(ValueError, 'R2'):
                self.load()
        self.bootstrap.write_text(original)
        self.manifest['media']['cd2']['tree_files'][0]['sha256'] = 'f'*64
        with self.assertRaisesRegex(ValueError, 'original media'):
            self.load()


if __name__ == '__main__': unittest.main()
