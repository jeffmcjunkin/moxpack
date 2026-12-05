"""Strict NT5 reseal proofs and disposable ownership boundaries, without a VM."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import service_nt5 as nt5
import verify_nt5_clone as clone
from test_service_nt5 import fixture, BOOT, SID, r2_bytes, driver_bytes, r2_payload_bytes

NEW_BOOT = '20261204180000.000000-480'
NEW_SID = 'S-1-5-21-444-555-666'


def evidence(*, activation=None, channel=None):
    plan, original, wu = fixture()
    if channel is not None:
        plan['channel'] = channel
    if activation is not None:
        original['activation'] = copy.deepcopy(activation)
    wu_bytes = json.dumps(wu,sort_keys=True,separators=(',',':')).encode()
    original['windows_update']['receipt_sha256'] = nt5.digest(wu_bytes)
    original_bytes = json.dumps(original,sort_keys=True,separators=(',',':')).encode()
    audit = nt5.validate_audit(original,plan,SID,wu,nt5.digest(wu_bytes),nt5.digest(original_bytes))
    audit_bytes=json.dumps(audit,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')
    seal=dict(schema_version=1,profile_id='server2003r2',action='seal',stage='seal-request',
              manifest_sha256=plan['manifest_sha256'],source_sid=SID,source_boot=BOOT,boot_time=BOOT,
              source_audit_sha256=nt5.digest(audit_bytes),host_audit_passed=True,
              sysprep_completion_verified=False,requires_fresh_clone_proof=True)
    seal_bytes=json.dumps(seal,sort_keys=True,separators=(',',':')).encode()
    journal=dict(schema_version=1,profile_id='server2003r2',passed=True,requires_fresh_clone_proof=True,
                 vmid=9213,node='test-node',plan=plan,source_sid=SID,source_audit_sha256=nt5.digest(audit_bytes),
                 shutdown=dict(status='stopped',normal_sysprep_shutdown_observed=True,requires_fresh_clone_proof=True),
                 operations=[dict(action='seal',submitted=True,completed=True,result=dict(
                     receipt_text=seal_bytes.decode(),receipt_sha256=nt5.digest(seal_bytes)))])
    source=dict(audit=audit,audit_bytes=audit_bytes,audit_sha256=nt5.digest(audit_bytes),
                inventory=original,inventory_bytes=original_bytes,wu=wu,wu_bytes=wu_bytes,r2_bytes=r2_bytes(),driver_bytes=driver_bytes(),r2_payload_bytes=r2_payload_bytes(),
                seal=seal,seal_bytes=seal_bytes,journal=journal,
                journal_sha256=nt5.digest(json.dumps(journal).encode()))
    guest=copy.deepcopy(original)
    guest.update(stage='first-boot-complete',machine_sid=NEW_SID,boot_time=NEW_BOOT)
    guest['driver_verification']['boot_time'] = NEW_BOOT
    guest['cleanup'].update(answer_files=[],resume_task_present=False)
    first=dict(schema_version=1,profile_id='server2003r2',action='resume',stage='first-boot',passed=True,
               manifest_sha256=plan['manifest_sha256'],machine_sid=NEW_SID,source_sid=SID,
               boot_time=NEW_BOOT,source_boot=BOOT,source_audit_sha256=source['audit_sha256'],
               system_setup=0,mini_setup=0,cleanup=copy.deepcopy(guest['cleanup']))
    status=dict(schema_version=1,profile_id='server2003r2',action='status',manifest_sha256=plan['manifest_sha256'],
                stage='first-boot-complete',boot_time=NEW_BOOT,system_setup=0,mini_setup=0,
                first_boot_receipt_present=True,operation_lock_present=False)
    return plan,source,guest,first,status


def write_source(root, source):
    root.mkdir(parents=True, exist_ok=True)
    for name, key in [('audit.json', 'audit_bytes'), ('audit-inventory.json', 'inventory_bytes'),
                      ('audit-windows-update.json', 'wu_bytes'), ('r2-install.json', 'r2_bytes'), ('driver-install.json', 'driver_bytes'), ('r2-payload.json', 'r2_payload_bytes')]:
        (root / name).write_bytes(source[key])
    # Keep formatting in the journal digest: it binds the original file bytes.
    (root / 'service-nt5.json').write_text(json.dumps(source['journal'], indent=2) + '\n')
    before = copy.deepcopy(source['audit'])
    before['os']['boot_time'] = '20261202180000.000000-480'
    (root / 'audit-before-final-reboot.json').write_text(json.dumps(before))
    return {path.name: path.read_bytes() for path in root.iterdir()}


class ValidationTests(unittest.TestCase):
    def setUp(self): self.plan,self.source,self.guest,self.first,self.status=evidence()

    def validate(self): return clone.validate_clone(self.guest,self.first,self.plan,self.source)

    def test_source_bound_fresh_clone_passes(self):
        result=self.validate()
        self.assertEqual(result['os']['machine_sid'],NEW_SID)
        self.assertTrue(clone.clone_ready(self.status,self.plan,self.source))

    def test_clone_rejects_missing_null_or_wrong_regional_evidence(self):
        expected = self.guest['regional']
        cases = [None, {}, dict(expected, culture=None), dict(expected, culture='0407'),
                 dict(expected, timezone_bias=0), dict(expected, system_locale='0407'),
                 dict(expected, keyboard_layouts=['00000409', '00000407'])]
        cases += [{k: v for k, v in expected.items() if k != missing} for missing in expected]
        for regional in cases:
            self.guest['regional'] = regional
            with self.subTest(regional=regional), self.assertRaisesRegex(ValueError, 'locale, keyboard'):
                self.validate()
        self.guest['regional'] = expected
        self.assertEqual(self.validate()['regional'], expected)

    def volume_sentinel_fixture(self):
        activation=dict(instances=1,remaining_evaluation_period=0x7fffffff,
                        activation_required=0,remaining_grace_period=0x7fffffff)
        self.plan,self.source,self.guest,self.first,self.status=evidence(
            activation=activation,channel='volume')
        return activation

    def test_volume_provider_sentinel_passes_source_and_clone_without_normalizing_raw_values(self):
        activation=self.volume_sentinel_fixture()
        self.assertEqual(self.source['audit']['activation'],activation)
        self.assertEqual(self.source['inventory']['activation'],activation)
        self.assertEqual(self.validate()['activation'],activation)
        self.assertEqual(json.loads(self.source['audit_bytes'])['activation'],activation)

    def test_clone_volume_sentinel_requires_the_volume_media_channel(self):
        self.volume_sentinel_fixture()
        for channel in ('retail','oem','Volume','unknown',None):
            with self.subTest(channel=channel):
                self.plan['channel']=channel
                with self.assertRaisesRegex(ValueError,'non-evaluation'):
                    self.validate()

    def test_clone_volume_sentinel_rejects_missing_wrong_and_coerced_provider_facts(self):
        expected=self.volume_sentinel_fixture()
        cases={
            'instances':(0,2,True,1.0,'1',None),
            'remaining_evaluation_period':(0,180,0x7ffffffe,0x80000000,True,float(0x7fffffff),str(0x7fffffff),None),
            'activation_required':(1,False,0.0,'0',None),
            'remaining_grace_period':(0,180,0x7ffffffe,0xffffffff,True,float(0x7fffffff),str(0x7fffffff),None),
        }
        for field,values in cases.items():
            for value in values:
                with self.subTest(field=field,value=value):
                    self.guest['activation']=copy.deepcopy(expected)
                    if value is None:
                        self.guest['activation'].pop(field)
                    else:
                        self.guest['activation'][field]=value
                    with self.assertRaisesRegex(ValueError,'non-evaluation'):
                        self.validate()

    def test_clone_rechecks_installed_signature_instead_of_reusing_source_verification(self):
        self.guest['driver_verification'] = copy.deepcopy(self.source['audit']['driver_verification'])
        with self.assertRaisesRegex(ValueError, 'audited boot'):
            self.validate()

    def test_clone_keeps_false_wmi_observation_but_rejects_changed_installed_bytes(self):
        self.assertIs(self.validate()['signed_vioserial'][0]['is_signed'], False)
        self.guest['signed_vioserial'][0]['installed_sys']['sha256'] = 'f'*64
        with self.assertRaisesRegex(ValueError, 'immutable source'):
            self.validate()

    def test_clone_rechecks_msi_baseline_and_preserves_exact_source_versions(self):
        self.assertEqual(self.validate()['windows_installer'], self.source['audit']['windows_installer'])
        for version in ['3.1.4000.3959', '4.5.6001.22159', '4.5.6002.23732']:
            self.guest['windows_installer'] = dict(native_version=version, wow64_version=version)
            with self.subTest(version=version), self.assertRaises(ValueError): self.validate()

    def test_clone_rechecks_ie8_and_preserves_all_source_file_and_registry_versions(self):
        expected = copy.deepcopy(self.source['audit']['internet_explorer'])
        self.assertEqual(self.validate()['internet_explorer'], expected)
        for field in nt5.IE8_VERSION_FIELDS:
            for version in [None, '6.0.3790.3959', '8.0.6001.18701', '8.0.6001.23588', '9.0.6001.18702']:
                self.guest['internet_explorer'] = dict(expected, **{field: version})
                with self.subTest(field=field, version=version), self.assertRaises(ValueError): self.validate()
            self.guest['internet_explorer'] = {k: v for k, v in expected.items() if k != field}
            with self.subTest(missing=field), self.assertRaises(ValueError): self.validate()
        for value in [True, 0, 1, None, 'false']:
            self.guest['internet_explorer'] = dict(expected, setup_pending=value)
            with self.subTest(setup_pending=value), self.assertRaises(ValueError): self.validate()
        self.guest['internet_explorer'] = {k: v for k, v in expected.items() if k != 'setup_pending'}
        with self.assertRaises(ValueError): self.validate()
        self.guest['internet_explorer'] = expected
        self.assertEqual(self.validate()['internet_explorer'], expected)

    def test_same_sid_or_boot_is_fatal(self):
        for key,value in [('machine_sid',SID),('boot_time',BOOT),('stage','ready'),('patch_index',1)]:
            old=self.guest[key];self.guest[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):self.validate()
            self.guest[key]=old

    def test_changed_audited_runtime_or_update_receipt_is_fatal(self):
        cases=[('kernel','sha256','f'*64),('kernel','file_version','5.2.3790.5584'),
               ('activation','remaining_evaluation_period',180),('regional','culture','0407'),
               ('pending_reboot','pending_file_rename',True),('qga','state','Stopped'),
               ('r2','sm_serverr2',0),('r2','setup_receipt_sha256','f'*64),
               ('windows_update','receipt_sha256','f'*64)]
        for section,key,value in cases:
            old=self.guest[section][key];self.guest[section][key]=value
            with self.subTest(section=section,key=key),self.assertRaises(ValueError):self.validate()
            self.guest[section][key]=old
        self.guest['hotfix_ids'].append('KB1234567')
        with self.assertRaises(ValueError):self.validate()

    def test_cleanup_is_measured_and_must_be_complete(self):
        for key,value in [('answer_files',['C:\\Sysprep\\Sysprep.inf']),('default_password_present',True),
                          ('auto_admin_logon','1'),('resume_task_present',True)]:
            old=self.guest['cleanup'][key];self.guest['cleanup'][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):self.validate()
            self.guest['cleanup'][key]=old
        self.first['cleanup']['resume_task_present']=True
        with self.assertRaisesRegex(ValueError,'first-boot'):self.validate()

    def test_first_boot_cannot_claim_another_source_or_missing_setup(self):
        for key,value in [('source_sid',NEW_SID),('source_audit_sha256','f'*64),('boot_time',BOOT),
                          ('source_boot',NEW_BOOT),('mini_setup',1),('system_setup',None),('passed',False)]:
            old=self.first[key];self.first[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):self.validate()
            self.first[key]=old

    def test_explicit_pending_minisetup_waits_but_invalid_state_fails(self):
        self.status.update(stage='sealed',system_setup=1,mini_setup=1,first_boot_receipt_present=False,operation_lock_present=True)
        self.assertFalse(clone.clone_ready(self.status,self.plan,self.source))
        for key,value in [('stage','ready'),('mini_setup',None),('operation_lock_present',None),('manifest_sha256','f'*64)]:
            old=self.status[key];self.status[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):clone.clone_ready(self.status,self.plan,self.source)
            self.status[key]=old

    def test_source_audit_recomputed_and_normal_reboot_required(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);s=self.source
            for name,key in [('audit.json','audit_bytes'),('audit-inventory.json','inventory_bytes'),('audit-windows-update.json','wu_bytes'),('r2-install.json','r2_bytes'),('driver-install.json','driver_bytes'),('r2-payload.json','r2_payload_bytes')]:
                (root/name).write_bytes(s[key])
            (root/'service-nt5.json').write_text(json.dumps(s['journal']))
            before=copy.deepcopy(s['audit']);before['os']['boot_time']='20261202180000.000000-480'
            (root/'audit-before-final-reboot.json').write_text(json.dumps(before))
            checked=clone.source_evidence(root,self.plan,9213,'test-node')
            self.assertEqual(checked['audit_sha256'],s['audit_sha256'])
            self.assertEqual(checked['journal_sha256'],nt5.digest((root/'service-nt5.json').read_bytes()))
            before['os']['boot_time']=BOOT
            (root/'audit-before-final-reboot.json').write_text(json.dumps(before))
            with self.assertRaisesRegex(ValueError,'normal reboot'):clone.source_evidence(root,self.plan,9213,'test-node')
            (root/'audit-inventory.json').write_text('{}')
            with self.assertRaises(ValueError):clone.source_evidence(root,self.plan,9213,'test-node')


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.output=Path(self.temp.name)/'clone-audit.json'
        self.template=9213;self.node='test-node'
        self.plan,self.source,self.guest,self.first,self.status=evidence()
        self.exists=False;self.running=False;self.name=None;self.description=None;self.calls=[]
        self.mutate_identity=False;self.fail_delete=False;self.source_changed=False
        self.hardware=dict(bios='seabios',ostype='w2k3',machine='pc',ide0='local:base-9213-disk-0',net0='e1000=AA:BB:CC:DD:EE:FF')
        self.master=dict(self.hardware,template=1,name='moxpack-server2003r2',tags='moxpack;server2003r2')
        self.files={'inventory.json':json.dumps(self.guest).encode(),'first-boot.json':json.dumps(self.first).encode(),
                    'audit.json':self.source['audit_bytes'],'windows-update.json':self.source['wu_bytes'],
                    'seal-request.json':self.source['seal_bytes'],'r2-install.json':self.source['r2_bytes'],'driver-install.json':self.source['driver_bytes'],'r2-payload.json':self.source['r2_payload_bytes']}

    def api(self,config,method,path,data=None):
        self.calls.append((method,path,data))
        if method=='GET' and path=='/cluster/resources?type=vm':return [{'vmid':9215}] if self.exists else []
        self.assertTrue(path.startswith('/nodes/'+self.node+'/qemu/'), path)
        if method=='GET' and path.endswith('/'+str(self.template)+'/config'):
            return dict(self.master,description='changed') if self.source_changed and self.exists else self.master
        if method=='GET' and path.endswith('/'+str(self.template)+'/status/current'):return {'status':'stopped'}
        if method=='POST' and path.endswith('/'+str(self.template)+'/clone'):
            self.exists=True;self.name=data['name'];self.description=data['description'];return 'clone-task'
        if method=='GET' and path.endswith('/9215/config'):
            result=dict(self.hardware,name=self.name,description=self.description,ide0='local:vm-9215-disk-0')
            if self.mutate_identity:result['description']='Someone else owns this VM now'
            return result
        if method=='POST' and path.endswith('/status/start'):self.running=True;return 'start-task'
        if method=='GET' and path.endswith('/9215/status/current'):return {'status':'running' if self.running else 'stopped'}
        if method=='POST' and path.endswith('/status/stop'):self.running=False;return 'stop-task'
        if method=='DELETE':
            if self.fail_delete:raise RuntimeError('delete failed')
            self.exists=False;return 'delete-task'
        raise AssertionError((method,path,data))

    def owned(self,config,prefix,name,description):
        result=self.api(config,'GET',prefix+'/config')
        if result['name']!=name or result['description']!=description:raise RuntimeError('identity changed')
        return result

    def action(self,config,prefix,action,deadline,**kwargs):
        if action=='status':return self.status
        if action=='inventory':return self.guest
        raise AssertionError('Unexpected mutation '+action)

    def run_verify(self,action=None,actual_source=False,**kwargs):
        source_options = {'wraps': clone.source_evidence} if actual_source else {'return_value': self.source}
        with patch.object(clone,'load_plan',return_value=self.plan) as plan_loader,\
             patch.object(clone,'source_evidence',**source_options) as source_reader,\
             patch.object(clone,'reserved_vmids',return_value=({},9215)),patch.object(clone,'request',side_effect=self.api),\
             patch.object(clone,'require_identity',side_effect=self.owned),patch.object(clone,'wait_task'),\
             patch.object(clone,'guest_action',side_effect=action or self.action),\
             patch.object(clone,'read_guest_file',side_effect=lambda c,p,n:self.files[n]):
            self.plan_loader,self.source_reader=plan_loader,source_reader
            return clone.verify({'proxmox_node':self.node},self.template,self.output,**kwargs)

    def test_success_removes_owned_clone_and_never_mutates_master(self):
        result=self.run_verify()
        self.assertTrue(result['passed']);self.assertTrue(result['clone_removed']);self.assertFalse(self.exists)
        self.assertTrue(result['sysprep_completion_verified']);self.assertTrue(result['source_unchanged'])
        master_mutations=[(method,path) for method,path,_ in self.calls if method!='GET' and '/9213/' in path]
        self.assertEqual(master_mutations,[('POST','/nodes/test-node/qemu/9213/clone')])
        self.assertEqual([x[2] for x in self.calls if x[0]=='DELETE'],[None])
        self.assertEqual(result['origin'], {'node':'test-node','vmid':9213,
                         'source_run':str(self.output.parent.resolve()),'journal_sha256':self.source['journal_sha256']})
        self.assertEqual(result['destination'], {'node':'test-node','vmid':9213,'identity':self.master})

    def restored_fixture(self):
        source_run=Path(self.temp.name)/'retained-original-run'
        original=write_source(source_run,self.source)
        self.output=Path(self.temp.name)/'target-results'/'restored-clone.json'
        self.template=9313;self.node='target-node'
        self.master.update(name='moxpack-server2003r2-5.2.3790.5583-target-node',
                           ide0='target-storage:base-9313-disk-0')
        return source_run,original

    def test_restored_template_uses_unchanged_origin_and_separate_output(self):
        source_run,original=self.restored_fixture()
        result=self.run_verify(actual_source=True,source_run=source_run,origin_node='test-node',origin_vmid=9213)
        self.assertTrue(result['passed']);self.assertTrue(result['clone_removed'])
        self.source_reader.assert_called_once_with(source_run.resolve(),self.plan,9213,'test-node')
        self.plan_loader.assert_called_once_with(source_run.resolve()/'nt5/manifest.json',
            source_run.resolve()/'nt5/rendered/overlay/$OEM$/$1/Moxpack/bootstrap.ini')
        self.assertEqual(result['origin'],{'node':'test-node','vmid':9213,'source_run':str(source_run.resolve()),
                         'journal_sha256':nt5.digest(original['service-nt5.json'])})
        self.assertEqual(result['destination'],{'node':'target-node','vmid':9313,'identity':self.master})
        self.assertEqual(result['template_vmid'],9313);self.assertEqual(result['node'],'target-node')
        self.assertEqual({p.name:p.read_bytes() for p in source_run.iterdir()},original)
        self.assertEqual(Path(result['evidence_directory']).parent,self.output.parent)
        self.assertEqual(self.output.stat().st_mode & 0o077,0)
        self.assertEqual(Path(result['evidence_directory']).stat().st_mode & 0o077,0)
        self.assertEqual([(method,path) for method,path,_ in self.calls if method!='GET' and '/9313/' in path],
                         [('POST','/nodes/target-node/qemu/9313/clone')])

    def test_restored_template_without_origin_mapping_fails_before_api(self):
        source_run,original=self.restored_fixture()
        with self.assertRaisesRegex(ValueError,'source servicing provenance'):
            self.run_verify(actual_source=True,source_run=source_run)
        self.assertEqual(self.calls,[]);self.assertFalse(self.output.parent.exists())
        self.assertEqual({p.name:p.read_bytes() for p in source_run.iterdir()},original)

    def test_separate_source_directory_keeps_default_origin_for_original_template(self):
        source_run=Path(self.temp.name)/'retained-original-run'
        original=write_source(source_run,self.source)
        self.output=Path(self.temp.name)/'checks'/'original-template.json'
        result=self.run_verify(actual_source=True,source_run=source_run)
        self.assertTrue(result['passed']);self.assertTrue(result['clone_removed'])
        self.assertEqual(result['origin']['node'],self.node)
        self.assertEqual(result['origin']['vmid'],self.template)
        self.assertEqual({p.name:p.read_bytes() for p in source_run.iterdir()},original)

    def test_wrong_explicit_origin_cannot_relabel_the_original_journal(self):
        source_run,original=self.restored_fixture()
        for node,vmid in [('other-node',9213),('test-node',9214),('target-node',9313)]:
            with self.subTest(node=node,vmid=vmid),self.assertRaisesRegex(ValueError,'source servicing provenance'):
                self.run_verify(actual_source=True,source_run=source_run,origin_node=node,origin_vmid=vmid)
        self.assertEqual(self.calls,[]);self.assertFalse(self.output.parent.exists())
        self.assertEqual({p.name:p.read_bytes() for p in source_run.iterdir()},original)

    def test_origin_parameters_must_be_paired_and_valid_before_source_reads(self):
        cases=[{'origin_node':'test-node'},{'origin_vmid':9213},
               {'origin_node':'../node','origin_vmid':9213}, {'origin_node':'','origin_vmid':9213},
               {'origin_node':'test-node','origin_vmid':True}, {'origin_node':'test-node','origin_vmid':99},
               {'origin_node':'test-node','origin_vmid':1000000000}]
        for values in cases:
            with self.subTest(values=values),self.assertRaises(ValueError):self.run_verify(**values)
            self.plan_loader.assert_not_called();self.source_reader.assert_not_called()
        self.assertEqual(self.calls,[])

    def test_restored_clone_must_still_match_original_guest_evidence(self):
        source_run,original=self.restored_fixture()
        self.files['windows-update.json']=b'changed receipt'
        with self.assertRaisesRegex(ValueError,'source evidence changed'):
            self.run_verify(actual_source=True,source_run=source_run,origin_node='test-node',origin_vmid=9213)
        result=json.loads(self.output.read_text())
        self.assertFalse(result['passed']);self.assertTrue(result['clone_removed'])
        self.assertEqual({p.name:p.read_bytes() for p in source_run.iterdir()},original)

    def test_restored_destination_identity_must_remain_unchanged(self):
        source_run,_=self.restored_fixture();self.source_changed=True
        with self.assertRaisesRegex(ValueError,'source template changed'):
            self.run_verify(actual_source=True,source_run=source_run,origin_node='test-node',origin_vmid=9213)
        result=json.loads(self.output.read_text())
        self.assertFalse(result['passed']);self.assertTrue(result['clone_removed'])
        self.assertNotIn('description',result['destination']['identity'])

    def test_cli_passes_source_run_and_origin_separately_from_destination(self):
        config={'proxmox_node':'target-node'}
        with patch.object(clone,'load_config',return_value=config),patch.object(clone,'verify',
             return_value={'passed':True,'template_vmid':9313,'clone_removed':True}) as verify,patch('builtins.print'):
            clone.main(['--config','private.json','--template','9313','--output','checks/target.json',
                        '--source-run','original-run','--origin-node','test-node','--origin-vmid','9213'])
        verify.assert_called_once_with(config,9313,Path('checks/target.json'),
             source_run=Path('original-run'),origin_node='test-node',origin_vmid=9213)

    def test_occupied_id_never_reused(self):
        self.exists=True
        with self.assertRaisesRegex(ValueError,'occupied'):self.run_verify()
        self.assertFalse(any(method!='GET' for method,_,_ in self.calls))

    def test_generic_guest_failure_is_fatal_and_retains_diagnostics(self):
        error=clone.GuestAuditError('guest failed',{'exited':True,'exitcode':1,'err-data':'actual guest diagnostic'})
        with self.assertRaises(clone.GuestAuditError):self.run_verify(action=lambda *a,**kw:(_ for _ in ()).throw(error))
        record=json.loads(self.output.read_text());self.assertFalse(record['passed']);self.assertTrue(record['clone_removed'])
        self.assertEqual(record['guest_execution_error']['err-data'],'actual guest diagnostic')

    def test_identity_change_refuses_cleanup(self):
        def changed(*args,**kwargs):self.mutate_identity=True;raise RuntimeError('failure after ownership changed')
        with self.assertRaises(RuntimeError):self.run_verify(action=changed)
        self.assertTrue(self.exists);self.assertFalse(any(method in ('DELETE',) or path.endswith('/status/stop') for method,path,_ in self.calls))
        self.assertIn('cleanup_error',json.loads(self.output.read_text()))

    def test_cleanup_failure_invalidates_success(self):
        self.fail_delete=True
        with self.assertRaisesRegex(RuntimeError,'cleanup failed'):self.run_verify()
        record=json.loads(self.output.read_text());self.assertFalse(record['passed']);self.assertIn('cleanup_error',record)

    def test_source_change_or_corrupted_source_receipt_blocks_acceptance(self):
        self.files['audit.json']=b'changed'
        with self.assertRaisesRegex(ValueError,'source evidence changed'):self.run_verify()
        self.assertTrue(json.loads(self.output.read_text())['clone_removed'])

    def test_existing_receipt_is_never_overwritten(self):
        self.output.write_text('earlier failure')
        with self.assertRaisesRegex(ValueError,'Preserve earlier'):self.run_verify()
        self.assertEqual(self.output.read_text(),'earlier failure');self.assertEqual(self.calls,[])

    def test_attached_master_installation_media_blocks_clone_creation(self):
        self.master['ide2']='local:iso/private-unattended.iso,media=cdrom'
        with self.assertRaisesRegex(ValueError,'installation media remains attached'):self.run_verify()
        self.assertFalse(any(method!='GET' for method,_,_ in self.calls))

    def test_attached_clone_media_blocks_boot_and_is_safely_removed(self):
        self.hardware['sata1']='local:iso/private-unattended.iso,media=cdrom'
        with self.assertRaisesRegex(ValueError,'installation media remains attached'):self.run_verify()
        self.assertFalse(any(path.endswith('/status/start') for _,path,_ in self.calls))
        self.assertTrue(json.loads(self.output.read_text())['clone_removed'])

    def test_empty_cd_drive_is_allowed_but_all_mounted_cd_ports_are_rejected(self):
        for port in ['ide2','sata1','scsi2','virtio3']:
            clone.require_hardware(dict(self.master,**{port:'none,media=cdrom'}))
            for value in ['local:iso/input.iso,media=cdrom', 'local:vm-9213-cloudinit,media=cdrom', 'cdrom']:
                with self.subTest(port=port,value=value),self.assertRaisesRegex(ValueError,'installation media remains attached'):
                    clone.require_hardware(dict(self.master,**{port:value}))


if __name__=='__main__':unittest.main()
