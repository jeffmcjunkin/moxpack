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
from test_service_nt5 import fixture, BOOT, SID

NEW_BOOT = '20261204180000.000000-480'
NEW_SID = 'S-1-5-21-444-555-666'


def evidence():
    plan, original, wu = fixture()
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
                inventory=original,inventory_bytes=original_bytes,wu=wu,wu_bytes=wu_bytes,
                seal=seal,seal_bytes=seal_bytes,journal=journal)
    guest=copy.deepcopy(original)
    guest.update(stage='first-boot-complete',machine_sid=NEW_SID,boot_time=NEW_BOOT)
    guest['cleanup'].update(answer_files=[],resume_task_present=False)
    first=dict(schema_version=1,profile_id='server2003r2',action='resume',stage='first-boot',passed=True,
               manifest_sha256=plan['manifest_sha256'],machine_sid=NEW_SID,source_sid=SID,
               boot_time=NEW_BOOT,source_boot=BOOT,source_audit_sha256=source['audit_sha256'],
               system_setup=0,mini_setup=0,cleanup=copy.deepcopy(guest['cleanup']))
    status=dict(schema_version=1,profile_id='server2003r2',action='status',manifest_sha256=plan['manifest_sha256'],
                stage='first-boot-complete',boot_time=NEW_BOOT,system_setup=0,mini_setup=0,
                first_boot_receipt_present=True,operation_lock_present=False)
    return plan,source,guest,first,status


class ValidationTests(unittest.TestCase):
    def setUp(self): self.plan,self.source,self.guest,self.first,self.status=evidence()

    def validate(self): return clone.validate_clone(self.guest,self.first,self.plan,self.source)

    def test_source_bound_fresh_clone_passes(self):
        result=self.validate()
        self.assertEqual(result['os']['machine_sid'],NEW_SID)
        self.assertTrue(clone.clone_ready(self.status,self.plan,self.source))

    def test_same_sid_or_boot_is_fatal(self):
        for key,value in [('machine_sid',SID),('boot_time',BOOT),('stage','ready'),('patch_index',1)]:
            old=self.guest[key];self.guest[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):self.validate()
            self.guest[key]=old

    def test_changed_audited_runtime_or_update_receipt_is_fatal(self):
        cases=[('kernel','sha256','f'*64),('kernel','file_version','5.2.3790.5584'),
               ('activation','remaining_evaluation_period',180),('regional','culture','0407'),
               ('pending_reboot','pending_file_rename',True),('qga','state','Stopped'),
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
            for name,key in [('audit.json','audit_bytes'),('audit-inventory.json','inventory_bytes'),('audit-windows-update.json','wu_bytes')]:
                (root/name).write_bytes(s[key])
            (root/'service-nt5.json').write_text(json.dumps(s['journal']))
            before=copy.deepcopy(s['audit']);before['os']['boot_time']='20261202180000.000000-480'
            (root/'audit-before-final-reboot.json').write_text(json.dumps(before))
            checked=clone.source_evidence(root,self.plan,9213,'test-node')
            self.assertEqual(checked['audit_sha256'],s['audit_sha256'])
            before['os']['boot_time']=BOOT
            (root/'audit-before-final-reboot.json').write_text(json.dumps(before))
            with self.assertRaisesRegex(ValueError,'normal reboot'):clone.source_evidence(root,self.plan,9213,'test-node')
            (root/'audit-inventory.json').write_text('{}')
            with self.assertRaises(ValueError):clone.source_evidence(root,self.plan,9213,'test-node')


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.output=Path(self.temp.name)/'clone-audit.json'
        self.plan,self.source,self.guest,self.first,self.status=evidence()
        self.exists=False;self.running=False;self.name=None;self.description=None;self.calls=[]
        self.mutate_identity=False;self.fail_delete=False;self.source_changed=False
        self.hardware=dict(bios='seabios',ostype='w2k3',machine='pc',ide0='local:base-9213-disk-0',net0='e1000=AA:BB:CC:DD:EE:FF')
        self.master=dict(self.hardware,template=1,name='moxpack-server2003r2',tags='moxpack;server2003r2')
        self.files={'inventory.json':json.dumps(self.guest).encode(),'first-boot.json':json.dumps(self.first).encode(),
                    'audit.json':self.source['audit_bytes'],'windows-update.json':self.source['wu_bytes'],
                    'seal-request.json':self.source['seal_bytes']}

    def api(self,config,method,path,data=None):
        self.calls.append((method,path,data))
        if method=='GET' and path=='/cluster/resources?type=vm':return [{'vmid':9215}] if self.exists else []
        if method=='GET' and path.endswith('/9213/config'):
            return dict(self.master,description='changed') if self.source_changed and self.exists else self.master
        if method=='GET' and path.endswith('/9213/status/current'):return {'status':'stopped'}
        if method=='POST' and path.endswith('/9213/clone'):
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

    def run_verify(self,action=None):
        with patch.object(clone,'load_plan',return_value=self.plan),patch.object(clone,'source_evidence',return_value=self.source),\
             patch.object(clone,'reserved_vmids',return_value=({},9215)),patch.object(clone,'request',side_effect=self.api),\
             patch.object(clone,'require_identity',side_effect=self.owned),patch.object(clone,'wait_task'),\
             patch.object(clone,'guest_action',side_effect=action or self.action),\
             patch.object(clone,'read_guest_file',side_effect=lambda c,p,n:self.files[n]):
            return clone.verify({'proxmox_node':'test-node'},9213,self.output)

    def test_success_removes_owned_clone_and_never_mutates_master(self):
        result=self.run_verify()
        self.assertTrue(result['passed']);self.assertTrue(result['clone_removed']);self.assertFalse(self.exists)
        self.assertTrue(result['sysprep_completion_verified']);self.assertTrue(result['source_unchanged'])
        master_mutations=[(method,path) for method,path,_ in self.calls if method!='GET' and '/9213/' in path]
        self.assertEqual(master_mutations,[('POST','/nodes/test-node/qemu/9213/clone')])
        self.assertEqual([x[2] for x in self.calls if x[0]=='DELETE'],[None])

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
