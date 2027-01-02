"""Integration tests with synthetic files; never use installed storage roles."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch, Mock

from jodata.execution import execute
from jodata.reference_checks import no_link_dir
from jodata.recovery_plan import recovery_plan


def fingerprint(info):
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def audit(stream,event,**fields):
    stream.write(json.dumps(dict(event=event,**fields))+"\n")
    stream.flush()
    os.fsync(stream.fileno())


@contextmanager
def scoped(root,folder,device):
    # Synthetic fixtures share a physical device. This is not a media-independence proof.
    assert folder.is_relative_to(root) and no_link_dir(folder)
    fd=os.open(folder,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        assert os.fstat(fd).st_dev==device
        yield fd
    finally:
        os.close(fd)


class ExecutionTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.reports=self.root/'reports';self.reports.mkdir()
        self.journals=self.reports/'journals';self.journals.mkdir()
        self.paths={}
        self.media={}
        for role in ('source','keeper_a','keeper_b'):
            p=self.root/role;p.mkdir()
            f=p/'fixture.txt';f.write_bytes(b'only synthetic test data')
            self.paths[role]=f
            self.media[role]=(p,'synthetic',p.stat().st_dev)
        self.src=self.paths['source']
        self.entry=dict(source_role='source',source=str(self.src),bytes=self.src.stat().st_size,
            allocated_bytes=self.src.stat().st_blocks*512,sha256=hashlib.sha256(self.src.read_bytes()).hexdigest(),
            copy_paths={r:str(p) for r,p in self.paths.items() if r!='source'},
            fingerprints={r:fingerprint(p.stat()) for r,p in self.paths.items()})
        self.entries=[self.entry]
        self.raw=json.dumps({'entries':self.entries}).encode()
        self.pin=hashlib.sha256(self.raw).hexdigest()
        self.prepared=self.reports/'manifest.json';self.prepared.write_bytes(self.raw)
        self.grant=(self.pin,self.raw)
        self.recovery={}
        self.strict=True
        self.health_state='HEALTHY'
        self.referenced=set()
        self.current=Mock(return_value=True)
        self.verify=Mock(side_effect=self.verify_entry)
        self.adapter=SimpleNamespace(
            approval=SimpleNamespace(read_envelope=lambda *a,**k:self.grant),
            approval_path=lambda r:self.journals/'approved.json',
            MAX_MANIFEST=512*1024,
            exact_plan=self.exact_plan,
            prepared_manifest_path=lambda r:self.prepared,
            read_private=lambda p,*a:p.read_bytes(),
            strict_mode=lambda *a:self.strict,
            io_reason=lambda:None,
            bv=SimpleNamespace(no_link_dir=no_link_dir),
            recovery_authority=lambda *a:self.recovery,
            effective_journal=lambda r,p,i,recovery:(recovery.get(i,p),self.receipt(recovery.get(i,p),i)),
            healthy_state='HEALTHY',
            verify_entry=self.verify,
            fresh_reference=lambda *a:{'found':self.referenced},
            current_reference=self.current,
            execution_reference_byte_budget=lambda p:512*1024**2,
            DEFAULT_REFERENCE_BYTES=512*1024**2,
            references=lambda *a,**kw:self.referenced,
            baseline=lambda *a:self.media,
            source_root=lambda r,p:self.media[r][0],
            audit=SimpleNamespace(inode_fields=fingerprint,audit=audit),
            autopilot=SimpleNamespace(scoped_directory=scoped),
            source_use_command=lambda p:['synthetic-probe',str(p)])
        self.probe=Mock(returncode=1,stderr=b'')
    def exact_plan(self,raw,pin):
        if raw!=self.raw or pin!=self.pin:raise ValueError('MANIFEST_PIN')
        return json.loads(raw)
    def verify_entry(self,e,*args):
        for r,p in self.paths.items():
            if fingerprint(p.lstat())!=e['fingerprints'][r] or hashlib.sha256(p.read_bytes()).hexdigest()!=e['sha256']:
                raise ValueError('FINGERPRINT_CHANGED')
        return e
    def receipt(self,pin=None,index=0):
        return self.journals/((pin or self.pin)+'.'+str(index)+'.jsonl')
    def events(self,pin=None):
        return [json.loads(l)['event'] for l in self.receipt(pin).read_text().splitlines()]
    def run_execute(self,progress=None):
        with patch('jodata.execution.subprocess.run',return_value=self.probe):
            return execute(self.reports,None,lambda:{r:{'state':self.health_state} for r in self.media},progress,adapter=self.adapter)
    def assert_keepers(self):
        for r in ('keeper_a','keeper_b'):
            self.assertEqual(self.paths[r].read_bytes(),b'only synthetic test data')
    def safe_abort(self):
        self.adapter.safe_retry_allowed=lambda *a:True
        self.current.side_effect=[True,False]
        state,info=self.run_execute()
        self.assertEqual(state,"WAIT_PROOF")
        self.assertEqual(info["diagnostic"]["code"],"FRESH_REFERENCE_CHANGED_AFTER_INTENT")
        self.assertEqual(self.events(),["INTENT","SAFE_ABORT"])
        self.assertTrue(self.src.exists());self.assert_keepers()
        self.current.side_effect=None
        return info,self.receipt().read_bytes()

    def test_safe_abort_retries_only_after_all_fresh_checks(self):
        info,old=self.safe_abort()
        self.verify.reset_mock();self.current.reset_mock()
        self.assertEqual(self.run_execute(info)[0],"DONE")
        self.verify.assert_called_once()
        self.assertEqual(self.current.call_count,2)
        self.assertEqual(self.events(),["INTENT","SAFE_ABORT","INTENT","REMOVED"])
        self.assertTrue(self.receipt().read_bytes().startswith(old))
        self.assertFalse(self.src.exists());self.assert_keepers()
        self.verify.reset_mock()
        self.assertEqual(self.run_execute()[0],"DONE");self.verify.assert_not_called()

    def test_safe_abort_does_not_ignore_reference_or_keeper_changes(self):
        info,old=self.safe_abort()
        self.referenced={str(self.src)}
        self.assertEqual(self.run_execute(info)[1]["blocked"],{"REFERENCE":1})
        self.referenced=set();self.paths["keeper_a"].write_text("different")
        self.assertEqual(self.run_execute(info)[1]["reason"],"FRESH_CONTENT_RECHECK_FAILED")
        self.assertTrue(self.src.exists());self.assertEqual(self.receipt().read_bytes(),old)

    def test_bare_old_intent_with_diagnostic_stays_blocked(self):
        self.current.side_effect=[True,False]
        _,info=self.run_execute()
        old=self.receipt().read_bytes()
        self.adapter.safe_retry_allowed=lambda *a:True
        self.verify.reset_mock()
        self.assertEqual(self.run_execute(info)[1]["blocked"],{"INTERRUPTED_RECEIPT":1})
        self.verify.assert_not_called()
        self.assertEqual(self.receipt().read_bytes(),old);self.assertTrue(self.src.exists())

    def test_safe_abort_retry_limit_and_manual_recovery(self):
        self.safe_abort()
        for _ in range(3):
            self.current.side_effect=[True,False]
            self.assertEqual(self.run_execute()[0],"WAIT_PROOF")
        old=self.receipt().read_bytes()
        self.assertEqual(self.events(),["INTENT","SAFE_ABORT"]*3+["INTENT"])
        self.assertEqual(self.run_execute()[1]["blocked"],{"INTERRUPTED_RECEIPT":1})
        manifest=json.dumps(dict(schema="jodata-duplicate-recovery-v1",original_manifest_sha256=self.pin,
            entries=[dict(index=0,intent_sha256=hashlib.sha256(old).hexdigest())])).encode()
        new=hashlib.sha256(manifest).hexdigest()
        self.recovery=recovery_plan(manifest,new,self.pin,self.entries,
                        lambda *a:(old,[json.loads(line) for line in old.splitlines()]))
        self.current.side_effect=None
        self.assertEqual(self.run_execute()[0],"DONE")
        self.assertEqual(self.receipt().read_bytes(),old)
        self.assertEqual(self.events(new),["INTENT","REMOVED"])

    def test_safe_abort_no_retry_on_malformed_marker_or_wrong_binding(self):
        _,old=self.safe_abort()
        for raw in (old[:-1],old.replace(b"REFERENCE_CHANGED_BEFORE_UNLINK",b"UNKNOWN"),
                    old.replace(b'"index": 0',b'"index": false'),old+old):
            with self.subTest(raw=raw):
                self.receipt().write_bytes(raw)
                self.assertEqual(self.run_execute()[1]["blocked"],{"INTERRUPTED_RECEIPT":1})
                self.assertEqual(self.receipt().read_bytes(),raw);self.assertTrue(self.src.exists())

    def test_safe_abort_hardlinked_journal_cannot_be_appended(self):
        _,old=self.safe_abort()
        self.receipt().chmod(0o600)
        os.link(self.receipt(),self.journals/"alias")
        state,info=self.run_execute()
        self.assertEqual(state,"WAIT_PROOF")
        self.assertTrue(self.src.exists());self.assertEqual(self.receipt().read_bytes(),old)

    def test_safe_abort_retry_write_failure_after_unlink_is_ambiguous(self):
        _,old=self.safe_abort()
        def fail(stream,event,**kw):
            if event=="REMOVED":raise OSError("synthetic result failure")
            audit(stream,event,**kw)
        self.adapter.audit.audit=fail
        state,info=self.run_execute()
        self.assertEqual(state,"WAIT_PROOF")
        self.assertEqual(self.events(),["INTENT","SAFE_ABORT","INTENT"])
        self.assertFalse(self.src.exists());self.assert_keepers()
        self.assertEqual(self.run_execute(info)[1]["blocked"],{"INTERRUPTED_RECEIPT":1})

    def test_safe_abort_cannot_run_without_current_exact_approval(self):
        _,old=self.safe_abort()
        self.grant=None
        self.assertEqual(self.run_execute()[0],"WAIT_APPROVAL")
        self.assertTrue(self.src.exists());self.assertEqual(self.receipt().read_bytes(),old)

    def test_exact_grant_and_real_unlink(self):
        state,info=self.run_execute()
        self.assertEqual((state,info['removed']),('DONE',1))
        self.assertFalse(self.src.exists());self.assert_keepers()
        self.assertEqual(self.events(),['INTENT','REMOVED'])
        old=self.receipt().read_bytes();self.verify.reset_mock()
        self.assertEqual(self.run_execute()[0],'DONE')
        self.verify.assert_not_called();self.assertEqual(self.receipt().read_bytes(),old)
    def test_no_grant(self):
        self.grant=None
        self.assertEqual(self.run_execute()[0],'WAIT_APPROVAL')
        self.assertTrue(self.src.exists());self.assertFalse(self.receipt().exists())
    def test_prepared_manifest_mismatch(self):
        self.prepared.write_text('different')
        with self.assertRaisesRegex(ValueError,'APPROVAL_NOT_PREPARED_MANIFEST'):self.run_execute()
        self.assertTrue(self.src.exists())
    def test_unhealthy_media_blocks(self):
        self.health_state='UNKNOWN'
        state,info=self.run_execute()
        self.assertEqual((state,info['blocked']),('WAIT_PROOF',{'HEALTH':1}))
        self.assertTrue(self.src.exists());self.assertFalse(self.receipt().exists())
    def test_changed_content_blocks(self):
        self.paths['keeper_a'].write_text('different')
        state,info=self.run_execute()
        self.assertEqual((state,info['reason']),('WAIT_PROOF','FRESH_CONTENT_RECHECK_FAILED'))
        self.assertTrue(self.src.exists())
    def test_busy_source(self):
        self.probe.returncode=0
        state,info=self.run_execute()
        self.assertEqual(info['diagnostic']['code'],'SOURCE_BUSY_OR_CHANGED')
        self.assertTrue(self.src.exists());self.assertFalse(self.receipt().exists())
    def test_reference_blocks(self):
        self.referenced={str(self.src)}
        state,info=self.run_execute()
        self.assertEqual((state,info['blocked']),('WAIT_PROOF',{'REFERENCE':1}))
        self.assertTrue(self.src.exists())
    def test_reference_before_intent(self):
        self.current.return_value=False
        state,info=self.run_execute()
        self.assertEqual(info['diagnostic']['code'],'FRESH_REFERENCE_CHANGED')
        self.assertTrue(self.src.exists());self.assertFalse(self.receipt().exists())
    def test_reference_after_intent_preserves_source_and_blocks_replay(self):
        self.current.side_effect=[True,False]
        state,info=self.run_execute()
        self.assertEqual(info['diagnostic']['code'],'FRESH_REFERENCE_CHANGED_AFTER_INTENT')
        self.assertEqual(self.events(),['INTENT'])
        old=self.receipt().read_bytes()
        self.assertEqual(self.run_execute()[1]['blocked'],{'INTERRUPTED_RECEIPT':1})
        self.assertTrue(self.src.exists());self.assertEqual(self.receipt().read_bytes(),old)
    def test_interrupted_receipt_diagnosis_survives_later_ticks(self):
        self.current.side_effect=[True,False]
        state,info=self.run_execute()
        self.assertEqual(state,'WAIT_PROOF')
        first=info['interrupted_receipts'][0]
        self.assertEqual(first['state'],'INTENT_ONLY')
        self.assertEqual(first['attempt'],'original')
        self.assertEqual(first['diagnostic']['code'],'FRESH_REFERENCE_CHANGED_AFTER_INTENT')
        old=self.receipt().read_bytes()
        for _ in range(3):
            state,info=self.run_execute(info)
            self.assertEqual(state,'WAIT_PROOF')
            self.assertEqual(info['interrupted_receipts'],[first])
        self.assertTrue(self.src.exists());self.assertEqual(self.receipt().read_bytes(),old)
        self.assert_keepers()

    def test_io_wait_preserves_but_does_not_refresh_receipt_observation(self):
        self.current.side_effect=[True,False]
        _,info=self.run_execute()
        first=info['interrupted_receipts']
        self.assertTrue(info['interrupted_receipts_fresh'])
        self.adapter.io_reason=lambda:'IO_PRESSURE'
        with patch.object(self.adapter,'read_private',wraps=self.adapter.read_private) as read:
            state,waiting=self.run_execute(info)
            self.assertEqual(state,'WAIT_RESOURCES')
            self.assertEqual(waiting['interrupted_receipts'],first)
            self.assertFalse(waiting['interrupted_receipts_fresh'])
            self.assertEqual([x.args[0] for x in read.call_args_list],[self.prepared])
        self.adapter.io_reason=lambda:None
        state,info=self.run_execute(waiting)
        self.assertEqual(state,'WAIT_PROOF')
        self.assertEqual(info['interrupted_receipts'],first)
        self.assertTrue(info['interrupted_receipts_fresh'])
        self.assertTrue(self.src.exists())

    def _assert_directory_diagnosis_survives(self,error):
        @contextmanager
        def fail_journal_sync(root,folder,device):
            if folder == self.journals:
                raise error
            with scoped(root,folder,device) as fd:
                yield fd
        with patch.object(self.adapter.autopilot,"scoped_directory",fail_journal_sync):
            state,first=self.run_execute()
        self.assertEqual(state,'WAIT_PROOF')
        expected=first['interrupted_receipts'][0]
        self.assertEqual(expected['diagnostic']['code'],str(error))
        self.assertEqual(expected['diagnostic']['phase'],'INTENT_DIRECTORY_SYNC')
        self.assertEqual(self.events(),['INTENT'])
        old=self.receipt().read_bytes()
        self.verify.reset_mock()
        # Test both ordinary continuation and independent stale wait paths.
        state,ordinary=self.run_execute(first)
        self.assertEqual(state,'WAIT_PROOF')
        self.assertEqual(ordinary['interrupted_receipts'],[expected])
        self.adapter.io_reason=lambda:'IO_PRESSURE'
        state,waiting=self.run_execute(first)
        self.assertEqual(state,'WAIT_RESOURCES')
        self.assertFalse(waiting['interrupted_receipts_fresh'])
        self.assertEqual(waiting['interrupted_receipts'],[expected])
        self.adapter.io_reason=lambda:None
        state,rechecked=self.run_execute(waiting)
        self.assertEqual(state,'WAIT_PROOF')
        self.assertTrue(rechecked['interrupted_receipts_fresh'])
        self.assertEqual(rechecked['interrupted_receipts'],[expected])
        self.verify.assert_not_called()
        self.assertEqual(self.receipt().read_bytes(),old)
        self.assertEqual(self.src.read_bytes(),b'only synthetic test data')
        self.assert_keepers()

    def test_directory_device_changed_diagnosis_retained(self):
        self._assert_directory_diagnosis_survives(OSError("directory device changed"))

    def test_invalid_directory_scope_diagnosis_retained(self):
        self._assert_directory_diagnosis_survives(ValueError("Invalid directory scope"))

    def test_unrecognized_diagnostic_text_dropped_in_both_paths(self):
        self.current.side_effect=[True,False]
        _,info=self.run_execute()
        row=info['interrupted_receipts'][0]
        row['diagnostic']['code']="unrecognized private diagnostic"
        self.adapter.io_reason=lambda:'IO_PRESSURE'
        state,waiting=self.run_execute(info)
        self.assertEqual(state,'WAIT_RESOURCES')
        self.assertNotIn('diagnostic',waiting['interrupted_receipts'][0])
        self.adapter.io_reason=lambda:None
        state,ordinary=self.run_execute(info)
        self.assertEqual(state,'WAIT_PROOF')
        self.assertNotIn('diagnostic',ordinary['interrupted_receipts'][0])
        self.assertTrue(self.src.exists())

    def test_mismatched_progress_manifest_cannot_attribute_diagnostic(self):
        self.current.side_effect=[True,False]
        _,info=self.run_execute()
        state,info=self.run_execute(info|{'manifest_sha256':'c'*64})
        self.assertEqual(state,'WAIT_PROOF')
        self.assertNotIn('diagnostic',info['interrupted_receipts'][0])
        self.assertTrue(self.src.exists())

    def test_interrupted_recovery_is_distinguished_without_replay(self):
        event=dict(event='INTENT',manifest_sha256=self.pin,index=0)
        self.receipt().write_text(json.dumps(event)+'\n')
        new='b'*64
        self.recovery={0:new}
        self.receipt(new).write_text(json.dumps(event|{'manifest_sha256':new})+'\n')
        old=self.receipt(new).read_bytes()
        state,info=self.run_execute()
        self.assertEqual((state,info['removed']),('WAIT_PROOF',0))
        row=info['interrupted_receipts'][0]
        self.assertEqual((row['index'],row['attempt'],row['state']),(0,'recovery','INTENT_ONLY'))
        self.assertNotIn('diagnostic',row)
        self.assertEqual(self.receipt(new).read_bytes(),old)
        self.verify.assert_not_called();self.assertTrue(self.src.exists())

    def test_changed_journal_drops_stale_diagnosis(self):
        self.current.side_effect=[True,False]
        _,info=self.run_execute()
        self.receipt().write_bytes(b'{broken')
        state,info=self.run_execute(info)
        self.assertEqual(state,'WAIT_PROOF')
        row=info['interrupted_receipts'][0]
        self.assertEqual(row['state'],'INVALID_RECEIPT')
        self.assertNotIn('diagnostic',row)
        self.assertTrue(self.src.exists())

    def test_changed_source_during_final_reference_check(self):
        def changed(*args):
            if self.current.call_count==2:self.src.write_text('replacement')
            return True
        self.current.side_effect=changed
        state,info=self.run_execute()
        self.assertEqual(info['diagnostic']['code'],'LAST_IDENTITY_CHANGED')
        self.assertEqual(self.src.read_text(),'replacement');self.assertEqual(self.events(),['INTENT'])
    def test_recovery_requires_new_pin_and_strict_proof(self):
        event=dict(event='INTENT',manifest_sha256=self.pin,index=0)
        old=(json.dumps(event)+'\n').encode();self.receipt().write_bytes(old)
        raw=json.dumps(dict(schema='jodata-duplicate-recovery-v1',original_manifest_sha256=self.pin,
            entries=[dict(index=0,intent_sha256=hashlib.sha256(old).hexdigest())])).encode()
        new=hashlib.sha256(raw).hexdigest()
        self.recovery=recovery_plan(raw,new,self.pin,self.entries,lambda *a:(old,[event]))
        self.strict=False
        with self.assertRaisesRegex(ValueError,'RECOVERY_REQUIRES_STRICT_REFERENCE'):self.run_execute()
        self.strict=True
        self.assertEqual(self.run_execute()[0],'DONE')
        self.assertFalse(self.src.exists());self.assertEqual(self.receipt().read_bytes(),old)
        self.assertEqual(self.events(new),['INTENT','REMOVED']);self.assert_keepers()
    def test_result_write_failure_never_counts_removal_or_replays(self):
        def fail(stream,event,**kw):
            if event=='REMOVED':raise OSError('synthetic journal failure')
            audit(stream,event,**kw)
        self.adapter.audit.audit=fail
        state,info=self.run_execute()
        self.assertEqual((state,info['removed']),('WAIT_PROOF',0))
        self.assertFalse(self.src.exists());self.assertEqual(self.events(),['INTENT'])
        self.assertEqual(self.run_execute()[1]['blocked'],{'INTERRUPTED_RECEIPT':1})
        self.assert_keepers()
