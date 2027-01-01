"""Synthetic approval replay, execution blocking and cycle completion."""
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import dubletten_zyklen as cycles
import genehmigte_dublettencharge as batch
from jodata_core import execution


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class RepeatedDuplicateRecoveryTests(unittest.TestCase):
    def setUp(self):
        temp=TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.folder=batch.approval_path(self.root).parent
        self.folder.mkdir(mode=0o700)
        self.original=digest(b'original')
        self.entries=[{'allocated_bytes':8,'source':'synthetic-a'},
                      {'allocated_bytes':16,'source':'synthetic-b'}]
        self.envelopes={}
        self.attempts={}
        self.previous=None
        self.count=0
        for target,name,func in ((batch.approval,'read_envelope',self.envelope),
                                 (batch,'journal_events',self.events),
                                 (batch,'read_private',lambda path,*args:path.read_bytes()),
                                 (batch,'exact_plan',lambda raw,pin:{'entries':self.entries})):
            mock=patch.object(target,name,side_effect=func)
            mock.start()
            self.addCleanup(mock.stop)
        self.put_envelope(batch.approval_path(self.root),self.original,b'original')
        (self.root/cycles.MANIFEST).write_bytes(b'original')

    def envelope(self,path,**kwargs):
        return self.envelopes.get(path)

    def put_envelope(self,path,pin,raw):
        path.write_bytes(raw)
        self.envelopes[path]=(pin,raw)

    def events(self,path,pin,index):
        raw=path.read_bytes()
        return raw,[json.loads(line) for line in raw.splitlines()]

    def receipt(self,pin,index,removed=False):
        event={'event':'INTENT','manifest_sha256':pin,'index':index}
        records=[event]
        if removed:
            records.append(dict(event,event='REMOVED',allocated_bytes=self.entries[index]['allocated_bytes']))
        raw=b''.join((json.dumps(row,sort_keys=True)+'\n').encode() for row in records)
        path=batch.journal_path(self.root,pin,index)
        path.write_bytes(raw)
        return digest(raw)

    def proposal(self,indices):
        obj={'original_manifest_sha256':self.original,'entries':[],
             'schema':'jodata-duplicate-recovery-v1'}
        if self.previous:
            obj.update(schema='jodata-duplicate-recovery-v2',previous_recovery_sha256=self.previous)
        for i in indices:
            attempt=self.attempts.get(i,self.original)
            row={'index':i,'intent_sha256':self.receipt(attempt,i)}
            if self.previous:
                row['attempt_sha256']=attempt
            obj['entries'].append(row)
        raw=json.dumps(obj,sort_keys=True).encode()
        return digest(raw),raw

    def grant(self,indices):
        pin,raw=self.proposal(indices)
        self.count+=1
        self.put_envelope(batch.recovery_grant_path(self.root,self.count),pin,raw)
        self.previous=pin
        self.attempts.update({i:pin for i in indices})
        return pin

    def authority(self):
        return batch.recovery_authority(self.root,self.original,self.entries)

    def test_replay_preserves_other_indices_and_detects_ancestor_drift(self):
        first=self.grant([0,1])
        second=self.grant([0])
        third=self.grant([0])
        self.assertEqual(self.authority(),{0:third,1:first})
        self.assertEqual(batch.effective_journal(self.root,self.original,0,self.authority()),
                         (third,batch.journal_path(self.root,third,0)))
        self.receipt(second,0,removed=True)
        with self.assertRaisesRegex(ValueError,'RECOVERY_INTENT_CHANGED'):
            self.authority()

    def test_missing_middle_grant_cannot_fall_back_to_old_authority(self):
        for _ in range(3):
            self.grant([0])
        batch.recovery_grant_path(self.root,2).unlink()
        with self.assertRaisesRegex(ValueError,'RECOVERY_SEQUENCE'):
            self.authority()

    def test_registration_appends_without_replacing_first_grant(self):
        import cycle7_manifest_gate as gate
        self.grant([0])
        first=batch.recovery_approval_path(self.root)
        original_bytes=first.read_bytes()
        pin,raw=self.proposal([0])
        manifest=self.root/'proposal.json'
        manifest.write_bytes(raw)
        def register(current,path,approved,*,validate,target_path,max_manifest_bytes):
            self.assertEqual(approved,pin)
            self.assertEqual(validate(path.read_bytes(),approved),{0:pin})
            target=target_path(current)
            self.assertEqual(target,batch.recovery_grant_path(current,2))
            self.assertFalse(target.exists())
            self.put_envelope(target,pin,raw)
        with patch.object(cycles,'context',return_value=(self.root,set(),0,0)), \
             patch.object(gate,'prepared_mode',return_value=True), \
             patch.object(batch.approval,'register',side_effect=register):
            cycles.register_recovery(self.root,manifest,pin)
        self.assertEqual(first.read_bytes(),original_bytes)
        self.assertEqual(self.authority(),{0:pin})

    def test_execution_blocks_latest_intent_and_ignores_stale_diagnosis(self):
        first=self.grant([0])
        second=self.grant([0])
        intent=self.receipt(second,0)
        self.receipt(self.original,1,removed=True)
        adapter=SimpleNamespace(approval=batch.approval,approval_path=batch.approval_path,
            MAX_MANIFEST=batch.MAX_MANIFEST,exact_plan=batch.exact_plan,read_private=batch.read_private,
            prepared_manifest_path=lambda root:root/cycles.MANIFEST,
            strict_mode=lambda *args:True,io_reason=lambda:None,bv=batch.bv,
            recovery_authority=batch.recovery_authority,effective_journal=batch.effective_journal)
        progress={'manifest_sha256':self.original,'interrupted_receipts':[
            {'index':0,'state':'INTENT_ONLY','attempt_sha256':first,'receipt_sha256':intent,
             'diagnostic':{'index':0,'phase':'LAST_IDENTITY','code':'OSError','errno':5}}]}
        health=Mock(side_effect=AssertionError('interrupted entry was admitted'))
        state,info=execution.execute(self.root,None,health,progress,adapter=adapter)
        self.assertEqual(state,'WAIT_PROOF')
        self.assertEqual(info['removed'],1)
        self.assertEqual(info['allocated_removed_bytes'],16)
        self.assertEqual(info['interrupted_receipts'],[{'index':0,'attempt':'recovery',
            'attempt_sha256':second,'state':'INTENT_ONLY','receipt_sha256':intent}])
        health.assert_not_called()

    def test_cycle_requires_exact_latest_complete_receipts(self):
        import cycle7_manifest_gate as gate
        self.grant([0])
        latest=self.grant([0])
        self.receipt(self.original,1,removed=True)
        self.receipt(latest,0)
        with patch.object(gate,'prepared_mode',return_value=True):
            self.assertIsNone(cycles.completed(self.root))
            self.receipt(latest,0,removed=True)
            path=batch.journal_path(self.root,latest,0)
            valid=path.read_bytes()
            self.assertEqual(cycles.completed(self.root),(self.original,self.entries))
            for invalid in (valid.rstrip(b'\n'),valid.replace(b'"index": 0',b'"index": false'),
                            valid.replace(b'"index": 0',b'"index": 1, "index": 0')):
                with self.subTest(invalid=invalid):
                    path.write_bytes(invalid)
                    self.assertIsNone(cycles.completed(self.root))

    def test_recovery_still_requires_strict_reference_mode(self):
        import cycle7_manifest_gate as gate
        self.grant([0])
        self.grant([0])
        with patch.object(gate,'prepared_mode',return_value=False):
            with self.assertRaisesRegex(ValueError,'RECOVERY_REQUIRES_STRICT_REFERENCE'):
                cycles.completed(self.root)
