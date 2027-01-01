"""Synthetic regression checks for mail-review JR-001..006; no production data."""
import hashlib,json,os,sqlite3,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
from jodata import approval_io as approval, reference_checks as ref
import test_execution


class JournalReviewTests(unittest.TestCase):
    setUp=test_execution.ExecutionTests.setUp
    exact_plan=test_execution.ExecutionTests.exact_plan
    verify_entry=test_execution.ExecutionTests.verify_entry
    receipt=test_execution.ExecutionTests.receipt
    run_execute=test_execution.ExecutionTests.run_execute

    def test_partial_or_malformed_receipt_is_never_replayed(self):
        for raw in (b'{"event":"INTENT"',b'null\n',b'{"event":"INTENT"}\n{',b'\xff\n'):
            with self.subTest(raw=raw):
                self.receipt().write_bytes(raw)
                state,info=self.run_execute()
                self.assertEqual((state,info['blocked']),('WAIT_PROOF',{'INTERRUPTED_RECEIPT':1}))
                self.assertTrue(self.src.exists());self.assertEqual(self.receipt().read_bytes(),raw)
        self.verify.assert_not_called()

    def test_unrelated_entry_remains_eligible(self):
        # Second synthetic manifest entry is independent of the interrupted one.
        first=self.entry.copy();first['source']='synthetic blocked source'
        self.entries=[first,self.entry];self.raw=json.dumps({'entries':self.entries}).encode()
        self.pin=hashlib.sha256(self.raw).hexdigest();self.prepared.write_bytes(self.raw);self.grant=(self.pin,self.raw)
        self.receipt(index=0).write_bytes(b'{')
        state,info=self.run_execute()
        self.assertEqual(info['removed'],1);self.assertEqual(info['blocked'],{'INTERRUPTED_RECEIPT':1})
        self.assertEqual(self.receipt(index=0).read_bytes(),b'{')
        self.assertFalse(self.src.exists())

    def test_different_journal_parent_is_rejected_before_removal(self):
        alternate=self.reports/'other';alternate.mkdir()
        self.adapter.effective_journal=lambda r,p,i,recovery:(p,alternate/'receipt.jsonl')
        state,info=self.run_execute()
        self.assertEqual((state,info['blocked']),('WAIT_PROOF',{'INTERRUPTED_RECEIPT':1}))
        self.assertTrue(self.src.exists());self.assertEqual(list(alternate.iterdir()),[])
        self.verify.assert_not_called()


class ReferenceReviewTests(unittest.TestCase):
    def test_escaped_unicode_json_including_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'reference.json';p.write_text('{"track":"caf\\u00e9.mp3","track":"elsewhere"}',encoding='utf-8')
            patterns=ref.match_patterns([{'source':'/fixture/café.mp3'}])
            self.assertEqual(ref.match_file([str(p),ref.fp(p.stat())],patterns,time.monotonic()+3,chunk=3,max_file=1024),{0})
            p.write_text('{"track":"\\u00e9',encoding='utf-8')
            with self.assertRaisesRegex(ValueError,'REFERENCE_JSON_ESCAPE_INVALID'):
                ref.match_file([str(p),ref.fp(p.stat())],patterns,time.monotonic()+3,chunk=3,max_file=1024)

    def test_large_escaped_json_is_fully_checked_including_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'reference.json'
            p.write_bytes(b'{"padding":"'+b'x'*(27*1024**2)+b'","track":"caf\\u00e9.mp3","track":"elsewhere"}')
            patterns=ref.match_patterns([{'source':'/fixture/café.mp3'}])
            self.assertEqual(ref.match_file([str(p),ref.fp(p.stat())],patterns,time.monotonic()+15,chunk=256*1024,max_file=64*1024**2),{0})

    def test_large_malformed_escaped_json_stays_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'reference.json'
            p.write_bytes(b'{"padding":"'+b'x'*(3*1024**2)+b'","track":"\\u00e9')
            with self.assertRaisesRegex(ValueError,'REFERENCE_JSON_ESCAPE_INVALID'):
                ref.match_file([str(p),ref.fp(p.stat())],{'fixture':{0}},time.monotonic()+10,chunk=256*1024,max_file=64*1024**2)

    def test_large_json_still_obeys_existing_file_bound(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'reference.json'
            p.write_bytes(b'{"padding":"'+b'x'*(3*1024**2)+b'","track":"\\u00e9"}')
            with self.assertRaisesRegex(ValueError,'REFERENCE_CHANGED'):
                ref.match_file([str(p),ref.fp(p.stat())],{'fixture':{0}},time.monotonic()+10,chunk=256*1024,max_file=2*1024**2)

    def test_overlapping_roots_explicitly_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);q=p/'child';q.mkdir()
            with self.assertRaisesRegex(ValueError,'REFERENCE_ROOT_OVERLAP'):
                ref.inventory([p,q],time.monotonic()+3,skip_dirs=set(),suffixes={'.json'},max_files=10,max_file=1000,small_file=100)

    def test_wal_rejected_without_original_or_sidecar_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'fixture.sqlite'
            db=sqlite3.connect(p);self.addCleanup(db.close)
            db.execute('pragma journal_mode=WAL');db.execute('pragma wal_autocheckpoint=0')
            db.execute('create table track_locations(location text)');db.execute('insert into track_locations values (?)',('/fixture/café.mp3',));db.commit()
            paths=list(Path(tmp).iterdir());before={f.name:f.read_bytes() for f in paths}
            self.assertTrue(Path(str(p)+'-wal').exists())
            with self.assertRaisesRegex(ValueError,'MIXXX_.*UNSUPPORTED'):
                ref.mixxx(p,{'café.mp3':{0}},time.monotonic()+3)
            self.assertEqual({f.name:f.read_bytes() for f in Path(tmp).iterdir()},before)
            db.close()


class ApprovalReviewTests(unittest.TestCase):
    def test_large_valid_utf8_manifest_round_trips(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);manifest=root/'manifest.json';target=root/'grants'/'approved.json'
            raw=json.dumps({'synthetic':'😀'*8000},ensure_ascii=False).encode();manifest.write_bytes(raw)
            pin=hashlib.sha256(raw).hexdigest()
            approval.register(root,manifest,pin,validate=lambda data,key:self.assertEqual((data,key),(raw,pin)),target_path=lambda r:target)
            self.assertEqual(approval.read_envelope(target),(pin,raw))
            self.assertEqual(target.stat().st_mode&0o777,0o600)
