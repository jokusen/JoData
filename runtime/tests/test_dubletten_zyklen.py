import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import dubletten_zyklen as z
import genehmigte_dublettencharge as b

class CycleTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.reports=Path(self.temp.name)
        self.root=b.SOURCES["NVMe_OS"][0]
    def row(self,name="x.mp4",size=4096):
        return dict(source_role="NVMe_OS",source=str(self.root/name),bytes=size,
            allocated_bytes=size,sha256="a"*64,copy_paths={
                "SanDisk_RO":str(Path(b.bv.MEDIA["SanDisk_RO"][0])/name),
                "WD1003":str(Path(b.bv.MEDIA["WD1003"][0])/name)},
            fingerprints={"NVMe_OS":[1,11,size,3,4],"SanDisk_RO":[2,12,size,3,4],
                          "WD1003":[3,13,size,3,4]})
    def manifest(self,folder,rows):
        raw=json.dumps({"schema":"jodata-duplicate-batch-v1","entries":rows}).encode()
        p=folder/z.MANIFEST;p.write_bytes(raw);p.chmod(0o600)
        return p,hashlib.sha256(raw).hexdigest()
    def receipts(self,folder,pin,rows,count=None):
        for i,e in enumerate(rows[:count]):
            p=b.approval_path(folder).parent/(pin+"."+str(i)+".jsonl")
            p.write_text("".join(json.dumps(dict(event=ev,manifest_sha256=pin,index=i,
                allocated_bytes=e["allocated_bytes"]))+"\n" for ev in ("INTENT","REMOVED")))
            p.chmod(0o600)
    def old(self,rows,count=None):
        p,pin=self.manifest(self.reports,rows)
        with patch("cycle7_manifest_gate.prepared_mode",return_value=True):
            z.register(self.reports,p,pin)
        self.receipts(self.reports,pin,rows,count)
        return p,pin
    def report(self,rows):
        p=self.reports/"dubletten_dauerbetrieb.json"
        p.write_text(json.dumps({"updated":"fresh","review_batches":[{"entries":rows}]}));p.chmod(0o600)
    def test_incomplete_approved_cycle_not_rotated(self):
        self.old([self.row(),self.row("y.mp4")],1)
        with patch.object(z,"confirm_previous") as confirm:
            current,protected,count,number=z.context(self.reports,create=True,mounted=None)
            self.assertEqual((current,count,number),(self.reports,0,0))
            confirm.assert_not_called()
        self.assertFalse((self.reports/"dubletten-zyklen").exists())
    def test_completed_cycle_creates_successor_without_approval(self):
        rows=[self.row()]
        old,pin=self.old(rows)
        old_bytes=old.read_bytes()
        with patch.object(z,"confirm_previous",return_value=2) as confirm:
            child,protected,count,number=z.context(self.reports,create=True,mounted=None)
        self.assertEqual(child,self.reports/"dubletten-zyklen"/pin)
        self.assertEqual((count,number),(1,1))
        self.assertEqual(protected,{rows[0]["source"],*rows[0]["copy_paths"].values()})
        confirm.assert_called_once()
        self.assertEqual(old.read_bytes(),old_bytes)
        self.assertFalse(b.approval_path(child).exists())
        self.assertEqual(z.execute(self.reports,None,lambda:{})[0],"WAIT_APPROVAL")
        with self.assertRaises(ValueError):z.register(self.reports,old,pin)
        p,newpin=self.manifest(child,[self.row("new.mp4")])
        with patch("cycle7_manifest_gate.prepared_mode",return_value=True):
            z.register(self.reports,p,newpin)
        self.assertEqual(b.approval.read_envelope(b.approval_path(child),max_manifest_bytes=b.MAX_MANIFEST)[0],newpin)
        self.assertEqual(b.approval.read_envelope(b.approval_path(self.reports),max_manifest_bytes=b.MAX_MANIFEST)[0],pin)
        self.receipts(child,newpin,[self.row("new.mp4")])
        with patch.object(z,"confirm_previous"):
            third,protected,count,number=z.context(self.reports,create=True,mounted=None)
        self.assertEqual(third,self.reports/"dubletten-zyklen"/newpin)
        self.assertEqual((count,number),(2,2))
    def test_rollover_fails_closed_if_prior_keeper_unconfirmed(self):
        self.old([self.row()])
        with patch.object(z,"confirm_previous",side_effect=ValueError("PREVIOUS_KEEPER_CHANGED")):
            with self.assertRaises(ValueError):z.context(self.reports,create=True,mounted=None)
        self.assertFalse((self.reports/"dubletten-zyklen").exists())
    def test_priority_pool_used_with_normal_pages_without_changing_existing_plan(self):
        small=self.row("small.mp4",4096)
        large=self.row("large.mp4",256*1024**2)
        report=self.reports/"dubletten_dauerbetrieb.json"
        report.write_text(json.dumps({"updated":"fresh",
            "priority_review_batches":[{"entries":[large]}],
            "review_batches":[{"entries":[small,large]}]}));report.chmod(0o600)
        self.assertTrue(z.new_candidates(self.reports,{small["source"]}))
        frozen=b.freeze(self.reports)
        self.assertEqual([x["source"] for x in frozen["entries"]],[large["source"],small["source"]])
        original=b.frozen_path(self.reports).read_bytes()
        report.write_text(json.dumps({"updated":"next","review_batches":[{"entries":[small]}]}))
        self.assertEqual(b.freeze(self.reports),frozen)
        self.assertEqual(b.frozen_path(self.reports).read_bytes(),original)
        self.assertFalse(b.approval_path(self.reports).exists())

    def test_limits_and_old_sources_excluded(self):
        rows=[self.row(str(i)+".mp4",b.GIB) for i in range(12)]
        self.report(rows)
        folder=self.reports/"new";folder.mkdir(mode=0o700)
        result=b.freeze(folder,report_source=self.reports,protected={rows[0]["source"]})
        self.assertEqual(len(result["entries"]),8)
        self.assertEqual(result["excluded"],{"PREVIOUS_CYCLE_PATH":1,"DEFERRED_LIMIT":3})
        self.assertNotIn(rows[0]["source"],{e["source"] for e in result["entries"]})
    def test_empty_plan_can_use_newer_report(self):
        row=self.row();self.report([row])
        folder=self.reports/"new";folder.mkdir(mode=0o700)
        state,info=b.prepare(folder,{},None,report_source=self.reports,protected={row["source"]})
        self.assertEqual(state,"WAIT_PROOF")
        self.assertFalse(b.frozen_path(folder).exists())
        self.report([self.row("new.mp4")])
        self.assertEqual(len(b.freeze(folder,report_source=self.reports)["entries"]),1)
    def test_reference_windows_persist(self):
        rows=[self.row(str(i)+".mp4") for i in range(10)]
        self.report(rows)
        proofs={e["source"]:e for e in rows}
        with patch.object(b,"verify_entry",side_effect=lambda e,*args:proofs[e["source"]]) as verify, patch.object(
                b,"references",side_effect=lambda es,d:{es[0]["source"]}) as scan:
            state,info=b.prepare(self.reports,{},None)
            self.assertEqual(state,"CONTINUE")
            self.assertEqual(info["reference_checked"],8)
            state,info=b.prepare(self.reports,{},None)
            self.assertEqual(state,"DONE")
            self.assertEqual(info["ready_count"],8)
            self.assertEqual(verify.call_count,10)
            self.assertEqual([len(c.args[0]) for c in scan.call_args_list],[8,2])
        self.assertFalse(b.approval_path(self.reports).exists())

    def empty_fixture(self):
        row=self.row()
        self.report([row])
        with patch.object(b,"verify_entry",return_value=row),patch.object(
                b,"references",return_value={row["source"]}):
            state,info=z.prepare(self.reports,{},None)
        self.assertEqual(info["reason"],"NO_ELIGIBLE_ENTRIES")
        return row

    def test_empty_cycle_rotates_only_on_new_candidate(self):
        row=self.empty_fixture()
        self.assertFalse((self.reports/z.EMPTY_CLOSE).exists())
        old=b.frozen_path(self.reports).read_bytes()
        self.report([row,self.row("new.mp4")])
        state,info=z.prepare(self.reports,{},None)
        self.assertEqual((state,info["reason"]),("CONTINUE","EMPTY_CYCLE_CLOSED"))
        child,protected,count,n=z.context(self.reports)
        self.assertEqual((count,n),(0,1))
        self.assertIn(row["source"],protected)
        self.assertEqual(b.frozen_path(self.reports).read_bytes(),old)
        self.assertFalse(b.approval_path(child).exists())
        self.assertEqual(z.execute(self.reports,None,lambda:{})[0],"WAIT_APPROVAL")
        with patch.object(b,"verify_entry",return_value=self.row("new.mp4")),patch.object(b,"references",return_value=set()):
            state,info=z.prepare(self.reports,{},None)
        self.assertEqual((state,info["ready_count"]),("DONE",1))
        self.assertFalse(b.approval_path(child).exists())

    def test_empty_partial_or_approval_never_closes(self):
        row=self.empty_fixture()
        self.report([row,self.row("new.mp4")])
        progress=self.reports/z.PROGRESS
        data=json.loads(progress.read_text());data["reference_cursor"]=0
        progress.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError,"EMPTY_CYCLE_INCOMPLETE"):
            z.close_empty(self.reports,self.reports,set())
        self.assertFalse((self.reports/z.EMPTY_CLOSE).exists())
        self.manifest(self.reports,[row])
        with self.assertRaisesRegex(ValueError,"EMPTY_CYCLE_HAS_AUTHORITY"):
            z.close_empty(self.reports,self.reports,set())

    def test_marker_survives_interruption_before_successor(self):
        row=self.empty_fixture()
        self.report([row,self.row("new.mp4")])
        self.assertTrue(z.close_empty(self.reports,self.reports,set()))
        self.assertEqual(z.execute(self.reports,None,lambda:{})[0],"WAIT_APPROVAL")
        child,protected,count,n=z.context(self.reports,create=True,mounted=None)
        self.assertEqual(n,1)
        self.assertIn(row["source"],protected)
        self.assertFalse(b.approval_path(child).exists())

    def test_closed_marker_drift_denied(self):
        row=self.empty_fixture()
        self.report([row,self.row("new.mp4")])
        self.assertTrue(z.close_empty(self.reports,self.reports,set()))
        p=self.reports/z.PROGRESS
        p.write_bytes(p.read_bytes()+b" ")
        with self.assertRaisesRegex(ValueError,"EMPTY_CYCLE_DRIFT"):
            z.context(self.reports)

    def test_closed_marker_refuses_later_manifest(self):
        row=self.empty_fixture()
        self.report([row,self.row("new.mp4")])
        self.assertTrue(z.close_empty(self.reports,self.reports,set()))
        p,pin=self.manifest(self.reports,[row])
        with self.assertRaisesRegex(ValueError,"EMPTY_CYCLE_HAS_AUTHORITY"):
            z.register(self.reports,p,pin)

    def test_regular_registration_requires_fresh_preparation_and_exact_subset(self):
        rows=[self.row(),self.row("y.mp4")]
        self.report(rows)
        path,pin=self.manifest(self.reports,rows)
        with self.assertRaisesRegex(ValueError,"FRESH_PREPARATION_REQUIRED"):
            z.register(self.reports,path,pin)
        path.unlink()
        with patch.object(b,"verify_entry",side_effect=rows),patch.object(b,"references",return_value={rows[0]["source"]}):
            state,info=z.prepare(self.reports,{},None)
        self.assertEqual((state,info["ready_count"]),("DONE",1))
        path=self.reports/info["manifest"];pin=info["manifest_sha256"]
        self.assertFalse(b.approval_path(self.reports).exists())
        z.register(self.reports,path,pin)
        raw=b.read_private(path)
        self.assertEqual(b.approval.read_envelope(b.approval_path(self.reports),max_manifest_bytes=b.MAX_MANIFEST),(pin,raw))
        progress=self.reports/z.PROGRESS
        data=json.loads(progress.read_text());data["reference_blocked"]=[]
        progress.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError,"REGULAR_MANIFEST_BINDING"):
            b.strict_execution_mode(self.reports,raw,pin)

    def mixed_prepared(self):
        rows=[self.row("personal.jpg"),self.row("small.mp4")]
        self.report(rows)
        with patch.object(b,"verify_entry",side_effect=rows),patch.object(b,"references",return_value=set()):
            state,info=b.prepare(self.reports,{},None)
        self.assertEqual((state,info["ready_count"]),("DONE",2))
        return rows,self.reports/z.MANIFEST,info["manifest_sha256"]

    def test_unapproved_mixed_cycle_defers_and_preserves_every_original_record(self):
        rows,manifest,pin=self.mixed_prepared()
        records={p:p.read_bytes() for p in (manifest,b.frozen_path(self.reports),self.reports/z.PROGRESS)}
        with self.assertRaisesRegex(ValueError,"RETENTION_CLASS_REQUIRES_SEPARATE_PROOF"):
            z.register(self.reports,manifest,pin)
        large=self.row("large.mp4",256*1024**2)
        photo=self.row("another.jpg",512*1024**2)
        self.report([large,photo])
        state,info=z.prepare(self.reports,{},None)
        self.assertEqual((state,info["reason"],info["removed"]),("CONTINUE","UNAPPROVED_RETENTION_CYCLE_DEFERRED",0))
        child,protected,count,n=z.context(self.reports)
        self.assertEqual((count,n),(0,1))
        self.assertTrue(all(e["source"] in protected for e in rows))
        self.assertTrue(all(p.read_bytes()==raw for p,raw in records.items()))
        self.assertFalse(b.approval_path(self.reports).exists())
        self.assertEqual(z.execute(self.reports,None,lambda:{})[0],"WAIT_APPROVAL")
        with self.assertRaisesRegex(ValueError,"NOT_ACTIVE_CYCLE_MANIFEST"):
            z.register(self.reports,manifest,pin)
        with patch.object(b,"verify_entry",return_value=large) as verify,patch.object(b,"references",return_value=set()):
            state,info=z.prepare(self.reports,{},None)
        self.assertEqual((state,info["ready_count"]),("DONE",1))
        self.assertEqual(verify.call_args.args[0],b.candidate(large))
        self.assertFalse(b.approval_path(child).exists())

    def test_deferred_cycle_refuses_receipts_and_detects_drift(self):
        _,manifest,pin=self.mixed_prepared()
        folder=b.approval_path(self.reports).parent;folder.mkdir(mode=0o700)
        receipt=folder/"unknown.jsonl";receipt.write_text("{}")
        with self.assertRaisesRegex(ValueError,"DEFERRED_CYCLE_HAS_AUTHORITY_OR_RECEIPTS"):
            z.defer_unapproved(self.reports)
        self.assertFalse((self.reports/z.DEFERRED_CLOSE).exists())
        receipt.unlink()
        self.assertIsNotNone(z.defer_unapproved(self.reports))
        progress=self.reports/z.PROGRESS;progress.write_bytes(progress.read_bytes()+b" ")
        with self.assertRaisesRegex(ValueError,"DEFERRED_CYCLE_DRIFT"):
            z.context(self.reports)

    def test_existing_grant_is_never_deferred(self):
        rows,manifest,pin=self.mixed_prepared()
        b.approval.register(self.reports,manifest,pin,validate=b.exact_plan,
            target_path=b.approval_path,max_manifest_bytes=b.MAX_MANIFEST)
        self.assertIsNone(z.defer_unapproved(self.reports))
        self.assertFalse((self.reports/z.DEFERRED_CLOSE).exists())
        self.assertEqual(z.context(self.reports)[0],self.reports)

    def interrupted_fixture(self,*,pending=False):
        rows=[self.row("a-removed.mp4"),self.row("b-held.mp4")]
        if pending:rows.append(self.row("c-pending.mp4"))
        self.report(rows)
        with patch.object(b,"verify_entry",side_effect=rows),patch.object(b,"references",return_value=set()):
            state,info=b.prepare(self.reports,{},None)
        self.assertEqual((state,info["ready_count"]),("DONE",len(rows)))
        manifest=self.reports/z.MANIFEST;pin=info["manifest_sha256"]
        z.register(self.reports,manifest,pin)
        self.receipts(self.reports,pin,rows,1)
        journal=b.journal_path(self.reports,pin,1)
        intent=(json.dumps({"event":"INTENT","manifest_sha256":pin,"index":1})+"\n").encode()
        journal.write_bytes(intent);journal.chmod(0o600)
        return rows,pin,journal,intent

    def close_interrupted_fixture(self,rows):
        other=self.row("new.mp4",256*1024**2)
        self.report([*rows,other])
        # Synthetic proof of the existing removed entries only.
        with patch.object(z,"confirm_previous",return_value=2) as confirm,patch.object(
                b,"execute",return_value=("WAIT_PROOF",{"removed":1,"blocked":{"INTERRUPTED_RECEIPT":1}})):
            state,info=z.execute(self.reports,None,lambda:{})
        self.assertEqual((state,info["reason"]),("DONE","INTERRUPTED_CYCLE_DEFERRED"))
        self.assertEqual((info["removed"],info["held_count"],info["completed_files_all_cycles"]),(1,1,1))
        self.assertEqual(info["held_bytes"],rows[1]["allocated_bytes"])
        confirm.assert_called_once_with([rows[0]],None)
        return other

    def test_interrupted_cycle_keeps_exact_grant_and_receipts_and_advances(self):
        rows,pin,journal,intent=self.interrupted_fixture()
        files=(self.reports/z.MANIFEST,b.approval_path(self.reports),journal,
               b.journal_path(self.reports,pin,0),b.frozen_path(self.reports),self.reports/z.PROGRESS)
        originals={p:p.read_bytes() for p in files}
        other=self.close_interrupted_fixture(rows)
        current,protected,count,n=z.context(self.reports)
        self.assertEqual((current,count,n),(self.reports,1,0))
        self.assertEqual(protected,{p for e in rows for p in (e["source"],*e["copy_paths"].values())})
        with self.assertRaisesRegex(ValueError,"CYCLE_ALREADY_COMPLETE"):
            z.register_recovery(self.reports,journal,pin)
        self.assertEqual(z.execute(self.reports,None,lambda:{})[0],"WAIT_APPROVAL")
        with patch.object(b,"verify_entry",return_value=other) as verify,patch.object(b,"references",return_value=set()):
            state,info=z.prepare(self.reports,{},None)
        self.assertEqual((state,info["ready_count"],info["prior_completed_files"],info["cycle"]),("DONE",1,1,2))
        child,protected,count,n=z.context(self.reports)
        self.assertEqual((count,n),(1,1))
        self.assertTrue(child.name.startswith("interrupted-"))
        self.assertFalse(b.approval_path(child).exists())
        self.assertEqual(verify.call_args.args[0],b.candidate(other))
        self.assertEqual(z.execute(self.reports,None,lambda:{})[0],"WAIT_APPROVAL")
        self.assertTrue(all(p.read_bytes()==raw for p,raw in originals.items()))
        with self.assertRaises(ValueError):z.register(self.reports,self.reports/z.MANIFEST,pin)

    def test_interrupted_cycle_does_not_close_pending_or_safe_abort(self):
        rows,pin,journal,intent=self.interrupted_fixture(pending=True)
        self.report([self.row("new.mp4")])
        self.assertIsNone(z.defer_interrupted(self.reports,self.reports,set(),None))
        self.receipts(self.reports,pin,rows)
        journal.write_bytes(intent)
        abort=(json.dumps({"event":"SAFE_ABORT","manifest_sha256":pin,"index":1,
            "reason":"REFERENCE_CHANGED_BEFORE_UNLINK","prior_sha256":hashlib.sha256(intent).hexdigest()})+"\n").encode()
        journal.write_bytes(intent+abort)
        self.assertIsNone(z.defer_interrupted(self.reports,self.reports,set(),None))
        self.assertFalse((self.reports/z.INTERRUPTED_CLOSE).exists())

    def test_interrupted_cycle_invalid_or_wrong_receipt_binding_does_not_close(self):
        rows,pin,journal,intent=self.interrupted_fixture()
        self.report([self.row("new.mp4")])
        for raw in (intent[:-1],intent.replace(b'"index": 1',b'"index": 0'),intent+intent,b"broken"):
            with self.subTest(raw=raw):
                journal.write_bytes(raw)
                self.assertIsNone(z.defer_interrupted(self.reports,self.reports,set(),None))
        self.assertFalse((self.reports/z.INTERRUPTED_CLOSE).exists())

    def test_interrupted_cycle_waits_for_new_candidate_and_confirmed_removals(self):
        rows,pin,journal,intent=self.interrupted_fixture()
        self.report(rows)
        with patch.object(z,"confirm_previous") as confirm:
            self.assertIsNone(z.defer_interrupted(self.reports,self.reports,set(),None))
            confirm.assert_not_called()
        self.report([self.row("new.mp4")])
        with patch.object(z,"confirm_previous",side_effect=ValueError("PREVIOUS_KEEPER_CHANGED")):
            with self.assertRaisesRegex(ValueError,"PREVIOUS_KEEPER_CHANGED"):
                z.defer_interrupted(self.reports,self.reports,set(),None)
        self.assertFalse((self.reports/z.INTERRUPTED_CLOSE).exists())

    def test_interrupted_cycle_historical_record_drift_fails_closed(self):
        rows,pin,journal,intent=self.interrupted_fixture()
        self.close_interrupted_fixture(rows)
        child,protected,count,n=z.context(self.reports,create=True,mounted=None)
        journal.write_bytes(intent.replace(b'"event": "INTENT"',b'"event":"INTENT"'))
        with self.assertRaisesRegex(ValueError,"INTERRUPTED_CYCLE_DRIFT"):
            z.context(self.reports)

    def test_interrupted_cycle_all_held_is_not_a_completed_removal(self):
        rows,pin,journal,intent=self.interrupted_fixture()
        other=b.journal_path(self.reports,pin,0)
        other.write_bytes(intent.replace(b'"index": 1',b'"index": 0'))
        self.report([self.row("new.mp4")])
        self.assertIsNone(z.defer_interrupted(self.reports,self.reports,set(),None))
        self.assertFalse((self.reports/z.INTERRUPTED_CLOSE).exists())

    def test_register_rejects_non_active_manifest(self):
        p,pin=self.manifest(self.reports,[self.row()])
        other=self.reports/"other.json"
        other.write_bytes(p.read_bytes());other.chmod(0o600)
        with self.assertRaisesRegex(ValueError,"NOT_ACTIVE_CYCLE_MANIFEST"):
            z.register(self.reports,other,pin)

    def test_empty_evidence_rejects_receipts_and_blocked(self):
        row=self.empty_fixture()
        self.report([row,self.row("new.mp4")])
        progress=self.reports/z.PROGRESS
        data=json.loads(progress.read_text());data["blocked"]={"0":"ValueError:x"}
        progress.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError,"EMPTY_CYCLE_INCOMPLETE"):
            z.close_empty(self.reports,self.reports,set())
        data["blocked"]={}
        progress.write_text(json.dumps(data))
        folder=b.approval_path(self.reports).parent
        folder.mkdir(mode=0o700);folder.chmod(0o700)
        (folder/"dummy.jsonl").write_text("{}\n")
        with self.assertRaisesRegex(ValueError,"EMPTY_CYCLE_HAS_RECEIPTS"):
            z.close_empty(self.reports,self.reports,set())
