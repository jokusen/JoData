import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import os

import genehmigte_dublettencharge as b

class BatchTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.reports=Path(self.temp.name)
        io=patch("duplicate_review_cycle7.io_reason",return_value=None)
        io.start();self.addCleanup(io.stop)
        self.roles={
            "NVMe_OS": b.SOURCES["NVMe_OS"][0],
            "SanDisk_RO":Path(b.bv.MEDIA["SanDisk_RO"][0]),
            "WD1003":Path(b.bv.MEDIA["WD1003"][0]),
        }
    def row(self,name="x.jpg"):
        return dict(source_role="NVMe_OS",source=str(self.roles["NVMe_OS"]/name),
            bytes=9,allocated_bytes=4096,sha256="a"*64,
            copy_paths={r:str(p/name) for r,p in self.roles.items() if r!="NVMe_OS"},
            fingerprints={r:[i,10+i,9,3,4] for i,r in enumerate(self.roles,1)})
    def raw(self,rows):
        raw=json.dumps({"schema":"jodata-duplicate-batch-v1","entries":rows}).encode()
        return raw,hashlib.sha256(raw).hexdigest()
    def approve_fixture(self,rows):
        raw,pin=self.raw(rows)
        manifest=self.reports/"Dubletten_Gesamtcharge_Manifest.json"
        manifest.write_bytes(raw);manifest.chmod(0o600)
        b.approval.register(self.reports,manifest,pin,validate=b.exact_plan,
            target_path=b.approval_path,max_manifest_bytes=b.MAX_MANIFEST)
        return pin
    def test_exact_batch_and_no_duplicate_sources(self):
        raw,pin=self.raw([self.row(),self.row("y.jpg")])
        self.assertEqual(len(b.exact_plan(raw,pin)["entries"]),2)
        with self.assertRaises(ValueError): b.exact_plan(raw,"b"*64)
        with self.assertRaises(ValueError): b.exact_plan(*self.raw([self.row(),self.row()]))
    def test_reject_protected_source_and_alias(self):
        e=self.row();e["source_role"]="SanDisk_RO"
        with self.assertRaises(ValueError):b.exact_plan(*self.raw([e]))
        e=self.row();e["fingerprints"]["WD1003"][0]=e["fingerprints"]["SanDisk_RO"][0]
        with self.assertRaises(ValueError):b.exact_plan(*self.raw([e]))
    def test_reject_outside_scope_and_usb_keeper(self):
        e=self.row();e["source"]=str(Path(b._SITE["worker"]["home"])/".config/test")
        with self.assertRaises(ValueError):b.exact_plan(*self.raw([e]))
        e=self.row();e["copy_paths"]["WD20EARX_USB"]=e["copy_paths"].pop("WD1003")
        with self.assertRaises(ValueError):b.exact_plan(*self.raw([e]))
    def test_one_approval_registers_multiple_entries_and_stale_health_blocks(self):
        self.approve_fixture([self.row(),self.row("y.jpg")])
        with patch.object(b,"verify_entry") as check:
            state,info=b.execute(self.reports,lambda _:None,lambda:{})
            self.assertEqual(state,"WAIT_PROOF")
            self.assertEqual(info["blocked"]["HEALTH"],2)
            check.assert_not_called()
    def test_no_approval_no_access(self):
        with patch.object(b,"verify_entry") as check:
            self.assertEqual(b.execute(self.reports,lambda _:None,lambda:{})[0],"WAIT_APPROVAL")
            check.assert_not_called()
    def test_resume_skips_completed_and_refuses_uncertain_intent(self):
        pin=self.approve_fixture([self.row(),self.row("y.jpg")])
        folder=b.approval_path(self.reports).parent
        for i,events in enumerate([["INTENT","REMOVED"],["INTENT"]]):
            p=folder/(pin+"."+str(i)+".jsonl")
            p.write_text("".join(json.dumps(dict(event=ev,manifest_sha256=pin,index=i,allocated_bytes=4096))+"\n" for ev in events))
            p.chmod(0o600)
        with patch.object(b,"verify_entry") as check:
            state,info=b.execute(self.reports,lambda _:None,lambda:{})
            self.assertEqual(state,"WAIT_PROOF")
            self.assertEqual(info["removed"],1)
            self.assertEqual(info["blocked"]["INTERRUPTED_RECEIPT"],1)
            check.assert_not_called()
    def test_reject_replaced_preparation_manifest(self):
        self.approve_fixture([self.row()])
        (self.reports/"Dubletten_Gesamtcharge_Manifest.json").write_text("{}")
        with self.assertRaises(ValueError):b.execute(self.reports,lambda _:None,lambda:{})
    def test_preparation_does_not_authorize_or_delete(self):
        e=self.row();base={k:v for k,v in e.items() if k!="fingerprints"}
        p=self.reports/"dubletten_dauerbetrieb.json"
        p.write_text(json.dumps({"updated":"now","review_batches":[{"entries":[base]}]}))
        p.chmod(0o600)
        with patch.object(b,"verify_entry",return_value=e),patch.object(b,"references",return_value=set()):
            state,info=b.prepare(self.reports,{},lambda _:None)
            self.assertEqual(state,"DONE")
            self.assertEqual(info["ready_count"],1)
            self.assertFalse(b.approval_path(self.reports).exists())
        self.assertEqual(b.execute(self.reports,lambda _:None,lambda:{})[0],"WAIT_APPROVAL")
    def test_dependency_blocks_candidate(self):
        e=self.row();base={k:v for k,v in e.items() if k!="fingerprints"}
        p=self.reports/"dubletten_dauerbetrieb.json"
        p.write_text(json.dumps({"updated":"now","review_batches":[{"entries":[base]}]}));p.chmod(0o600)
        with patch.object(b,"verify_entry",return_value=e),patch.object(b,"references",return_value={e["source"]}):
            state,info=b.prepare(self.reports,{},lambda _:None)
            self.assertEqual(state,"WAIT_PROOF")
            self.assertEqual(info["reference_blocked_count"],1)
            self.assertFalse((self.reports/"Dubletten_Gesamtcharge_Manifest.json").exists())

    def test_synthetic_real_hash_and_removal_with_journal_resume(self):
        # Three directories on one temporary filesystem simulate media;
        # production identity gates are independently tested above.
        from unittest.mock import Mock
        import time
        roots={r:self.reports/r for r in self.roles}
        for p in roots.values():p.mkdir()
        entries=[]
        for name in ("fixture-a.jpg","fixture-b.jpg"):
            for p in roots.values():(p/name).write_bytes(b"synthetic fixture")
            source=roots["NVMe_OS"]/name
            s=source.stat()
            entries.append(dict(source_role="NVMe_OS",source=str(source),
                bytes=s.st_size,allocated_bytes=s.st_blocks*512,
                sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
                copy_paths={r:str(p/name) for r,p in roots.items() if r!="NVMe_OS"}))
        media={r:(p,"synthetic",p.stat().st_dev) for r,p in roots.items()}
        fake_media={r:(str(p),"synthetic","fixture") for r,p in roots.items()}
        healthy=lambda:{r:{"state":"AKTUELLE_INDIKATOREN_UNAUFFAELLIG"} for r in roots}
        with patch.object(b,"SOURCES",{"NVMe_OS":(roots["NVMe_OS"],)}),patch.object(
                b.bv,"MEDIA",fake_media),patch.object(b,"baseline",return_value=media):
            proof=[b.verify_entry(e,None,time.monotonic()+10) for e in entries]
            raw,pin=self.raw(proof)
            prepared=self.reports/"Dubletten_Gesamtcharge_Manifest.json"
            prepared.write_bytes(raw);prepared.chmod(0o600)
            # Same-filesystem fixture cannot satisfy real independent-device check.
            with patch.object(b,"exact_plan",return_value={"entries":proof}),patch.object(
                    b.approval,"read_envelope",return_value=(pin,raw)),patch(
                    "fresh_reference_gate.fresh",return_value={"found":set()}),patch(
                    "fresh_reference_gate.current",return_value=True),patch.object(
                    b.subprocess,"run",return_value=Mock(returncode=1,stderr=b"")):
                b.approval_path(self.reports).parent.mkdir()
                state,info=b.execute(self.reports,None,healthy)
                self.assertEqual((state,info["removed"]),("CONTINUE",1))
                state,info=b.execute(self.reports,None,healthy,info)
                self.assertEqual((state,info["removed"]),("DONE",2))
                self.assertTrue(all(not Path(e["source"]).exists() for e in entries))
                self.assertTrue(all(Path(p).read_bytes()==b"synthetic fixture"
                    for e in entries for p in e["copy_paths"].values()))
                with patch.object(b,"verify_entry") as check:
                    state,info=b.execute(self.reports,None,healthy)
                    self.assertEqual((state,info["removed"]),("DONE",2))
                    check.assert_not_called()

    def test_reference_scan_is_bounded_and_rotates_past_blocked_entries(self):
        rows=[self.row(str(i)+".jpg") for i in range(20)]
        pin=self.approve_fixture(rows)
        healthy=lambda:{r:{"state":"AKTUELLE_INDIKATOREN_UNAUFFAELLIG"} for r in self.roles}
        with patch("fresh_reference_gate.fresh",side_effect=lambda entries,deadline:{"found":{e["source"] for e in entries}}) as scan, patch.object(b,"verify_entry",side_effect=lambda e,*args:e) as check:
            state,info=b.execute(self.reports,None,healthy)
            self.assertEqual(state,"WAIT_PROOF")
            self.assertEqual(scan.call_args.args[0],rows[:1])
            self.assertEqual(info["next_index"],1)
            state,info=b.execute(self.reports,None,healthy,info)
            self.assertEqual(scan.call_args.args[0],rows[1:2])
            self.assertEqual(info["next_index"],2)
            state,info=b.execute(self.reports,None,healthy,info)
            self.assertEqual(scan.call_args.args[0],rows[2:3])
            self.assertEqual(info["next_index"],3)
            self.assertEqual(info["manifest_sha256"],pin)
            self.assertEqual(check.call_count,3)
            self.assertFalse(list(b.approval_path(self.reports).parent.glob("*.jsonl")))

    def test_reference_timeout_fails_closed_and_keeps_cursor(self):
        rows=[self.row(str(i)+".jpg") for i in range(12)]
        pin=self.approve_fixture(rows)
        healthy=lambda:{r:{"state":"AKTUELLE_INDIKATOREN_UNAUFFAELLIG"} for r in self.roles}
        with patch("fresh_reference_gate.fresh",side_effect=TimeoutError("REFERENCE_TIME")),patch.object(b,"verify_entry",side_effect=lambda e,*args:e) as check:
            state,info=b.execute(self.reports,None,healthy,{"next_index":5,"manifest_sha256":pin})
            self.assertEqual(state,"RETRY")
            self.assertEqual(info["next_index"],5)
            self.assertEqual(info["phase"],"REFERENCE_SCAN")
            self.assertEqual(info["removed"],0)
            check.assert_called_once()
            self.assertFalse(list(b.approval_path(self.reports).parent.glob("*.jsonl")))

    def test_cursor_from_other_manifest_not_reused(self):
        rows=[self.row(str(i)+".jpg") for i in range(12)]
        self.approve_fixture(rows)
        healthy=lambda:{r:{"state":"AKTUELLE_INDIKATOREN_UNAUFFAELLIG"} for r in self.roles}
        with patch("fresh_reference_gate.fresh",side_effect=lambda entries,deadline:{"found":{e["source"] for e in entries}}) as scan,patch.object(b,"verify_entry",side_effect=lambda e,*args:e):
            b.execute(self.reports,None,healthy,{"next_index":9,"manifest_sha256":"b"*64})
            self.assertEqual(scan.call_args.args[0],rows[:1])

    def test_regular_reference_adapter_checks_complete_scope_and_final_identity(self):
        import time
        rows=[self.row()]
        proof={"found":{rows[0]["source"]}}
        with patch("fresh_reference_gate.fresh",return_value=proof) as fresh,patch(
            "fresh_reference_gate.current",return_value=True) as current:
            self.assertEqual(b.references(rows,time.monotonic()+35),proof["found"])
            fresh.assert_called_once()
            current.assert_called_once()
            self.assertEqual(current.call_args.args[:2],(proof,rows))
            current.return_value=False
            with self.assertRaisesRegex(ValueError,"REFERENCE_SCOPE_CHANGED"):
                b.references(rows,time.monotonic()+35)

    def test_regular_upgrade_reuses_content_but_not_legacy_reference_cursor(self):
        import cycle7_manifest_gate as gate
        rows=[self.row(str(i)+".jpg") for i in range(10)]
        p=self.reports/"dubletten_dauerbetrieb.json"
        p.write_text(json.dumps({"updated":"now","review_batches":[{"entries":rows}]}));p.chmod(0o600)
        b.freeze(self.reports)
        state=self.reports/"Dubletten_Gesamtpruefung_Fortschritt.json"
        state.write_text(json.dumps({"frozen_pin":hashlib.sha256(b.read_private(b.frozen_path(self.reports))).hexdigest(),
             "cursor":10,"verified":rows,"blocked":{},"reference_cursor":8,"reference_blocked":[]}));state.chmod(0o600)
        with patch.object(b,"verify_entry") as verify,patch.object(b,"references",side_effect=[{rows[0]["source"]},set()]) as scan:
            status,info=b.prepare(self.reports,{},None)
            self.assertEqual((status,info["reference_checked"]),("CONTINUE",8))
            self.assertEqual(scan.call_args.args[0],rows[:8])
            status,info=b.prepare(self.reports,{},None)
            self.assertEqual((status,info["ready_count"]),("DONE",9))
            self.assertEqual(scan.call_args.args[0],rows[8:])
            verify.assert_not_called()
        raw=b.read_private(self.reports/info["manifest"])
        self.assertTrue(gate.prepared_mode(self.reports,raw,info["manifest_sha256"]))
        self.assertFalse(b.approval_path(self.reports).exists())

    def legacy_prepared_fixture(self, rows):
        p=self.reports/"dubletten_dauerbetrieb.json"
        p.write_text(json.dumps({"updated":"now","review_batches":[{"entries":rows}]}));p.chmod(0o600)
        b.freeze(self.reports)
        state=self.reports/"Dubletten_Gesamtpruefung_Fortschritt.json"
        state.write_text(json.dumps({"frozen_pin":hashlib.sha256(b.read_private(b.frozen_path(self.reports))).hexdigest(),
             "cursor":len(rows),"verified":rows,"blocked":{},"reference_cursor":len(rows),"reference_blocked":[]}));state.chmod(0o600)
        path=self.reports/"Dubletten_Gesamtcharge_Manifest.json"
        old,pin=self.raw(rows)
        path.write_bytes(old);path.chmod(0o600)
        archived=path.with_name(f"Dubletten_Gesamtcharge_Manifest.legacy-{pin}.json")
        return path,old,pin,archived

    def test_unapproved_legacy_manifest_resumes_full_reference_scan(self):
        import cycle7_manifest_gate as gate
        rows=[self.row(str(i)+".jpg") for i in range(10)]
        path,old,pin,archived=self.legacy_prepared_fixture(rows)
        self.assertFalse(gate.prepared_mode(self.reports,old,pin))
        with patch.object(b,"verify_entry") as verify,patch.object(b,"references",side_effect=[{rows[0]["source"]},set()]) as scan:
            status,info=b.prepare(self.reports,{},None)
            self.assertEqual((status,info.get("reference_checked")),("CONTINUE",8))
            self.assertFalse(path.exists())
            self.assertEqual(b.read_private(archived),old)
            self.assertEqual(scan.call_args.args[0],rows[:8])
            status,info=b.prepare(self.reports,{},None)
            self.assertEqual((status,info["ready_count"]),("DONE",9))
            self.assertEqual(scan.call_args.args[0],rows[8:])
            verify.assert_not_called()
        raw=b.read_private(path)
        self.assertNotEqual(info["manifest_sha256"],pin)
        self.assertTrue(gate.prepared_mode(self.reports,raw,info["manifest_sha256"]))
        self.assertFalse(b.approval_path(self.reports).exists())
        self.assertEqual(b.read_private(archived),old)

    def test_legacy_manifest_with_approval_or_receipts_is_not_superseded(self):
        row=self.row()
        path,old,pin,archived=self.legacy_prepared_fixture([row])
        folder=b.approval_path(self.reports).parent
        folder.mkdir(mode=0o700)
        for marker in (folder/(pin+".0.jsonl"),b.approval_path(self.reports)):
            marker.write_text("{}");marker.chmod(0o600)
            with patch.object(b,"references") as scan,patch.object(b,"verify_entry") as verify:
                status,info=b.prepare(self.reports,{},None)
                self.assertEqual((status,info.get("reason")),("WAIT_PROOF","LEGACY_MANIFEST_AUTHORITY_OR_RECEIPTS"))
                self.assertEqual(b.read_private(path),old)
                self.assertFalse(archived.exists())
                scan.assert_not_called();verify.assert_not_called()
            self.assertEqual(marker.read_text(),"{}")
            marker.unlink()

    def test_legacy_archive_replay_keeps_exact_original(self):
        row=self.row()
        path,old,pin,archived=self.legacy_prepared_fixture([row])
        archived.write_bytes(old);archived.chmod(0o600)
        with patch.object(b,"references",return_value=set()) as scan,patch.object(b,"verify_entry") as verify:
            status,info=b.prepare(self.reports,{},None)
            self.assertEqual((status,info["ready_count"]),("DONE",1))
            scan.assert_called_once()
            verify.assert_not_called()
        self.assertEqual(b.read_private(archived),old)
        self.assertFalse(b.approval_path(self.reports).exists())

    def test_legacy_archive_conflict_never_overwrites_or_unlinks(self):
        row=self.row()
        path,old,pin,archived=self.legacy_prepared_fixture([row])
        archived.write_bytes(b"other");archived.chmod(0o600)
        with patch.object(b,"references") as scan:
            with self.assertRaisesRegex(ValueError,"LEGACY_MANIFEST_ARCHIVE_CONFLICT"):
                b.prepare(self.reports,{},None)
            scan.assert_not_called()
        self.assertEqual(b.read_private(path),old)
        self.assertEqual(b.read_private(archived),b"other")

    def test_legacy_all_referenced_is_held_without_new_manifest(self):
        import dubletten_zyklen as z
        row=self.row()
        path,old,pin,archived=self.legacy_prepared_fixture([row])
        with patch.object(b,"references",return_value={row["source"]}):
            status,info=b.prepare(self.reports,{},None)
        self.assertEqual((status,info["reason"]),("WAIT_PROOF","NO_ELIGIBLE_ENTRIES"))
        self.assertFalse(path.exists())
        self.assertEqual(b.read_private(archived),old)
        self.assertEqual(z.empty_evidence(self.reports)[1],{row["source"]})

    def test_legacy_manifest_content_mismatch_preserves_original(self):
        path,old,pin,archived=self.legacy_prepared_fixture([self.row()])
        different,_=self.raw([self.row("unverified.jpg")])
        path.write_bytes(different)
        with patch.object(b,"references") as scan:
            with self.assertRaisesRegex(ValueError,"LEGACY_MANIFEST_CONTENT_BINDING"):
                b.prepare(self.reports,{},None)
            scan.assert_not_called()
        self.assertEqual(b.read_private(path),different)
        self.assertFalse(archived.exists())

    def content_budget_fixture(self, names):
        rows=[self.row(name) for name in names]
        source=self.reports/"dubletten_dauerbetrieb.json"
        source.write_text(json.dumps({"updated":"now","review_batches":[{"entries":rows}]}))
        source.chmod(0o600)
        return rows

    def test_content_deadline_defers_only_current_row_to_next_tick(self):
        rows=self.content_budget_fixture(["a.jpg","b.jpg"])
        with patch.object(b,"verify_entry",side_effect=[rows[0],TimeoutError("BUDGET_TIME"),rows[1]]) as verify,patch.object(b,"references",return_value=set()):
            status,info=b.prepare(self.reports,{},None)
            self.assertEqual((status,info["checked"],info["verified_count"],info["blocked_count"]),("CONTINUE",1,1,0))
            self.assertFalse((self.reports/"Dubletten_Gesamtcharge_Manifest.json").exists())
            status,info=b.prepare(self.reports,{},None)
            self.assertEqual((status,info["ready_count"]),("DONE",2))
            self.assertEqual([call.args[0]["source"] for call in verify.call_args_list],[rows[0]["source"],rows[1]["source"],rows[1]["source"]])
        self.assertFalse(b.approval_path(self.reports).exists())

    def test_content_deadline_retry_is_bounded_and_later_row_gets_new_window(self):
        rows=self.content_budget_fixture(["a.jpg","b.jpg"])
        with patch.object(b,"verify_entry",side_effect=[TimeoutError("BUDGET_TIME"),TimeoutError("BUDGET_TIME"),rows[1]]) as verify,patch.object(b,"references",return_value=set()):
            status,info=b.prepare(self.reports,{},None)
            self.assertEqual((status,info["checked"],info["blocked_count"]),("CONTINUE",0,0))
            status,info=b.prepare(self.reports,{},None)
            self.assertEqual((status,info["checked"],info["blocked_count"]),("CONTINUE",1,1))
            status,info=b.prepare(self.reports,{},None)
            self.assertEqual((status,info["ready_count"],info["blocked_count"]),("DONE",1,1))
            self.assertEqual([call.args[0]["source"] for call in verify.call_args_list],[rows[0]["source"],rows[0]["source"],rows[1]["source"]])
        self.assertFalse(b.approval_path(self.reports).exists())

    def test_content_failures_other_than_internal_budget_remain_blocked(self):
        rows=self.content_budget_fixture(["a.jpg","b.jpg","c.jpg","d.jpg"])
        with patch.object(b,"verify_entry",side_effect=[TimeoutError("DEVICE_TIMEOUT"),OSError("I/O"),ValueError("HASH_MISMATCH"),rows[3]]) as verify,patch.object(b,"references",return_value=set()):
            status,info=b.prepare(self.reports,{},None)
            self.assertEqual((status,info["checked"],info["ready_count"],info["blocked_count"]),("DONE",4,1,3))
            self.assertEqual(verify.call_count,4)
        self.assertFalse(b.approval_path(self.reports).exists())

    def test_regular_reference_failure_preserves_content_and_no_manifest(self):
        row=self.row()
        p=self.reports/"dubletten_dauerbetrieb.json"
        p.write_text(json.dumps({"updated":"now","review_batches":[{"entries":[row]}]}));p.chmod(0o600)
        with patch.object(b,"verify_entry",return_value=row),patch("fresh_reference_gate.fresh",side_effect=TimeoutError):
            status,info=b.prepare(self.reports,{},None)
        self.assertEqual((status,info["reason"],info["verified_count"]),("WAIT_PROOF","REFERENCE_CHECK_INCOMPLETE",1))
        self.assertFalse((self.reports/"Dubletten_Gesamtcharge_Manifest.json").exists())
        self.assertFalse(b.approval_path(self.reports).exists())

    def test_prepare_rejects_frozen_drift(self):
        e=self.row();base={k:v for k,v in e.items() if k!="fingerprints"}
        p=self.reports/"dubletten_dauerbetrieb.json"
        p.write_text(json.dumps({"updated":"now","review_batches":[{"entries":[base]}]}));p.chmod(0o600)
        b.freeze(self.reports)
        state=self.reports/"Dubletten_Gesamtpruefung_Fortschritt.json"
        state.write_text(json.dumps({"frozen_pin":"0"*64,"cursor":0,"verified":[],"blocked":{}}));state.chmod(0o600)
        with self.assertRaisesRegex(ValueError,"FROZEN_DRIFT"):
            b.prepare(self.reports,{},lambda _:None)

    def test_prepare_rejects_out_of_range_reference_cursor(self):
        e=self.row();base={k:v for k,v in e.items() if k!="fingerprints"}
        p=self.reports/"dubletten_dauerbetrieb.json"
        p.write_text(json.dumps({"updated":"now","review_batches":[{"entries":[base]}]}));p.chmod(0o600)
        b.freeze(self.reports)
        frozen_pin=hashlib.sha256(b.read_private(b.frozen_path(self.reports))).hexdigest()
        state=self.reports/"Dubletten_Gesamtpruefung_Fortschritt.json"
        state.write_text(json.dumps({"frozen_pin":frozen_pin,"cursor":1,"verified":[e],"blocked":{},"reference_cursor":2}));state.chmod(0o600)
        with self.assertRaisesRegex(ValueError,"REFERENCE_CURSOR"):
            b.prepare(self.reports,{},lambda _:None)
