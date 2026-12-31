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
                    b.approval,"read_envelope",return_value=(pin,raw)),patch.object(
                    b,"references",return_value=set()),patch.object(
                    b.subprocess,"run",return_value=Mock(returncode=1,stderr=b"")):
                b.approval_path(self.reports).parent.mkdir()
                state,info=b.execute(self.reports,None,healthy)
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
        with patch.object(b,"references",side_effect=lambda entries,deadline:{e["source"] for e in entries}) as scan, patch.object(b,"verify_entry") as check:
            state,info=b.execute(self.reports,None,healthy)
            self.assertEqual(state,"WAIT_PROOF")
            self.assertEqual(scan.call_args.args[0],rows[:8])
            self.assertEqual(info["next_index"],8)
            state,info=b.execute(self.reports,None,healthy,info)
            self.assertEqual(scan.call_args.args[0],rows[8:16])
            self.assertEqual(info["next_index"],16)
            state,info=b.execute(self.reports,None,healthy,info)
            self.assertEqual(scan.call_args.args[0],rows[16:]+rows[:4])
            self.assertEqual(info["next_index"],4)
            self.assertEqual(info["manifest_sha256"],pin)
            check.assert_not_called()
            self.assertFalse(list(b.approval_path(self.reports).parent.glob("*.jsonl")))

    def test_reference_timeout_fails_closed_and_keeps_cursor(self):
        rows=[self.row(str(i)+".jpg") for i in range(12)]
        pin=self.approve_fixture(rows)
        healthy=lambda:{r:{"state":"AKTUELLE_INDIKATOREN_UNAUFFAELLIG"} for r in self.roles}
        with patch.object(b,"references",side_effect=TimeoutError("REFERENCE_TIME")),patch.object(b,"verify_entry") as check:
            state,info=b.execute(self.reports,None,healthy,{"next_index":5,"manifest_sha256":pin})
            self.assertEqual(state,"RETRY")
            self.assertEqual(info["next_index"],5)
            self.assertEqual(info["phase"],"REFERENCE_SCAN")
            self.assertEqual(info["removed"],0)
            check.assert_not_called()
            self.assertFalse(list(b.approval_path(self.reports).parent.glob("*.jsonl")))

    def test_cursor_from_other_manifest_not_reused(self):
        rows=[self.row(str(i)+".jpg") for i in range(12)]
        self.approve_fixture(rows)
        healthy=lambda:{r:{"state":"AKTUELLE_INDIKATOREN_UNAUFFAELLIG"} for r in self.roles}
        with patch.object(b,"references",side_effect=lambda entries,deadline:{e["source"] for e in entries}) as scan:
            b.execute(self.reports,None,healthy,{"next_index":9,"manifest_sha256":"b"*64})
            self.assertEqual(scan.call_args.args[0],rows[:8])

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
