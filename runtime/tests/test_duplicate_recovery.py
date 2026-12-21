import hashlib,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import genehmigte_dublettencharge as b
import dubletten_zyklen as z

class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.rows=[]
        for i in range(3):
            self.rows.append(dict(source_role="NVMe_OS",source=str(b.SOURCES["NVMe_OS"][-1]/f"f{i}.flac"),bytes=4,
                allocated_bytes=4096,sha256="a"*64,copy_paths={
                    "WD1003":str(Path(b.bv.MEDIA["WD1003"][0])/f"f{i}.flac"),
                    "SanDisk_RO":str(Path(b.bv.MEDIA["SanDisk_RO"][0])/f"f{i}.flac")},
                fingerprints={"NVMe_OS":[1,i+1,4,5,6],"WD1003":[2,i+1,4,5,6],"SanDisk_RO":[3,i+1,4,5,6]}))
        raw=json.dumps({"schema":"jodata-duplicate-batch-v1","entries":self.rows}).encode()
        self.oldpin=hashlib.sha256(raw).hexdigest()
        p=self.root/z.MANIFEST;p.write_bytes(raw);p.chmod(0o600)
        b.approval.register(self.root,p,self.oldpin,validate=b.exact_plan,target_path=b.approval_path,max_manifest_bytes=b.MAX_MANIFEST)
        self.oldjournal=b.journal_path(self.root,self.oldpin,0)
        self.receipt(self.oldpin,0,["INTENT"])
        self.original=self.oldjournal.read_bytes()
        self.recovery={"schema":"jodata-duplicate-recovery-v1","original_manifest_sha256":self.oldpin,
            "entries":[{"index":0,"intent_sha256":hashlib.sha256(self.original).hexdigest()}]}
    def receipt(self,pin,i,events):
        p=b.journal_path(self.root,pin,i)
        p.write_text("".join(json.dumps(dict(event=ev,manifest_sha256=pin,index=i,allocated_bytes=4096))+"\n" for ev in events))
        p.chmod(0o600)
    def plan(self,obj=None):
        raw=json.dumps(obj or self.recovery).encode()
        return raw,hashlib.sha256(raw).hexdigest()
    def register(self):
        raw,pin=self.plan()
        p=self.root/"recovery.json";p.write_bytes(raw);p.chmod(0o600)
        with patch("cycle7_manifest_gate.prepared_mode",return_value=True):
            z.register_recovery(self.root,p,pin)
        return pin
    def test_no_new_grant_never_replays(self):
        self.assertEqual(b.recovery_authority(self.root,self.oldpin,self.rows),{})
        self.assertEqual(b.effective_journal(self.root,self.oldpin,0,{}),(self.oldpin,self.oldjournal))
    def test_exact_fresh_grant_keeps_old_receipt(self):
        pin=self.register()
        r=b.recovery_authority(self.root,self.oldpin,self.rows)
        self.assertEqual(r,{0:pin})
        self.assertEqual(self.oldjournal.read_bytes(),self.original)
        self.assertNotEqual(b.effective_journal(self.root,self.oldpin,0,r)[1],self.oldjournal)
        self.assertEqual(b.effective_journal(self.root,self.oldpin,1,r)[0],self.oldpin)
    def test_changed_old_journal_blocks(self):
        pin=self.register();self.receipt(self.oldpin,0,["INTENT","REMOVED"])
        with self.assertRaisesRegex(ValueError,"RECOVERY_INTENT_CHANGED"):b.recovery_authority(self.root,self.oldpin,self.rows)
    def test_no_pending_entry_can_be_reauthorized(self):
        self.recovery["entries"][0]["index"]=1
        raw,pin=self.plan()
        with self.assertRaisesRegex(ValueError,"RECOVERY_INTENT_CHANGED"):b.recovery_plan(self.root,raw,pin,self.oldpin,self.rows)
    def test_wrong_original_or_duplicate_row_blocks(self):
        self.recovery["original_manifest_sha256"]="b"*64
        raw,pin=self.plan()
        with self.assertRaisesRegex(ValueError,"RECOVERY_SCOPE"):b.recovery_plan(self.root,raw,pin,self.oldpin,self.rows)
        self.recovery["original_manifest_sha256"]=self.oldpin
        self.recovery["entries"]*=2
        raw,pin=self.plan()
        with self.assertRaisesRegex(ValueError,"RECOVERY_INDEX"):b.recovery_plan(self.root,raw,pin,self.oldpin,self.rows)
    def test_cycle_waits_for_new_terminal_result(self):
        pin=self.register()
        self.receipt(self.oldpin,1,["INTENT","REMOVED"])
        self.receipt(self.oldpin,2,["INTENT","REMOVED"])
        with patch("cycle7_manifest_gate.prepared_mode",return_value=True):
            self.assertIsNone(z.completed(self.root))
            self.receipt(pin,0,["INTENT"])
            self.assertIsNone(z.completed(self.root))
            self.receipt(pin,0,["INTENT","REMOVED"])
            self.assertEqual(z.completed(self.root),(self.oldpin,self.rows))
        self.assertEqual(self.oldjournal.read_bytes(),self.original)
    def test_recovery_requires_strict_gate(self):
        self.register()
        with patch("cycle7_manifest_gate.prepared_mode",return_value=False):
            with self.assertRaisesRegex(ValueError,"RECOVERY_REQUIRES_STRICT_REFERENCE"):
                b.execute(self.root,None,lambda:{})
    def test_new_interrupted_attempt_blocks(self):
        pin=self.register();self.receipt(pin,0,["INTENT"])
        self.receipt(self.oldpin,1,["INTENT","REMOVED"])
        self.receipt(self.oldpin,2,["INTENT","REMOVED"])
        with patch("cycle7_manifest_gate.prepared_mode",return_value=True),patch("duplicate_review_cycle7.io_reason",return_value=None),patch.object(b,"verify_entry") as verify:
            state,info=b.execute(self.root,None,lambda:{})
            self.assertEqual(state,"WAIT_PROOF")
            self.assertEqual(info["removed"],2)
            self.assertEqual(info["blocked"],{"INTERRUPTED_RECEIPT":1})
            verify.assert_not_called()

    def test_strict_recovery_executes_fresh_attempt_and_retains_keepers(self):
        # Synthetic data only. Independent physical-device checks are mocked
        # because temporary directories share a device.
        from unittest.mock import Mock
        import time
        with tempfile.TemporaryDirectory() as t:
            reports=Path(t)
            roots={r:reports/r for r in ("NVMe_OS","WD1003","SanDisk_RO")}
            for p in roots.values():p.mkdir()
            for p in roots.values():(p/"fixture").write_bytes(b"synthetic recovery")
            src=roots["NVMe_OS"]/"fixture"
            s=src.stat()
            e=dict(source_role="NVMe_OS",source=str(src),bytes=s.st_size,
                allocated_bytes=s.st_blocks*512,sha256=hashlib.sha256(src.read_bytes()).hexdigest(),
                copy_paths={r:str(p/"fixture") for r,p in roots.items() if r!="NVMe_OS"})
            media={r:(p,"synthetic",p.stat().st_dev) for r,p in roots.items()}
            healthy=lambda:{r:{"state":"AKTUELLE_INDIKATOREN_UNAUFFAELLIG"} for r in roots}
            with patch.object(b,"SOURCES",{"NVMe_OS":(roots["NVMe_OS"],)}),patch.object(
                b.bv,"MEDIA",{r:(str(p),"synthetic","fixture") for r,p in roots.items()}),patch.object(
                b,"baseline",return_value=media):
                entry=b.verify_entry(e,None,time.monotonic()+10)
                raw=json.dumps({"schema":"jodata-duplicate-batch-v1","entries":[entry]}).encode()
                oldpin=hashlib.sha256(raw).hexdigest()
                p=reports/z.MANIFEST;p.write_bytes(raw);p.chmod(0o600)
                folder=b.approval_path(reports).parent;folder.mkdir()
                orig=b.journal_path(reports,oldpin,0)
                orig.write_text(json.dumps({"event":"INTENT","manifest_sha256":oldpin,"index":0})+"\n");orig.chmod(0o600)
                original=orig.read_bytes()
                recovery=json.dumps({"schema":"jodata-duplicate-recovery-v1","original_manifest_sha256":oldpin,
                    "entries":[{"index":0,"intent_sha256":hashlib.sha256(original).hexdigest()}]}).encode()
                pin=hashlib.sha256(recovery).hexdigest()
                for path,mp,mraw in ((b.approval_path(reports),oldpin,raw),(b.recovery_approval_path(reports),pin,recovery)):
                    path.write_text(json.dumps({"pin":mp,"manifest":mraw.decode()}));path.chmod(0o600)
                with patch.object(b,"exact_plan",return_value={"entries":[entry]}),patch(
                    "cycle7_manifest_gate.prepared_mode",return_value=True),patch(
                    "duplicate_review_cycle7.io_reason",return_value=None),patch(
                    "fresh_reference_gate.fresh",return_value={"found":set()}),patch(
                    "fresh_reference_gate.current",return_value=True),patch.object(
                    b.subprocess,"run",return_value=Mock(returncode=1,stderr=b"")):
                    state,info=b.execute(reports,None,healthy)
                    self.assertEqual((state,info["removed"]),("DONE",1))
                    self.assertFalse(src.exists())
                    self.assertEqual(orig.read_bytes(),original)
                    _,events=b.journal_events(b.journal_path(reports,pin,0),pin,0)
                    self.assertEqual([x["event"] for x in events],["INTENT","REMOVED"])
                    self.assertTrue(all(Path(p).read_bytes()==b"synthetic recovery" for p in e["copy_paths"].values()))
                    self.assertEqual(z.completed(reports),(oldpin,[entry]))
