import hashlib,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch,Mock
from contextlib import ExitStack
import duplicate_review_cycle7 as r
import importlib.util
here=Path(__file__).resolve().parent
module_path=(here.parent if here.name=="tests" else here)/"daueraufgaben.py"
spec=importlib.util.spec_from_file_location("candidate_daueraufgaben",module_path)
d=importlib.util.module_from_spec(spec);spec.loader.exec_module(d)

class CycleTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup)
        self.root=Path(self.t.name);self.cur=self.root/"cycle";self.cur.mkdir(mode=0o700)
        self.entries=[]
        for i in range(2):
            self.entries.append({"source_role":"NVMe_OS","source":str(r.b.SOURCES["NVMe_OS"][-1]/f"f{i}.mp3"),"bytes":3,
                "allocated_bytes":4096,"sha256":"a"*64,"copy_paths":{"WD1003":str(Path(r.b.bv.MEDIA["WD1003"][0])/f"f{i}.mp3"),"SanDisk_RO":str(Path(r.b.bv.MEDIA["SanDisk_RO"][0])/f"f{i}.mp3")}})
        raw=json.dumps({"entries":self.entries}).encode()
        f=r.b.frozen_path(self.cur);f.write_bytes(raw);f.chmod(0o600)
        self.pin=hashlib.sha256(raw).hexdigest()
        self.media={role:(self.root/role,"uuid",i) for i,role in enumerate(("NVMe_OS","WD1003","SanDisk_RO"),1)}
        self.health=lambda:({role:{"state":r.HEALTHY} for role in self.media},{"state":"PASSIVER_KERNELAUSSCHNITT","io_or_filesystem_errors":0,"usb_reset_messages":0})
        self.stack=ExitStack();self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(r,"PIN",self.pin))
        self.ctx=self.stack.enter_context(patch.object(r.z,"context",return_value=(self.cur,set(),444,6)))
        self.lock=self.stack.enter_context(patch.object(r,"held_lock",return_value=True))
        self.io=self.stack.enter_context(patch.object(r,"io_reason",return_value=None))
        self.current=self.stack.enter_context(patch.object(r,"proof_current",return_value=True))
        self.verify=self.stack.enter_context(patch.object(r.b,"verify_entry",side_effect=lambda e,*args:{**e,"fingerprints":{role:[i,1,3,4,5] for i,role in enumerate(self.media,1)}}))
        self.scan=self.stack.enter_context(patch.object(r.scanner,"step",return_value=({"proofs":{}},{"complete":True,"data_action":"NONE","authorizes_deletion":False})))
    def step(self,health=None,load=lambda:None,work=lambda:None):return r.step(self.root,self.media.get,health or self.health,load,work,object())
    def content(self):return json.loads(r.b.read_private(self.cur/r.CONTENT))
    def test_existing_job_only_other_cycle_fallback(self):
        self.ctx.return_value=(self.cur,set(),444,5)
        self.assertIsNone(self.step());self.verify.assert_not_called()
    def test_resource_and_lock_gates(self):
        self.lock.return_value=False
        self.assertEqual(self.step()[1]["reason"],"WORKER_LOCK_REQUIRED")
        self.lock.return_value=True;self.io.return_value="IO_PRESSURE"
        self.assertEqual(self.step()[0],"WAIT_RESOURCES");self.verify.assert_not_called()
    def test_health_and_media_fail(self):
        self.assertEqual(self.step(health=lambda:({},{}))[1]["reason"],"HEALTH")
        self.media.pop("WD1003");self.assertEqual(self.step()[0],"WAIT_MEDIA")
        self.verify.assert_not_called()
    def test_one_hash_per_tick_then_scan_never_authorizes(self):
        self.assertEqual(self.step()[1]["fresh_count"],1)
        self.assertEqual(self.step()[1]["fresh_count"],2)
        self.assertEqual(self.verify.call_count,2);self.scan.assert_not_called()
        s,i=self.step();self.assertEqual(s,"WAIT_PROOF");self.assertFalse(i["authorizes_deletion"])
        self.assertEqual(self.step()[1]["reason"],"FRESH_EXECUTION_GATE_NOT_INTEGRATED");self.scan.assert_called_once()
        self.assertFalse((self.cur/r.z.MANIFEST).exists());self.assertFalse(r.b.approval_path(self.cur).exists())
    def test_stale_previous_proof_rehashed(self):
        self.step();self.current.return_value=False
        self.assertEqual(self.step()[1]["fresh_count"],1)
        self.assertEqual(self.verify.call_count,2);self.assertEqual(self.content()["rows"][0]["index"],0)
    def test_authority_exists_blocks_review(self):
        (self.cur/r.z.MANIFEST).write_text("{}")
        self.assertEqual(self.step()[1]["reason"],"AUTHORITY_EXISTS_NO_REVIEW");self.verify.assert_not_called()
    def test_frozen_protected_rejected(self):
        self.ctx.return_value=(self.cur,{self.entries[0]["source"]},444,6)
        with self.assertRaisesRegex(ValueError,"PROTECTED"):self.step()
    def test_bound_receipt_rejects_duplicate(self):
        self.step();s=self.content();s["rows"].append(s["rows"][0])
        r.store(self.cur/r.CONTENT,s)
        with self.assertRaisesRegex(ValueError,"RECEIPT_BINDING"):self.step()
    def test_reference_partial_and_reuse(self):
        self.step();self.step();self.scan.return_value=({"proofs":{"one":[]}},{"complete":False})
        self.assertEqual(self.step()[0],"CONTINUE")
        self.step();self.assertEqual(self.scan.call_args.args[2],{"proofs":{"one":[]}})
    def test_reference_stale_during_scan(self):
        self.step();self.step()
        self.current.side_effect=[True,True,False]
        self.assertEqual(self.step()[1]["reason"],"FRESH_CONTENT_STALE")
        self.assertFalse((self.cur/r.REFERENCE).exists())
    def test_dispatch_preserves_existing_execution_and_fallback(self):
        with patch.object(d,"background_load_reason",return_value=None),patch.object(r,"step",return_value=None) as new,patch.object(d.dubletten_zyklen,"prepare",return_value=("WAIT_PROOF",{})) as old,patch.object(d.dubletten_zyklen,"execute",return_value=("WAIT_APPROVAL",{})) as execute:
            self.assertEqual(d.dispatch("dubletten-pruefung",{})[0],"WAIT_PROOF");new.assert_called_once();old.assert_called_once()
            self.assertEqual(d.dispatch("dubletten-ausfuehrung",{})[0],"WAIT_APPROVAL");execute.assert_called_once();new.assert_called_once()

class LockTests(unittest.TestCase):
    def test_actual_existing_lock(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t);f=p/"dauerbetrieb.lock";f.touch()
            with f.open("a") as first,f.open("a") as other:
                self.assertTrue(r.held_lock(first,p));self.assertFalse(r.held_lock(other,p))
            self.assertFalse(r.held_lock(None,p))
