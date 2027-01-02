import hashlib,json,tempfile,unittest,time,os
from pathlib import Path
from unittest.mock import patch,Mock
import cycle7_manifest_gate as m
import fresh_reference_gate as g
import genehmigte_dublettencharge as b
import dubletten_zyklen as z

class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup)
        self.root=Path(self.t.name)
        self.rows=[]
        for i in range(2):
            self.rows.append({"source_role":"NVMe_OS","source":str(b.SOURCES["NVMe_OS"][-1]/f"f{i}.mp3"),"bytes":3,
                "allocated_bytes":4096,"sha256":"a"*64,"copy_paths":{"WD1003":str(Path(b.bv.MEDIA["WD1003"][0])/f"f{i}.mp3"),"SanDisk_RO":str(Path(b.bv.MEDIA["SanDisk_RO"][0])/f"f{i}.mp3")},
                "fingerprints":{role:[n,1,3,4,5] for n,role in enumerate(("NVMe_OS","WD1003","SanDisk_RO"),1)}})
        raw=json.dumps({"entries":[b.candidate(e) for e in self.rows]}).encode()
        m.exclusive(b.frozen_path(self.root),raw)
        self.pin=hashlib.sha256(raw).hexdigest()
        patcher=patch.object(m,"PIN",self.pin);patcher.start();self.addCleanup(patcher.stop)
        self.receipt={"schema":"jodata-fresh-content-review-v1","frozen_pin":self.pin,"authorizes_deletion":False,"data_action":"NONE","rows":[{"index":i,"verified":e} for i,e in enumerate(self.rows)]}
        m.exclusive(self.root/m.CONTENT,json.dumps(self.receipt).encode())
        self.proof={"found":set(),"files":10,"large_files":2,"bytes":4096,"mixxx_locations":100,"scope":"a"*64}
        self.ready=self.root/z.MANIFEST
    def publish(self,recheck=lambda:True):
        with patch.object(g,"fresh",return_value=self.proof),patch.object(g,"current",return_value=True):
            return m.publish(self.root,self.rows,recheck)
    def test_exact_manifest_no_grant(self):
        state,info=self.publish();self.assertEqual(state,"DONE");self.assertEqual(info["ready_count"],2)
        raw=self.ready.read_bytes();self.assertTrue(m.prepared_mode(self.root,raw,info["manifest_sha256"]))
        self.assertFalse(b.approval_path(self.root).exists());self.assertEqual(b.execute(self.root,None,lambda:{})[0],"WAIT_APPROVAL")
    def test_incomplete_content_never_publishes(self):
        self.receipt["rows"].pop();(self.root/m.CONTENT).write_text(json.dumps(self.receipt))
        with self.assertRaisesRegex(ValueError,"CONTENT_INCOMPLETE"):self.publish()
        self.assertFalse(self.ready.exists())
    def test_changed_content_or_scope_stops(self):
        self.assertEqual(self.publish(lambda:False)[1]["reason"],"FRESH_CONTENT_STALE")
        with patch.object(g,"fresh",return_value=self.proof),patch.object(g,"current",return_value=False):
            self.assertEqual(m.publish(self.root,self.rows,lambda:True)[1]["reason"],"FRESH_REFERENCE_CHANGED")
        self.assertFalse(self.ready.exists())
    def test_new_reference_excluded(self):
        self.proof["found"]={self.rows[0]["source"]}
        state,info=self.publish();self.assertEqual(info["ready_count"],1)
        self.assertEqual(b.exact_plan(self.ready.read_bytes(),info["manifest_sha256"])["entries"],self.rows[1:])
    def test_all_referenced_no_manifest(self):
        self.proof["found"]={e["source"] for e in self.rows}
        self.assertEqual(self.publish()[1]["reason"],"NO_ELIGIBLE_ENTRIES");self.assertFalse(self.ready.exists())
    def test_unstable_reference_no_manifest(self):
        with patch.object(g,"fresh",side_effect=TimeoutError):
            self.assertEqual(m.publish(self.root,self.rows,lambda:True)[1]["reason"],"FRESH_REFERENCE_INCOMPLETE")
        self.assertFalse(self.ready.exists())
    def test_manifest_and_receipt_drift(self):
        _,info=self.publish();raw=self.ready.read_bytes();pin=info["manifest_sha256"]
        self.assertTrue(m.prepared_mode(self.root,raw,pin))
        (self.root/m.CONTENT).write_bytes((self.root/m.CONTENT).read_bytes()+b" ")
        with self.assertRaisesRegex(ValueError,"PREPARATION_BINDING"):m.prepared_mode(self.root,raw,pin)
    def test_missing_marker_prevents_register(self):
        raw=json.dumps({"schema":"jodata-duplicate-batch-v1","entries":self.rows}).encode()
        m.exclusive(self.ready,raw)
        with patch.object(z,"context",return_value=(self.root,set(),444,6)),self.assertRaisesRegex(ValueError,"PREPARATION_REQUIRED"):
            z.register(self.root,self.ready,hashlib.sha256(raw).hexdigest())
        self.assertFalse(b.approval_path(self.root).exists())
    def test_marker_recovery_reuses_only_exact_plan(self):
        _,info=self.publish();raw=self.ready.read_bytes();self.ready.unlink()
        self.assertEqual(self.publish()[1]["manifest_sha256"],info["manifest_sha256"])
        self.assertEqual(self.ready.read_bytes(),raw)
        self.ready.unlink();self.proof["found"]={self.rows[0]["source"]}
        with self.assertRaisesRegex(ValueError,"MARKER_CONFLICT"):self.publish()
        self.assertFalse(self.ready.exists())
    def test_strict_execution_requires_fresh_gate_after_approval(self):
        _,info=self.publish();pin=info["manifest_sha256"]
        with patch.object(z,"context",return_value=(self.root,set(),444,6)):
            z.register(self.root,self.ready,pin)
        health=lambda:{r:{"state":"AKTUELLE_INDIKATOREN_UNAUFFAELLIG"} for r in ("NVMe_OS","WD1003","SanDisk_RO")}
        import duplicate_review_cycle7 as r
        with patch.object(r,"io_reason",return_value=None),patch.object(g,"fresh",side_effect=TimeoutError("REFERENCE_TIME")) as scan,patch.object(b,"verify_entry",return_value=self.rows[0]) as verify,patch.object(b,"references") as old:
            state,info=b.execute(self.root,None,health)
            self.assertEqual(state,"RETRY");self.assertEqual(info["removed"],0);self.assertEqual(len(scan.call_args.args[0]),1);verify.assert_called_once();old.assert_not_called()
        self.assertFalse(list(b.approval_path(self.root).parent.glob("*.jsonl")))
    def test_strict_execution_detects_reference(self):
        _,info=self.publish();pin=info["manifest_sha256"]
        with patch.object(z,"context",return_value=(self.root,set(),444,6)):z.register(self.root,self.ready,pin)
        health=lambda:{r:{"state":"AKTUELLE_INDIKATOREN_UNAUFFAELLIG"} for r in ("NVMe_OS","WD1003","SanDisk_RO")}
        import duplicate_review_cycle7 as r
        with patch.object(r,"io_reason",return_value=None),patch.object(g,"fresh",return_value={"found":{self.rows[0]["source"]}}),patch.object(b,"verify_entry",return_value=self.rows[0]) as verify:
            state,info=b.execute(self.root,None,health)
            self.assertEqual(state,"WAIT_PROOF");self.assertEqual(info["blocked"],{"REFERENCE":1});verify.assert_called_once()
    def test_marker_required_even_with_direct_approval_envelope(self):
        _,info=self.publish();pin=info["manifest_sha256"]
        with patch.object(z,"context",return_value=(self.root,set(),444,6)):z.register(self.root,self.ready,pin)
        (self.root/m.MARKER).unlink()
        with patch.object(b,"verify_entry") as verify,self.assertRaisesRegex(ValueError,"PREPARATION_REQUIRED"):
            b.execute(self.root,None,lambda:{})
        verify.assert_not_called()

class StrictSyntheticTests(unittest.TestCase):
    def run_case(self,mode):
        import duplicate_review_cycle7 as review
        import sqlite3
        from contextlib import closing,ExitStack
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);reports=root/"reports";reports.mkdir(mode=0o700)
            home=root/"home";home.mkdir();(home/"JoStage").mkdir();(home/".mixxx").mkdir()
            ref=home/"JoStage/ref.json";ref.write_text("unrelated")
            with closing(sqlite3.connect(home/".mixxx/mixxxdb.sqlite")) as db,db:
                db.execute("create table track_locations(location text)")
            roots={r:root/r for r in ("NVMe_OS","WD1003","SanDisk_RO")}
            for path in roots.values():path.mkdir();(path/"test.mp3").write_bytes(b"synthetic data")
            source=roots["NVMe_OS"]/"test.mp3";st=source.stat()
            e={"source_role":"NVMe_OS","source":str(source),"bytes":st.st_size,"allocated_bytes":st.st_blocks*512,"sha256":hashlib.sha256(source.read_bytes()).hexdigest(),"copy_paths":{r:str(path/"test.mp3") for r,path in roots.items() if r!="NVMe_OS"}}
            media={r:(path,"fixture",path.stat().st_dev) for r,path in roots.items()}
            healthy=lambda:{r:{"state":review.HEALTHY} for r in roots}
            with patch.object(b,"SOURCES",{"NVMe_OS":(roots["NVMe_OS"],)}),patch.object(b.bv,"MEDIA",{r:(str(path),"fixture","fixture") for r,path in roots.items()}),patch.object(b,"baseline",return_value=media):
                row=b.verify_entry(e,None,time.monotonic()+10)
                raw=json.dumps({"schema":"jodata-duplicate-batch-v1","entries":[row]}).encode();pin=hashlib.sha256(raw).hexdigest()
                m.exclusive(reports/z.MANIFEST,raw);b.approval_path(reports).parent.mkdir()
                realfresh=g.fresh;realcurrent=g.current;calls=[]
                def current(proof,entries,deadline):
                    calls.append(1)
                    if mode=="before" and len(calls)==1 or mode=="after" and len(calls)==2:ref.write_text("test.mp3")
                    return realcurrent(proof,entries,deadline,home)
                with patch.object(b,"exact_plan",return_value={"entries":[row]}),patch.object(b.approval,"read_envelope",return_value=(pin,raw)),patch.object(m,"prepared_mode",return_value=True),patch.object(review,"io_reason",return_value=None),patch.object(g,"fresh",side_effect=lambda es,d:realfresh(es,d,home)),patch.object(g,"current",side_effect=current),patch.object(b.subprocess,"run",return_value=Mock(returncode=1,stderr=b"")):
                    original_verify=b.verify_entry
                    order=[]
                    def verified(*args,**kwargs):
                        result=original_verify(*args,**kwargs);order.append("hash")
                        if mode=="during_hash":ref.write_text("test.mp3")
                        return result
                    def scanned(es,deadline):
                        order.append("reference")
                        return realfresh(es,deadline,home)
                    with patch.object(b,"verify_entry",side_effect=verified),patch.object(g,"fresh",side_effect=scanned):
                        state,info=b.execute(reports,None,healthy)
                    self.assertEqual(order,["hash","reference"])
                receipts=list(b.approval_path(reports).parent.glob("*.jsonl"))
                self.assertTrue(all(Path(path).read_bytes()==b"synthetic data" for path in e["copy_paths"].values()))
                if mode=="success":
                    self.assertEqual((state,info["removed"]),("DONE",1));self.assertFalse(source.exists());self.assertEqual(len(receipts),1)
                    self.assertEqual([json.loads(line)["event"] for line in receipts[0].read_text().splitlines()],["INTENT","REMOVED"])
                else:
                    self.assertEqual(info["removed"],0);self.assertTrue(source.exists())
                    if mode=="before":
                        self.assertEqual(info["diagnostic"]["phase"],"REFERENCE_BEFORE_INTENT")
                        self.assertEqual(info["diagnostic"]["code"],"FRESH_REFERENCE_CHANGED")
                    if mode=="after":
                        self.assertEqual(info["diagnostic"]["phase"],"REFERENCE_AFTER_INTENT")
                        self.assertEqual(info["diagnostic"]["code"],"FRESH_REFERENCE_CHANGED_AFTER_INTENT")
                    if mode in ("before","during_hash"):self.assertFalse(receipts)
                    else:
                        self.assertEqual(len(receipts),1)
                        self.assertEqual([json.loads(line)["event"] for line in receipts[0].read_text().splitlines()],["INTENT","SAFE_ABORT"])
    def test_strict_real_fixture_full_path(self):self.run_case("success")
    def test_strict_reference_added_during_hash(self):self.run_case("during_hash")
    def test_strict_changed_reference_before_intent(self):self.run_case("before")
    def test_strict_changed_reference_after_intent(self):self.run_case("after")

class DispatchPublicationTests(unittest.TestCase):
    def test_existing_job_opts_in_to_manifest_preparation_only(self):
        import daueraufgaben as d
        import duplicate_review_cycle7 as r
        with patch.object(d,"background_load_reason",return_value=None),patch.object(r,"step",return_value=("CONTINUE",{})) as step,patch.object(d.dubletten_zyklen,"execute") as execute:
            self.assertEqual(d.dispatch("dubletten-pruefung",{},cache_lock=object())[0],"CONTINUE")
            self.assertIs(step.call_args.kwargs["publish_manifest"],True)
            execute.assert_not_called()
    def test_sqlite_busy_is_wait_proof(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)
            entry={"source_role":"NVMe_OS","source":str(b.SOURCES["NVMe_OS"][-1]/"f.mp3"),"bytes":3,
                "allocated_bytes":4096,"sha256":"a"*64,"copy_paths":{"WD1003":str(Path(b.bv.MEDIA["WD1003"][0])/"f.mp3"),"SanDisk_RO":str(Path(b.bv.MEDIA["SanDisk_RO"][0])/"f.mp3")},
                "fingerprints":{role:[n,1,3,4,5] for n,role in enumerate(("NVMe_OS","WD1003","SanDisk_RO"),1)}}
            raw=json.dumps({"entries":[b.candidate(entry)]}).encode();pin=hashlib.sha256(raw).hexdigest()
            m.exclusive(b.frozen_path(root),raw)
            receipt={"schema":"jodata-fresh-content-review-v1","frozen_pin":pin,"authorizes_deletion":False,"data_action":"NONE","rows":[{"index":0,"verified":entry}]}
            m.exclusive(root/m.CONTENT,json.dumps(receipt).encode())
            with patch.object(m,"PIN",pin),patch.object(g,"fresh",side_effect=sqlite3.OperationalError("locked")):
                self.assertEqual(m.publish(root,[entry],lambda:True)[1]["reason"],"FRESH_REFERENCE_INCOMPLETE")
            self.assertFalse((root/z.MANIFEST).exists())
