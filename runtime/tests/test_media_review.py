"""Portable scheduler and proof-boundary checks; no device access."""
import json, tempfile, unittest
from pathlib import Path
from unittest.mock import patch, Mock
import media_review as m
import dauerbetrieb as scheduler
import daueraufgaben as tasks

class MediaReviewTests(unittest.TestCase):
    def photos(self,n=14,size=1024):
        return [{"bytes":size,"source":str(i)} for i in range(n)]
    def step(self,entries,progress=None,ready=lambda e:None,check=lambda e,d:{"status":"VERIFIED"},kind="photo"):
        return m.advance(kind,entries,progress or {},pin="a"*64,ready=ready,check=check,clock=lambda:0)
    def test_count_and_resume(self):
        rows=self.photos()
        state,p=self.step(rows)
        self.assertEqual((state,p["cursor"]),("CONTINUE",12))
        check=Mock(return_value={"status":"VERIFIED"})
        state,p=self.step(rows,p,check=check)
        self.assertEqual((state,p["verified"],check.call_count),("DONE",14,2))
    def test_byte_budget(self):
        state,p=self.step(self.photos(12,20*1024**2))
        self.assertEqual((state,p["cursor"]),("CONTINUE",2))
    def test_oversize_blocked(self):
        state,p=self.step(self.photos(1,100*1024**2))
        self.assertEqual((state,p["blocked"]),("DONE",1))
    def test_wait_preserves_cursor(self):
        state,p=self.step(self.photos(),ready=lambda e:"IO_PRESSURE")
        self.assertEqual((state,p["cursor"]),("WAIT_RESOURCES",0))
    def test_mid_slice_wait(self):
        state,p=self.step(self.photos(),ready=lambda e:"HEALTH" if e["source"]=="2" else None)
        self.assertEqual((state,p["cursor"],p["verified"]),("WAIT_RESOURCES",2,2))
    def test_timeout_preserves_cursor(self):
        state,p=self.step(self.photos(),check=Mock(side_effect=TimeoutError))
        self.assertEqual((state,p["cursor"]),("WAIT_RESOURCES",0))
    def test_bad_file_does_not_stop_independent_rows(self):
        state,p=self.step(self.photos(2),check=Mock(side_effect=[ValueError(),{"status":"VERIFIED"}]))
        self.assertEqual((state,p["blocked"],p["verified"]),("DONE",1,1))
    def test_changed_input_and_bad_cursor(self):
        with self.assertRaisesRegex(ValueError,"INPUT_CHANGED"):
            self.step(self.photos(),{"input_sha256":"b"*64})
        with self.assertRaisesRegex(ValueError,"CURSOR"):
            self.step(self.photos(),{"cursor":2})
    def test_audio_one_pair_only_and_no_authority(self):
        rows=[[{"bytes":100},{"bytes":200}]]*3
        state,p=self.step(rows,kind="audio",check=lambda e,d:{"status":"COMPARED","prefix_similarity":1})
        self.assertEqual((state,p["compared"]),("CONTINUE",1))
        self.assertFalse(p["authorizes_deletion"])
        self.assertFalse(p["quality_proven"])
        self.assertFalse(p["reference_proof"])
    def test_score(self):
        self.assertEqual(m.score([0]*100,[0]*100),1)
        self.assertEqual(m.score([0]*100,[0xffffffff]*100),0)
        self.assertEqual(m.score([0]*30,[0]*30),0)
    def test_missing_input_and_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)
            self.assertIsNone(m.load(p))
            f=p/m.INPUT;f.write_text('{"schema":"x","schema":"y"}');f.chmod(0o600)
            with self.assertRaisesRegex(ValueError,"DUPLICATE_KEY"):m.load(p)
    def test_no_lock_no_reads(self):
        with patch.object(m.health,"held_lock",return_value=False),patch.object(m,"load") as load:
            s,p=m.step("photo",{"cursor":1},reports=Path("/fixture"),mounted=None,host_health=None,load_reason=None,workload_reason=None,lock=None,catalog_path=None)
            self.assertEqual((s,p["cursor"]),("WAIT_RESOURCES",1));load.assert_not_called()
    def test_dispatch_and_report_existing_queue(self):
        with tempfile.TemporaryDirectory() as td:
            with scheduler.connect(Path(td)/"queue.db") as db:
                names={k:v for k,v in tasks.SPECS.items() if k.startswith("medien-")}
                self.assertEqual(len(names),2)
                scheduler.register(db,names,100)
                with patch.object(m,"step",return_value=("CONTINUE",{"cursor":1,"results":[{"private":"not in dashboard"}]})) as step:
                    self.assertEqual(scheduler.tick(db,lambda name,p:tasks.dispatch(name,p,cache_lock="fixture-lock"),now=lambda:1000),("medien-foto-pruefung","CONTINUE"))
                    self.assertEqual(step.call_args.args[0],"photo")
                    self.assertEqual(step.call_args.kwargs["lock"],"fixture-lock")
                row=next(x for x in scheduler.snapshot(db)["jobs"] if x["name"]=="medien-foto-pruefung")
                self.assertEqual(row["progress"],{"cursor":1})
                self.assertIn("results",json.loads(db.execute("select progress from jobs where name=?",("medien-foto-pruefung",)).fetchone()[0]))

    def fixture_photo(self):
        role="NVMe_OS";keepers=["SEAGATE_RETTUNG","SanDisk_RO"]
        e={"source_role":role,"source":str(m.batch.SOURCES[role][0]/"a.jpg"),"bytes":1024,"allocated_bytes":4096,"sha256":"a"*64,"copy_paths":{r:str(Path(m.batch.bv.MEDIA[r][0])/"a.jpg") for r in keepers}}
        proof={**e,"fingerprints":{r:[i,10,1024,11,12] for i,r in enumerate([role,*keepers],1)}}
        return e,proof

    def test_seed_validation_and_input_pin(self):
        e,proof=self.fixture_photo()
        data={"schema":"jodata-media-review-v1","photos":[e],"photo_seed":[proof],"audio":[]}
        with tempfile.TemporaryDirectory() as td:
            p=Path(td);f=p/m.INPUT
            f.write_text(json.dumps(data));f.chmod(0o600)
            pin,read=m.load(p)
            self.assertEqual(read,data);self.assertEqual(len(pin),64)
            data["photo_seed"][0]["fingerprints"]["NVMe_OS"][0]=2
            f.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError,"SEED_DEVICE_ALIAS"):m.load(p)

    def test_actual_step_reuses_seed_without_hash(self):
        e,proof=self.fixture_photo()
        with tempfile.TemporaryDirectory() as td:
            p=Path(td);f=p/m.INPUT
            f.write_text(json.dumps({"schema":"jodata-media-review-v1","photos":[e],"photo_seed":[proof],"audio":[]}));f.chmod(0o600)
            with patch.object(m.health,"held_lock",return_value=True),patch.object(m.health,"io_reason",return_value=None),patch.object(m.health,"health_ok",return_value=True),patch.object(m.health,"proof_current",return_value=True),patch.object(m.cycles,"context",return_value=(p,set(),0,1)),patch.object(m.batch,"verify_entry") as verify:
                s,v=m.step("photo",{},reports=p,mounted=None,host_health=None,load_reason=lambda:None,workload_reason=lambda:None,lock=None,catalog_path=None)
                self.assertEqual((s,v["verified"]),("DONE",1))
                self.assertEqual(v["results"][0]["fingerprints"],proof["fingerprints"])
                verify.assert_not_called()
                s,w=m.step("photo",v,reports=p,mounted=None,host_health=None,load_reason=lambda:None,workload_reason=lambda:None,lock=None,catalog_path=None)
                self.assertEqual(w,v);verify.assert_not_called()

    def test_audio_pair_path_and_size_limits(self):
        def row(role,name,size):
            return {"role":role,"path":str(Path(m.batch.bv.MEDIA[role][0])/name),"bytes":size}
        data={"schema":"jodata-media-review-v1","photos":[],"photo_seed":[],"audio":[[row("NVMe_OS","a.flac",1024),row("Toshiba_SATA","a.mp3",1024)]]}
        with tempfile.TemporaryDirectory() as td:
            p=Path(td);f=p/m.INPUT
            f.write_text(json.dumps(data));f.chmod(0o600)
            self.assertEqual(m.load(p)[1],data)
            data["audio"][0][0]["bytes"]=m.AUDIO_BYTES
            f.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError,"PAIR_BUDGET"):m.load(p)
