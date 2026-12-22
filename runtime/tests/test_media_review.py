"""Portable scheduler and proof-boundary checks; no device access."""
import json, tempfile, unittest, subprocess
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
                self.assertEqual((s,w["verified"],w["stale"]),("DONE",1,0));verify.assert_not_called()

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

    def test_ffmpeg_timeout_retries_then_blocks_and_advances(self):
        rows=[[{"bytes":100},{"bytes":200}]]*2
        fail=Mock(side_effect=subprocess.TimeoutExpired("fixture",1))
        state,p=self.step(rows,kind="audio",check=fail)
        self.assertEqual((state,p["cursor"],p["timeout_retries"]),("WAIT_RESOURCES",0,1))
        state,p=self.step(rows,p,kind="audio",check=fail)
        self.assertEqual((state,p["cursor"],p["timeout_retries"]),("WAIT_RESOURCES",0,2))
        state,p=self.step(rows,p,kind="audio",check=fail)
        self.assertEqual((state,p["cursor"],p["blocked"]),("CONTINUE",1,1))
        self.assertNotIn("timeout_retries",p)
        self.assertEqual(p["results"][0]["reason"],"REPEATED_READ_TIMEOUT")
        state,p=self.step(rows,p,kind="audio",check=lambda e,d:{"status":"COMPARED"})
        self.assertEqual((state,p["compared"]),("DONE",1))
    def test_resource_change_does_not_consume_retry(self):
        state,p=self.step(self.photos(),check=Mock(side_effect=TimeoutError("RESOURCES_CHANGED")))
        self.assertEqual((state,p["cursor"]),("WAIT_RESOURCES",0))
        self.assertNotIn("timeout_retries",p)
    def test_recheck_bounded_and_stale_evidence_retained(self):
        rows=self.photos(14)
        _,p=self.step(rows);_,p=self.step(rows,p)
        current=Mock(side_effect=lambda e,r:e["source"]!="1")
        state,p=m.recheck_completed("photo",rows,p,pin="a"*64,ready=lambda e:None,current=current,clock=lambda:0)
        self.assertEqual((state,p["recheck_cursor"],p["stale"],p["verified"],current.call_count),("CONTINUE",12,1,13,12))
        self.assertEqual(p["results"][1]["status"],"STALE")
        state,p=m.recheck_completed("photo",rows,p,pin="a"*64,ready=lambda e:None,current=current,clock=lambda:0)
        self.assertEqual((state,p["recheck_cursor"],p["stale"],current.call_count),("DONE",0,1,14))
        self.assertFalse(p["authorizes_deletion"])
    def test_recheck_wait_does_not_consume(self):
        rows=self.photos(1);_,p=self.step(rows)
        current=Mock()
        state,p=m.recheck_completed("photo",rows,p,pin="a"*64,ready=lambda e:"IO_PRESSURE",current=current,clock=lambda:0)
        self.assertEqual((state,p["recheck_cursor"]),("WAIT_RESOURCES",0));current.assert_not_called()
    def test_recheck_wrong_input_refused(self):
        rows=self.photos(1);_,p=self.step(rows)
        with self.assertRaisesRegex(ValueError,"RECHECK_BINDING"):
            m.recheck_completed("photo",rows,p,pin="b"*64,ready=lambda e:None,current=Mock())
    def test_recheck_audio_only_one_and_preserves_identity_evidence(self):
        rows=[[{"bytes":100},{"bytes":200}]]*2
        _,p=self.step(rows,kind="audio",check=lambda e,d:{"status":"COMPARED","prefix_similarity":.99})
        _,p=self.step(rows,p,kind="audio",check=lambda e,d:{"status":"COMPARED","prefix_similarity":.99})
        state,p=m.recheck_completed("audio",rows,p,pin="a"*64,ready=lambda e:None,current=lambda e,r:False,clock=lambda:0)
        self.assertEqual((state,p["compared"],p["stale"]),("CONTINUE",1,1))
        self.assertEqual(p["results"][0]["prefix_similarity"],.99)

    def test_audio_metadata_recheck_actual_step(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)
            files=[p/"a.flac",p/"a.mp3"]
            for f in files:f.write_bytes(b"fixture")
            entries=[{"role":"NVMe_OS","path":str(f),"bytes":f.stat().st_size} for f in files]
            proof={"status":"COMPARED","files":[{"identity":list(m.file_proof.inode_fields(f.stat()))} for f in files],"prefix_similarity":.99}
            progress={"input_sha256":"a"*64,"cursor":1,"results":[proof]}
            data={"photos":[],"photo_seed":[],"audio":[entries]}
            device=p.stat().st_dev
            with patch.object(m.health,"held_lock",return_value=True),patch.object(m.health,"io_reason",return_value=None),patch.object(m.health,"health_ok",return_value=True),patch.object(m.cycles,"context",return_value=(p,set(),0,1)),patch.object(m,"load",return_value=("a"*64,data)),patch.object(m,"audio_read") as read:
                def run(v):
                    return m.step("audio",v,reports=p,mounted=lambda r:(p,"fixture",device),host_health=None,load_reason=lambda:None,workload_reason=lambda:None,lock=None,catalog_path=None)
                state,v=run(progress)
                self.assertEqual((state,v["compared"],v["stale"]),("DONE",1,0))
                files[0].write_bytes(b"modified")
                state,v=run(v)
                self.assertEqual((state,v["compared"],v["stale"]),("DONE",0,1))
                self.assertEqual(v["results"][0]["prefix_similarity"],.99)
                read.assert_not_called()
