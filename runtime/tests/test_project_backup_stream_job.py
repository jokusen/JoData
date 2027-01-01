import gzip,hashlib,json,sqlite3,tempfile,unittest
from contextlib import closing,ExitStack
from pathlib import Path
from unittest.mock import patch
import project_backup_stream_job as a
import project_backup_budget as b
import project_backup_jobs as j
import project_backup_control as c
import dauerbetrieb as scheduler
import daueraufgaben as tasks

class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup)
        self.root=Path(self.t.name);self.store=self.root/"store";self.store.mkdir()
        self.reports=self.root/"reports";self.receipts=self.reports/"projektsicherung";self.receipts.mkdir(parents=True)
        self.stack=ExitStack();self.addCleanup(self.stack.close)
        for k,v in (("STORE",self.store),("HOME",self.root),("REPORTS",self.reports)):
            self.stack.enter_context(patch.object(j,k,v))
        self.stack.enter_context(patch.object(j,"media_ready",return_value=None))
        self.stack.enter_context(patch.object(a,"BLOCK",4096))
        self.stack.enter_context(patch.object(a,"SLICE",4096))
        self.stack.enter_context(patch.object(a,"LARGE",4096))
        self.stack.enter_context(patch.object(b,"admission",side_effect=lambda st,home,n:b.plan(0,100*b.GIB,n)))
        self.raw=b"A"*4096+b"B"*4096+b"A"*4096+b"tail"
        self.row=self.export(self.raw)
        self.path=self.store/"databases/0"/self.row["file"]
        self.out=self.receipts/"compressed-database-0.json"
    def export(self,raw):
        h=hashlib.sha256(raw).hexdigest();p=self.store/"databases/0"/(h+".sqlite3")
        p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)
        row=dict(file=p.name,sha256=h,bytes=len(raw),restore_verified=True)
        (self.receipts/"database-0.json").write_text(json.dumps(row));return row
    def step(self,progress):
        return c.database_object(0,json.loads(json.dumps(progress)))
    def plan(self):
        progress={}
        for i in range(4):
            state,progress=self.step(progress)
            self.assertEqual(state,"CONTINUE")
        self.assertEqual(progress["stream_job"]["phase"],"write")
        self.assertFalse((self.store/"objects").exists())
        return progress
    def finish(self,progress):
        for i in range(12):
            state,progress=self.step(progress)
            if state=="DONE":return progress
            self.assertEqual(state,"CONTINUE")
        self.fail("not completed")
    def test_select_size(self):
        self.assertEqual(a.select_method(4096),"legacy-gzip");self.assertEqual(a.select_method(4097),"gzip-members-v1")
    def test_queue_checkpoint_and_legacy_restore(self):
        with closing(scheduler.connect(self.root/"queue.sqlite3")) as db:
            specs={"projekt-db-archiv/0":("backups",2,600,0),"projekt-kontrollarchiv":("backups",2,600,0)}
            scheduler.register(db,specs,100)
            with db:db.execute("update jobs set state='DONE',due=10000 where name='projekt-kontrollarchiv'")
            for n in range(9):
                outcome=scheduler.tick(db,tasks.dispatch,now=lambda:100+n*2)
                self.assertEqual(outcome[0],"projekt-db-archiv/0")
                self.assertEqual(outcome[1],"DONE" if n==8 else "CONTINUE")
                if n<8:self.assertFalse(self.out.exists())
            self.assertLess(db.execute("select due from jobs where name='projekt-kontrollarchiv'").fetchone()[0],10000)
        result=json.loads(self.out.read_text())
        data=b"".join((self.store/"objects"/e["sha256"]).read_bytes() for e in result["chunks"])
        self.assertEqual(gzip.decompress(data),self.raw)
        self.assertEqual(hashlib.sha256(data).hexdigest(),result["sha256"])
        self.assertEqual(len(list((self.store/"objects").iterdir())),3)
        self.assertEqual(self.path.read_bytes(),self.raw)
    def test_capacity_denies_before_any_write(self):
        p=self.plan()
        with patch.object(b,"admission",return_value=b.plan(b.STORE_CEILING,100*b.GIB,1)):
            state,after=self.step(p)
        self.assertEqual(state,"WAIT_RESOURCES");self.assertEqual(after["stream_job"],p["stream_job"])
        self.assertFalse(self.out.exists());self.assertFalse((self.store/"objects").exists())
    def test_media_wait_retains_progress(self):
        p=self.plan()
        with patch.object(j,"media_ready",return_value="fixture busy"):
            state,after=self.step(p)
        self.assertEqual(state,"WAIT_RESOURCES");self.assertEqual(after["stream_job"],p["stream_job"])
    def test_replay_written_block_no_duplicate(self):
        p=self.plan();state,after=self.step(p);self.assertEqual(state,"CONTINUE")
        files=list((self.store/"objects").iterdir());self.assertEqual(len(files),1)
        state,repeat=self.step(p);self.assertEqual(repeat,after);self.assertEqual(list((self.store/"objects").iterdir()),files)
        self.finish(after)
    def test_source_receipt_changes_restart_plan(self):
        p=self.plan();self.export(b"C"*12288+b"tail")
        state,after=self.step(p)
        self.assertEqual(state,"CONTINUE");self.assertEqual(after["stream_job"]["phase"],"plan")
        self.assertNotEqual(after["stream_job"]["binding"],p["stream_job"]["binding"])
    def test_corrupt_existing_member_never_publishes(self):
        p=self.plan();state,after=self.step(p)
        obj=next((self.store/"objects").iterdir());obj.write_bytes(b"x"*obj.stat().st_size)
        with self.assertRaises(ValueError):self.step(p)
        self.assertFalse(self.out.exists())
    def test_final_verification_refuses_corruption(self):
        p=self.plan()
        for i in range(4):state,p=self.step(p)
        self.assertEqual(p["stream_job"]["phase"],"verify")
        obj=next((self.store/"objects").iterdir());obj.write_bytes(b"x"*obj.stat().st_size)
        with self.assertRaisesRegex(ValueError,"MEMBER_HASH"):self.step(p)
        self.assertFalse(self.out.exists())
    def test_bad_checkpoint(self):
        p=self.plan();p["stream_job"]["cursor"]=100
        with self.assertRaisesRegex(ValueError,"CHECKPOINT_RANGE"):self.step(p)
    def test_small_format_unchanged(self):
        self.export(b"small")
        state,result=self.step({});self.assertEqual(state,"DONE")
        receipt=json.loads(self.out.read_text());self.assertEqual(gzip.decompress((self.store/"objects"/receipt["sha256"]).read_bytes()),b"small")
    def test_source_receipt_without_hash_rejected(self):
        self.row["file"]="../bad";(self.receipts/"database-0.json").write_text(json.dumps(self.row))
        with self.assertRaisesRegex(ValueError,"EXPORT_RECEIPT"):self.step({})
    def test_false_proof_does_not_dispatch(self):
        self.row["restore_verified"]=False;(self.receipts/"database-0.json").write_text(json.dumps(self.row))
        self.assertEqual(self.step({})[0],"WAIT_PROOF")
        self.assertFalse(self.out.exists())

    def test_store_full_reuses_verified_archive_without_writes(self):
        self.finish(self.plan())
        def snapshot():
            return {str(p.relative_to(self.root)):p.read_bytes()
                    for p in self.root.rglob("*") if p.is_file()}
        before=snapshot()
        with patch.object(j,"media_ready",return_value=j.STORE_LIMIT), \
             patch.object(a,"tick") as writer, \
             patch.object(c,"compress_object") as compress, \
             patch.object(j,"atomic") as publish, \
             patch.object(b,"admission") as capacity:
            state,after=self.step({})
            self.assertEqual(state,"DONE")
            self.assertTrue(after["store_full_read_only_reuse"])
            self.assertEqual(after["additional_archive_bytes"],0)
            for op in (writer,compress,publish,capacity):
                op.assert_not_called()
        self.assertEqual(snapshot(),before)

    def test_store_full_without_matching_archive_cannot_write(self):
        self.finish(self.plan())
        self.export(b"changed export")
        pending={"stream_job":{"fixture":1}}
        with patch.object(j,"media_ready",return_value=j.STORE_LIMIT), \
             patch.object(a,"tick") as writer, \
             patch.object(c,"compress_object") as compress:
            state,after=self.step(pending)
            self.assertEqual(state,"WAIT_RESOURCES")
            self.assertEqual(after["stream_job"],pending["stream_job"])
            writer.assert_not_called()
            compress.assert_not_called()

    def test_store_full_corrupt_archive_never_reports_done(self):
        self.finish(self.plan())
        obj=next((self.store/"objects").iterdir())
        obj.write_bytes(b"x"*obj.stat().st_size)
        with patch.object(j,"media_ready",return_value=j.STORE_LIMIT), \
             patch.object(a,"tick") as writer:
            with self.assertRaises((ValueError,OSError,EOFError)):
                self.step({})
            writer.assert_not_called()

    def test_noncapacity_media_failure_still_prevents_reuse(self):
        self.finish(self.plan())
        with patch.object(j,"media_ready",return_value="fixture busy"), \
             patch.object(a,"reuse_existing") as reuse:
            self.assertEqual(self.step({})[0],"WAIT_RESOURCES")
            reuse.assert_not_called()

    def test_changed_producer_receipt_during_reuse_rejected(self):
        self.finish(self.plan())
        real=a.reuse_existing
        def drift(*args,**kwargs):
            result=real(*args,**kwargs)
            (self.receipts/"database-0.json").write_text(json.dumps(self.row|{"changed":True}))
            return result
        with patch.object(j,"media_ready",return_value=j.STORE_LIMIT), \
             patch.object(a,"reuse_existing",side_effect=drift):
            with self.assertRaisesRegex(ValueError,"EXPORT_RECEIPT_CHANGED"):
                self.step({})

    def test_control_sequential_restore_and_exact_paths(self):
        self.finish(self.plan())
        receipt=json.loads(self.out.read_text())
        entries=[dict(path="sqlite/0.sqlite3.gz.part%05d"%i,**e) for i,e in enumerate(receipt["chunks"])]
        m=self.root/"manifest.json";m.write_text(json.dumps({"files":entries}))
        checks=[]
        real=c.cas._restore_file
        def observed(store,root,e):
            self.assertFalse(any(p.is_file() for p in root.rglob("*")))
            real(store,root,e);checks.append(e["path"])
        with patch.object(c.cas,"_restore_file",side_effect=observed):
            proof,cap=c.verify_control_sequential(self.store,m)
        self.assertIsNone(cap);self.assertEqual(proof["files"],len(entries))
        self.assertEqual(checks,[e["path"] for e in entries])
        self.assertFalse(list((self.store/"staging").glob("verify-control-*")))
    def test_control_ancestor_collision(self):
        self.finish(self.plan());receipt=json.loads(self.out.read_text())
        e=receipt["chunks"][0];m=self.root/"manifest.json"
        m.write_text(json.dumps({"files":[dict(path="a",**e),dict(path="a/b",**e)]}))
        with self.assertRaisesRegex(ValueError,"ancestor collision"):c.verify_control_sequential(self.store,m)
    def test_control_budget_stops_before_restore(self):
        self.finish(self.plan());e=json.loads(self.out.read_text())["chunks"][0]
        m=self.root/"manifest.json";m.write_text(json.dumps({"files":[dict(path="a",**e)]}))
        with patch.object(b,"admission",return_value=b.plan(b.STORE_CEILING,100*b.GIB,1)),patch.object(c.cas,"_restore_file") as restore:
            proof,cap=c.verify_control_sequential(self.store,m)
        self.assertIsNone(proof);self.assertFalse(cap["allowed"]);restore.assert_not_called()

    def test_existing_members_reused_without_writes(self):
        self.finish(self.plan())
        before=self.out.read_bytes()
        files={p:p.read_bytes() for p in (self.store/"objects").iterdir()}
        with patch.object(a,"tick") as writer:
            state,after=self.step({})
            self.assertEqual(state,"DONE");self.assertEqual(after["backup_method"],"existing-verified-archive")
            writer.assert_not_called()
        self.assertEqual(self.out.read_bytes(),before)
        self.assertEqual({p:p.read_bytes() for p in files},files)
    def test_existing_legacy_split_stream_reused(self):
        packed=gzip.compress(self.raw,mtime=0);objects=self.store/"objects";objects.mkdir()
        chunks=[]
        for data in (packed[:9],packed[9:]):
            sha=hashlib.sha256(data).hexdigest();(objects/sha).write_bytes(data);chunks.append(dict(sha256=sha,size=len(data)))
        r=dict(sha256=hashlib.sha256(packed).hexdigest(),size=len(packed),original_sha256=self.row["sha256"],original_bytes=len(self.raw),chunks=chunks,source_export_sha256=self.row["sha256"],restore_verified=True)
        self.out.write_text(json.dumps(r))
        self.assertEqual(self.step({})[1]["backup_method"],"existing-verified-archive")
    def test_reuse_corruption_fails_closed(self):
        self.finish(self.plan())
        receipt=json.loads(self.out.read_text());receipt["sha256"]="0"*64;self.out.write_text(json.dumps(receipt))
        with self.assertRaisesRegex(ValueError,"REUSE_COMPRESSED_HASH"):self.step({})

    def history_fixture(self):
        live = self.root/"live.sqlite3"
        live.write_bytes(b"synthetic live")
        self.stack.enter_context(patch.object(j, "DATABASES", (live,)))
        self.row.update(source=str(live), integrity_verified=True,
                        sqlite_check_mode="integrity_check", updated_unix=1)
        (self.receipts/"database-0.json").write_text(json.dumps(self.row))
        self.finish(self.plan())
        extra = self.path.parent/("f"*64+".sqlite3")
        extra.write_bytes(b"unverified")
        return extra

    def test_history_full_reuse_is_read_only_and_aggregated(self):
        import os
        extra = self.history_fixture()
        with patch.object(j,"media_ready",return_value=j.STORE_LIMIT):
            before = {p:p.stat().st_mtime_ns for p in self.root.rglob("*")}
            state, result = self.step({})
            self.assertEqual(before,{p:p.stat().st_mtime_ns for p in self.root.rglob("*")})
        self.assertEqual(state,"DONE")
        self.assertEqual(result["additional_archive_bytes"],0)
        review = result["db_history"]
        self.assertEqual(review["noncurrent_exports"],1)
        self.assertEqual(review["noncurrent_allocated_bytes"],os.stat(extra).st_blocks*512)
        self.assertEqual(review["approved_bytes"],0)
        self.assertNotIn(extra.name,json.dumps(review))
        self.assertNotIn(str(self.root),json.dumps(review))

    def test_history_local_archive_metadata_never_authorizes(self):
        import os,retention_evidence,hashlib
        extra=self.history_fixture()
        raw=extra.read_bytes();sha=hashlib.sha256(raw).hexdigest()
        actual=extra.with_name(sha+".sqlite3");extra.rename(actual)
        self.out.write_text(json.dumps(dict(original_sha256=sha,source_export_sha256=sha,
            original_bytes=len(raw),sha256="b"*64,size=3,chunks=[dict(sha256="b"*64,size=3)],
            restore_verified=True)));self.out.chmod(0o600)
        review=retention_evidence.database_history(j,0,self.row,self.path,a.stream.source_identity(self.path))
        self.assertEqual(review["local_historical_archive_receipt"],"EXACT_LOCAL_HISTORICAL_RECEIPT_METADATA_ONLY")
        self.assertEqual(review["local_historical_archive_matched_allocated_bytes"],actual.stat().st_blocks*512)
        self.assertFalse(review["independent_historical_restore_verified"])
        self.assertEqual(review["approved_bytes"],0)
        actual.with_name(actual.name+"-wal").touch()
        review=retention_evidence.database_history(j,0,self.row,self.path,a.stream.source_identity(self.path))
        self.assertEqual(review["local_historical_archive_matched_exports"],0)

    def test_sidecar_and_alias_protection(self):
        extra = self.history_fixture()
        extra.with_name(extra.name+"-wal").touch()
        (extra.parent/("b"*64+".sqlite3")).symlink_to(extra)
        (extra.parent/("c"*64+".sqlite3")).hardlink_to(extra)
        r = self.step({})[1]["db_history"]
        self.assertEqual((r["protected_exports"],r["noncurrent_exports"]),(3,0))
        self.assertEqual(r["other_entries"],1)

    def test_current_sidecar_holds_observation(self):
        self.history_fixture()
        self.path.with_name(self.path.name+"-journal").touch()
        r = self.step({})[1]["db_history"]
        self.assertEqual(r["reason"],"CURRENT_SIDECARS")
        self.assertEqual(r["noncurrent_exports"],1)
        self.assertEqual(r["approved_bytes"],0)

    def test_current_hardlink_blocks_history(self):
        self.history_fixture()
        (self.root/"alias").hardlink_to(self.path)
        self.assertEqual(self.step({})[1]["db_history"]["reason"],"CURRENT_UNSAFE")

    def test_stale_age_does_not_authorize_expiry(self):
        self.history_fixture()
        review = self.step({})[1]["db_history"]
        self.assertGreater(review["receipt_age_seconds"], 0)
        self.assertIn("HISTORY_POLICY_BOUNDARY",review["missing"])
        self.assertEqual(review["approved_bytes"],0)
        self.assertEqual(review["decision"],"NEEDS_PROOF")

    def test_unrelated_source_receipt(self):
        self.history_fixture()
        with patch.object(j,"DATABASES",(self.root/"different",)):
            self.assertEqual(self.step({})[1]["db_history"]["reason"],"DATABASE_RECEIPT")

    def test_observation_failure_preserves_archive(self):
        self.history_fixture()
        with patch("retention_evidence.database_history",side_effect=OSError):
            state, result = self.step({})
        self.assertEqual(state,"DONE")
        self.assertEqual(result["db_history"]["reason"],"OBSERVATION_UNAVAILABLE")

    def test_directory_cap_no_partial_totals(self):
        self.history_fixture()
        for i in range(255):
            (self.path.parent/str(i)).touch()
        r = self.step({})[1]["db_history"]
        self.assertEqual(r["reason"],"DIRECTORY_LIMIT")
        self.assertNotIn("noncurrent_exports",r)

    def test_no_stale_review_on_capacity_wait(self):
        self.history_fixture()
        self.export(b"replacement")
        with patch.object(j,"media_ready",return_value=j.STORE_LIMIT):
            state, result = self.step({"db_history":{"noncurrent_exports":123}})
        self.assertEqual(state,"WAIT_RESOURCES")
        self.assertNotIn("db_history",result)
        self.assertEqual(result["db_history_preview"]["approved_bytes"],0)
        self.assertNotEqual(result["db_history_preview"].get("noncurrent_exports"),123)

    def test_history_rechecks_metadata(self):
        import retention_evidence
        extra = self.history_fixture()
        original = Path.lstat
        def drift(path):
            observed = original(path)
            if path == extra:
                path.write_bytes(b"changed")
            return observed
        with patch.object(Path,"lstat",drift):
            r = retention_evidence.database_history(j,0,self.row,self.path,a.stream.source_identity(self.path))
        self.assertEqual(r["reason"],"OBSERVATION_CHANGED")

if __name__=="__main__":unittest.main()
