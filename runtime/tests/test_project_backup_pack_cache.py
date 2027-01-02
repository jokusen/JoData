import fcntl
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import project_backup_pack_cache as cache
import project_backup_store as cas
import project_backup_cloud as cloud
import project_backup_jobs as jobs

class PackCacheTests(unittest.TestCase):
    def setUp(self):
        idle=patch.object(cache,"unused",return_value=True)
        self.idle=idle.start()
        self.addCleanup(idle.stop)
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.store=self.root/"store";self.reports=self.root/"reports"
        self.store.mkdir(mode=0o700);self.reports.mkdir(mode=0o700)
        self.project="JoMeasure";self.parent="a"*32;self.idx=0
        self.gen=hashlib.sha256(f"{self.parent}:layout-v2:{self.idx}".encode()).hexdigest()[:32]
        self.data=b"synthetic object only"
        self.sha=hashlib.sha256(self.data).hexdigest()
        self.obj=self.store/"objects"/self.sha
        cas._write(self.obj,self.data,immutable=True)
        self.files=[dict(path="sample.txt",sha256=self.sha,size=len(self.data))]
        parent=dict(schema="jodata-project-cas-v1",project=self.project,generation=self.parent,
                    restore_verified=True,files=self.files,omissions=[],exclusions=[])
        self.parent_path=self.store/"manifests"/self.project/("1-"+self.parent+".json")
        self.write(self.parent_path,parent)
        self.mpath=self.store/"manifests"/self.project/"parts"/self.parent/"layout-v2"/"0.json"
        self.manifest=dict(parent,generation=self.gen,parent_generation=self.parent,part_index=0,
                      parts_total=1,layout_version=2,coverage_scope="PART_OF_PROJECT_GENERATION",
                      parent_manifest_sha256=hashlib.sha256(self.parent_path.read_bytes()).hexdigest())
        self.write(self.mpath,self.manifest)
        self.pack=self.store/"packs"/self.project/(self.gen+".tar.gz")
        self.pack.parent.mkdir(parents=True,mode=0o700)
        cloud.build_pack(self.store,self.mpath,self.pack)
        self.receipt=dict(schema="jodata-cloud-receipt-v1",project=self.project,generation=self.gen,
                external_verified=True,restore_verified=True,owner_only_checked=True,files=1,
                archive_bytes=self.pack.stat().st_size,sha256=hashlib.sha256(self.pack.read_bytes()).hexdigest(),
                remote_path="JoData-Projektarchive/"+self.project+"/"+self.pack.name)
        self.rpath=self.reports/"projektsicherung"/"cloud-parts"/self.project/self.parent/"layout-v2"/"0.json"
        self.write(self.rpath,self.receipt)
        self.grant=self.reports/"transport-cache-approval.json"
        self.write(self.grant,cache.GRANT)
        self.lock=(self.reports/"dauerbetrieb.lock").open("x+")
        os.chmod(self.lock.name,0o600);fcntl.flock(self.lock,fcntl.LOCK_EX)
        self.addCleanup(self.lock.close)
        self.originals={p:p.read_bytes() for p in (self.obj,self.parent_path,self.mpath,self.rpath)}
        self.rows=[dict(Path=self.pack.name,ID="test-cloud-object",IsDir=False,Size=self.receipt["archive_bytes"],
            Hashes={"sha256":self.receipt["sha256"]},Metadata={"owner":"fixture@example.invalid",
            "permissions":json.dumps([dict(type="user",role="owner",emailAddress="fixture@example.invalid")])})]
    @staticmethod
    def write(path,value):
        path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        path.write_text(json.dumps(value));os.chmod(path,0o600)
    def probe(self,receipt,timeout):
        self.assertEqual(receipt,self.receipt)
        self.assertGreater(timeout,0)
        return self.rows
    def run_cache(self,probe=None,lock=True):
        return cache.reclaim_one(self.store,self.reports,self.project,self.lock if lock else None,
                                 probe=probe or self.probe)
    def protected(self):
        self.assertTrue(self.pack.exists())
    def test_exact_cache_only_and_idempotent(self):
        before=self.pack.stat().st_blocks*512
        self.assertEqual(self.run_cache(),before);self.assertFalse(self.pack.exists())
        self.assertEqual(self.run_cache(),0)
        for p,raw in self.originals.items():self.assertEqual(p.read_bytes(),raw)
    def test_missing_approval(self):
        self.grant.unlink();self.assertEqual(self.run_cache(),0);self.protected()
    def test_revoked_approval(self):
        self.write(self.grant,dict(cache.GRANT,enabled=False));self.assertEqual(self.run_cache(),0);self.protected()
    def test_wrong_approval_scope(self):
        self.write(self.grant,dict(cache.GRANT,scope="all_files"));self.assertEqual(self.run_cache(),0);self.protected()
    def test_no_lock(self):
        self.assertEqual(self.run_cache(lock=False),0);self.protected()
    def test_cloud_unavailable(self):
        self.assertEqual(self.run_cache(lambda *a:[]),0);self.protected()
    def test_cloud_duplicate(self):
        self.rows*=2;self.assertEqual(self.run_cache(),0);self.protected()
    def test_cloud_hash_changed(self):
        self.rows[0]["Hashes"]["sha256"]="f"*64;self.assertEqual(self.run_cache(),0);self.protected()
    def test_cloud_not_private(self):
        self.rows[0]["Metadata"]["permissions"]=json.dumps([dict(type="anyone",role="reader")])
        self.assertEqual(self.run_cache(),0);self.protected()
    def test_cloud_wrong_name(self):
        self.rows[0]["Path"]="other.tar.gz";self.assertEqual(self.run_cache(),0);self.protected()
    def test_wrong_receipt(self):
        self.write(self.rpath,dict(self.receipt,external_verified=False));self.assertEqual(self.run_cache(),0);self.protected()
    def test_source_corrupt(self):
        self.obj.write_bytes(b"corrupt");self.assertEqual(self.run_cache(),0);self.protected()
    def test_source_missing(self):
        self.obj.unlink();self.assertEqual(self.run_cache(),0);self.protected()
    def test_parent_changed(self):
        self.parent_path.write_bytes(b"{}");self.assertEqual(self.run_cache(),0);self.protected()
    def test_archive_changed(self):
        self.pack.write_bytes(b"bad");self.assertEqual(self.run_cache(),0);self.protected()
    def test_hardlink_rejected(self):
        os.link(self.pack,self.root/"hardlink");self.assertEqual(self.run_cache(),0);self.protected()
    def test_symlink_rejected(self):
        dst=self.root/"archive";self.pack.rename(dst);self.pack.symlink_to(dst)
        self.assertEqual(self.run_cache(),0);self.assertTrue(dst.exists());self.assertTrue(self.pack.is_symlink())
    def test_revoke_during_probe(self):
        def probe(*a):
            self.write(self.grant,dict(cache.GRANT,enabled=False));return self.rows
        self.assertEqual(self.run_cache(probe),0);self.protected()
    def test_receipt_changed_during_probe(self):
        def probe(*a):
            self.write(self.rpath,dict(self.receipt,restore_verified=False));return self.rows
        self.assertEqual(self.run_cache(probe),0);self.protected()
    def test_replaced_pack_during_probe(self):
        def probe(*a):
            replacement=self.pack.with_suffix(".replacement")
            replacement.write_bytes(self.pack.read_bytes());replacement.replace(self.pack)
            return self.rows
        self.assertEqual(self.run_cache(probe),0);self.protected()
    def test_source_changed_during_probe(self):
        def probe(*a):
            self.obj.write_bytes(b"bad")
            return self.rows
        self.assertEqual(self.run_cache(probe),0);self.protected()
    def test_parent_changed_during_probe(self):
        def probe(*a):
            self.parent_path.write_bytes(b"{}")
            return self.rows
        self.assertEqual(self.run_cache(probe),0);self.protected()
    def test_audit_before_and_after_removal(self):
        self.assertGreater(self.run_cache(),0)
        journal=self.reports/"transport-cache-audit"
        files=sorted(journal.glob("*.json"))
        self.assertEqual(len(files),2)
        a,b=[json.loads(p.read_text()) for p in files]
        self.assertEqual({a["state"],b["state"]},{"INTENT","REMOVED"})
        self.assertEqual(a["archive_sha256"],self.receipt["sha256"])
    def test_absent_layout_does_not_spend_remote_slot(self):
        import types
        fake=types.SimpleNamespace(REPORTS=self.reports,STORE=self.store,PROJECTS={self.project:None},
            own_client_ready=lambda:True,media_ready=lambda **kw:None)
        old=self.mpath.with_suffix(".missing")
        self.mpath.rename(old)
        with patch.object(cache,"reclaim_one") as op:
            state,after=cache.tick(fake,{},self.lock,probe=self.probe)
            op.assert_not_called()
        self.assertEqual(after["without_layout"],1)
        self.protected()
        old.rename(self.mpath)
        self.assertEqual(cache.tick(fake,after,self.lock,probe=self.probe)[0],"CONTINUE")

    def test_layout_hint_does_not_authorize_a_changed_receipt(self):
        import types
        fake=types.SimpleNamespace(REPORTS=self.reports,STORE=self.store,PROJECTS={self.project:None},
            own_client_ready=lambda:True,media_ready=lambda **kw:None)
        self.write(self.rpath,dict(self.receipt,restore_verified=False))
        state,after=cache.tick(fake,{},self.lock,probe=self.probe)
        self.assertEqual(after["reclaimed_bytes"],0)
        self.protected()

    def test_layout_index_timeout_holds(self):
        import types
        fake=types.SimpleNamespace(REPORTS=self.reports,STORE=self.store,PROJECTS={self.project:None},
            own_client_ready=lambda:True,media_ready=lambda **kw:None)
        with patch.object(cache,"layout_candidates",side_effect=ValueError):
            self.assertEqual(cache.tick(fake,{},self.lock,probe=self.probe)[0],"WAIT_PROOF")
        self.protected()

    def test_same_queue_bounded_tick(self):
        import types
        fake=types.SimpleNamespace(REPORTS=self.reports,STORE=self.store,PROJECTS={self.project:None},
            own_client_ready=lambda:True,media_ready=lambda **kw:None)
        state,after=cache.tick(fake,{"cursor":0},self.lock,probe=self.probe)
        self.assertEqual(state,"CONTINUE")
        self.assertGreater(after["reclaimed_bytes"],0)
        self.assertFalse(self.pack.exists())
        self.assertEqual(cache.tick(fake,after,self.lock,probe=self.probe)[0],"DONE")
    def test_tick_without_grant_does_not_probe(self):
        import types
        self.grant.unlink()
        fake=types.SimpleNamespace(REPORTS=self.reports,STORE=self.store)
        def forbidden(*a):raise AssertionError("NO_REMOTE")
        self.assertEqual(cache.tick(fake,{},self.lock,probe=forbidden)[0],"WAIT_APPROVAL")
        self.protected()

    def test_incomplete_audit_never_replays_deleted_package(self):
        real=cas._write
        def fail_done(path,data,**kw):
            if str(path).endswith(".done.json"):
                raise OSError("fixture interruption")
            return real(path,data,**kw)
        with patch.object(cas,"_write",side_effect=fail_done):
            self.assertEqual(self.run_cache(),0)
        self.assertFalse(self.pack.exists())
        self.assertEqual(self.run_cache(),0)
        journal=self.reports/"transport-cache-audit"
        files=list(journal.glob("*.json"))
        self.assertEqual(len(files),1)
        self.assertEqual(json.loads(files[0].read_text())["state"],"INTENT")
        for p,raw in self.originals.items():self.assertEqual(p.read_bytes(),raw)
    def test_tick_cursor_advances_on_protected_pack(self):
        import types
        fake=types.SimpleNamespace(REPORTS=self.reports,STORE=self.store,PROJECTS={self.project:None},
            own_client_ready=lambda:True,media_ready=lambda **kw:None)
        invalid=self.pack.parent/("0"*32+".tar.gz")
        invalid.write_bytes(b"fixture");os.chmod(invalid,0o600)
        with patch.object(cache,"reclaim_one",return_value=0) as attempt:
            state,after=cache.tick(fake,{},self.lock,probe=self.probe)
            self.assertEqual(attempt.call_args.kwargs["pack"],self.pack)
        self.assertEqual(state,"DONE");self.assertTrue(invalid.exists());self.protected()
        state,after=cache.tick(fake,after,self.lock,probe=self.probe)
        self.assertEqual(state,"CONTINUE");self.assertFalse(self.pack.exists());self.assertTrue(invalid.exists())

    def test_existing_queue_dispatch_and_priority(self):
        import dauerbetrieb as scheduler
        import daueraufgaben as tasks
        db=scheduler.connect(self.root/"fixture-queue.sqlite3")
        self.addCleanup(db.close)
        specs={"priority0":("inventory",0,300,0),
               "projekt-transportcache":tasks.SPECS["projekt-transportcache"]}
        scheduler.register(db,specs,10000)
        def dispatch(name,progress):
            if name=="priority0":return "DONE",{"checked":True}
            return tasks.dispatch(name,progress,cache_lock=self.lock)
        real_reclaim=cache.reclaim_one
        def fixture_reclaim(*a,**kw):
            return real_reclaim(*a,**dict(kw,probe=self.probe))
        with patch.object(jobs,"REPORTS",self.reports),patch.object(jobs,"STORE",self.store),patch.object(jobs,"PROJECTS",{self.project:None}),patch.object(jobs,"media_ready",return_value=None),patch.object(jobs,"own_client_ready",return_value=True),patch.object(cache,"reclaim_one",side_effect=fixture_reclaim):
            self.assertEqual(scheduler.tick(db,dispatch,now=lambda:10000),("priority0","DONE"))
            self.protected()
            self.assertEqual(scheduler.tick(db,dispatch,now=lambda:10000),("projekt-transportcache","CONTINUE"))
        self.assertFalse(self.pack.exists())
        self.assertGreater(db.execute("select value from daily_work where metric='reclaimed_bytes'").fetchone()[0],0)

    def test_large_producer_manifest_keeps_small_part_limit(self):
        parent=json.loads(self.parent_path.read_bytes())
        parent["padding"]="x"*(4*1024**2)
        self.write(self.parent_path,parent)
        with self.assertRaises(ValueError):
            cache.read_json(self.parent_path)
        self.manifest["parent_manifest_sha256"]=hashlib.sha256(self.parent_path.read_bytes()).hexdigest()
        self.write(self.mpath,self.manifest)
        self.pack.unlink()
        cloud.build_pack(self.store,self.mpath,self.pack)
        self.receipt.update(archive_bytes=self.pack.stat().st_size,
                            sha256=hashlib.sha256(self.pack.read_bytes()).hexdigest())
        self.write(self.rpath,self.receipt)
        self.rows[0].update(Size=self.receipt["archive_bytes"],Hashes={"sha256":self.receipt["sha256"]})
        self.assertGreater(self.run_cache(),0)
        self.assertTrue(self.obj.is_file())

    def test_parent_over_producer_bound_held(self):
        with patch.object(cache,"PARENT_LIMIT",self.parent_path.stat().st_size-1):
            self.assertEqual(self.run_cache(),0)
        self.protected()

    def test_in_use_pack_is_preserved(self):
        self.idle.return_value=False
        self.assertEqual(self.run_cache(),0)
        self.protected()
        self.assertTrue(cache.journal_clear(self.reports))

    def test_use_after_intent_stops_replay(self):
        self.idle.side_effect=[True,False]
        self.assertEqual(self.run_cache(),0)
        self.assertFalse(cache.journal_clear(self.reports))
        self.assertEqual(self.run_cache(),0)
        self.protected()

    def test_pending_intent_blocks_next_tick(self):
        import types
        fake=types.SimpleNamespace(REPORTS=self.reports)
        with patch.object(cache.os,"unlink",side_effect=OSError):
            self.assertEqual(self.run_cache(),0)
        self.assertFalse(cache.journal_clear(self.reports))
        self.assertEqual(cache.tick(fake,{},self.lock,probe=self.probe)[0],"WAIT_PROOF")
        self.protected()

    def test_mismatched_done_cannot_resolve_intent(self):
        self.assertGreater(self.run_cache(),0)
        self.assertTrue(cache.journal_clear(self.reports))
        p=next((self.reports/"transport-cache-audit").glob("*.done.json"))
        row=json.loads(p.read_bytes())
        row["archive_sha256"]="0"*64
        self.write(p,row)
        self.assertFalse(cache.journal_clear(self.reports))

if __name__=="__main__":unittest.main()
