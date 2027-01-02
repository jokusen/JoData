import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import daueraufgaben as tasks
import dauerbetrieb as scheduler


class DurableQueueTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.report_dir = Path(self.tmp.name)
        self.path = self.report_dir / "jobs.sqlite3"
        self.db = scheduler.connect(self.path)
        self.addCleanup(self.db.close)
        self.clock = 10000
        scheduler.register(self.db, {
            "volume": ("inventory", 0, 60, 0),
            "approved": ("inventory", 1, 70, 0),
            "safe": ("inventory", 2, 80, 0),
        }, self.clock)

    def tick(self, dispatch):
        return scheduler.tick(self.db, dispatch, now=lambda: self.clock)

    def job(self, name):
        return self.db.execute("SELECT * FROM jobs WHERE name=?", (name,)).fetchone()

    def pressure(self, reason=scheduler.CAPACITY_WAIT_REASON):
        scheduler.register(self.db, {
            "projekt-transportcache": ("backups", 2, 60, 0),
            "projekt-datenbank/0": ("backups", 2, 60, 0)}, self.clock)
        with self.db:
            self.db.execute("UPDATE jobs SET state='WAIT_RESOURCES', progress=?,due=? "
                            "WHERE name='projekt-datenbank/0'",
                            (json.dumps({"reason":reason}), self.clock+300))

    def recovery_fixture(self):
        from contextlib import ExitStack
        batch=scheduler.genehmigte_dublettencharge
        cycles=scheduler.dubletten_zyklen
        import cycle7_manifest_gate as gate
        current=self.report_dir/"active-cycle";current.mkdir(mode=0o700)
        scheduler.register(self.db,{"dubletten-ausfuehrung":("none",3,300,0)},self.clock)
        pin="a"*64;latest="b"*64;raw=b"synthetic manifest"
        grant=current/"new-grant";grant.write_bytes(b"synthetic grant");grant.chmod(0o600)
        os.utime(grant,(self.clock,self.clock))
        journal=current/"new-intent"
        stack=ExitStack();self.addCleanup(stack.close)
        stack.enter_context(patch.object(cycles,"context",return_value=(current,set(),0,6)))
        stack.enter_context(patch.object(batch.approval,"read_envelope",return_value=(pin,raw)))
        stack.enter_context(patch.object(batch,"exact_plan",return_value={"entries":[{"source":"/synthetic"}]}))
        stack.enter_context(patch.object(batch,"read_private",return_value=raw))
        strict=stack.enter_context(patch.object(gate,"prepared_mode",return_value=True))
        history=stack.enter_context(patch.object(batch,"recovery_history",return_value=({0:latest},latest,1)))
        stack.enter_context(patch.object(batch,"recovery_grant_path",return_value=grant))
        stack.enter_context(patch.object(batch,"journal_path",return_value=journal))
        return grant,journal,strict,history

    def test_new_recovery_outranks_cache_and_migration_after_priority_zero(self):
        self.recovery_fixture();self.pressure()
        self.assertEqual(self.tick(lambda n,p:("DONE",p))[0],"volume")
        with patch.object(scheduler,"migration_window_candidate") as migration:
            result=scheduler.tick(self.db,lambda n,p:("WAIT_RESOURCES",p),now=lambda:self.clock,
                                  migration_window=True,recovery_reports=self.report_dir)
            self.assertEqual(result,("dubletten-ausfuehrung","WAIT_RESOURCES"))
            migration.assert_not_called()
        self.clock+=300
        self.assertIsNone(scheduler.newly_authorized_recovery(self.db,self.clock,self.report_dir))

    def test_recovery_priority_requires_due_and_unstarted_valid_grant(self):
        grant,journal,strict,history=self.recovery_fixture()
        self.assertIsNone(scheduler.newly_authorized_recovery(self.db,self.clock-1,self.report_dir))
        strict.return_value=False
        self.assertIsNone(scheduler.newly_authorized_recovery(self.db,self.clock,self.report_dir))
        strict.return_value=True;history.side_effect=ValueError("invalid chain")
        self.assertIsNone(scheduler.newly_authorized_recovery(self.db,self.clock,self.report_dir))
        history.side_effect=None;journal.touch()
        self.assertIsNone(scheduler.newly_authorized_recovery(self.db,self.clock,self.report_dir))
        journal.unlink()
        self.assertEqual(scheduler.newly_authorized_recovery(self.db,self.clock,self.report_dir)["name"],"dubletten-ausfuehrung")
        os.utime(grant,(self.clock+5,self.clock+5))
        self.assertIsNone(scheduler.newly_authorized_recovery(self.db,self.clock,self.report_dir))

    def test_recovery_priority_does_not_change_other_waiting_jobs(self):
        self.recovery_fixture()
        self.tick(lambda n,p:("DONE",p))
        before=dict(self.job("approved"))
        self.assertEqual(scheduler.tick(self.db,lambda n,p:("WAIT_PROOF",p),now=lambda:self.clock,
                         recovery_reports=self.report_dir)[0],"dubletten-ausfuehrung")
        self.assertEqual(dict(self.job("approved")),before)
        self.assertEqual(self.job("dubletten-ausfuehrung")["priority"],3)
        self.assertEqual(self.job("dubletten-ausfuehrung")["due"],self.clock+300)

    def cleanup_fixture(self):
        grant,journal,strict,history=self.recovery_fixture()
        history.return_value=({},None,0)
        batch=scheduler.genehmigte_dublettencharge
        env=self.enterContext(patch.object(batch.approval,"read_envelope",return_value=("a"*64,b"synthetic manifest")))
        self.enterContext(patch.object(batch,"effective_journal",return_value=("a"*64,journal)))
        return env,journal,strict

    def test_approved_cleanup_beats_migration_and_cache_but_not_safety(self):
        self.cleanup_fixture();self.pressure()
        self.assertEqual(self.tick(lambda n,p:("DONE",p))[0],"volume")
        with patch.object(scheduler,"migration_window_candidate") as migration:
            self.assertEqual(scheduler.tick(self.db,lambda n,p:("CONTINUE",p),now=lambda:self.clock,
                migration_window=True,recovery_reports=self.report_dir)[0],"dubletten-ausfuehrung")
            migration.assert_not_called()

    def test_quiet_wait_then_early_retry_requires_same_approval_and_open_window(self):
        env,journal,strict=self.cleanup_fixture()
        name="dubletten-ausfuehrung"
        self.tick(lambda n,p:("DONE",p))
        result={"reason":"IO_PRESSURE","manifest_sha256":"a"*64}
        scheduler.finish(self.db,self.job(name),"WAIT_RESOURCES",result,self.clock)
        due=self.job(name)["due"]
        before=dict(self.job("safe"))
        self.clock+=5
        self.assertIsNone(scheduler.claim(self.db,self.clock,migration_window=False,recovery_reports=self.report_dir))
        self.assertEqual(dict(self.job("safe")),before)
        self.assertEqual(self.job(name)["due"],due)
        self.clock+=15
        self.assertIsNone(scheduler.approved_cleanup_window(self.db,self.clock,self.report_dir,resource_window=False)[0])
        self.assertEqual(scheduler.approved_cleanup_window(self.db,self.clock,self.report_dir,resource_window=True)[0]["name"],name)
        strict.return_value=False
        self.assertEqual(scheduler.approved_cleanup_window(self.db,self.clock,self.report_dir,resource_window=True),(None,False))
        strict.return_value=True;env.return_value=("b"*64,b"synthetic manifest")
        self.assertEqual(scheduler.approved_cleanup_window(self.db,self.clock,self.report_dir,resource_window=True),(None,False))
        env.return_value=("a"*64,b"synthetic manifest")
        self.clock+=40
        self.assertEqual(scheduler.approved_cleanup_window(self.db,self.clock,self.report_dir,resource_window=False),(None,False))

    def test_missing_approval_and_existing_intent_never_preferred(self):
        env,journal,strict=self.cleanup_fixture()
        env.return_value=None
        self.assertEqual(scheduler.approved_cleanup_window(self.db,self.clock,self.report_dir,resource_window=True),(None,False))
        env.return_value=("a"*64,b"synthetic manifest");journal.touch()
        self.assertEqual(scheduler.approved_cleanup_window(self.db,self.clock,self.report_dir,resource_window=True),(None,False))

    def test_safe_abort_can_receive_priority_but_bare_intent_cannot(self):
        import hashlib
        env,journal,strict=self.cleanup_fixture()
        batch=scheduler.genehmigte_dublettencharge
        pin="a"*64
        e={"source_role":"NVMe_OS","source":"/synthetic/a.mp4","allocated_bytes":4096,
           "copy_paths":{"A":"/synthetic/b.mp4","B":"/synthetic/c.mp4"}}
        intent=(json.dumps({"event":"INTENT","manifest_sha256":pin,"index":0})+"\n").encode()
        abort=(json.dumps({"event":"SAFE_ABORT","manifest_sha256":pin,"index":0,
            "reason":"REFERENCE_CHANGED_BEFORE_UNLINK","prior_sha256":hashlib.sha256(intent).hexdigest()})+"\n").encode()
        journal.touch(mode=0o600)
        with patch.object(batch,"exact_plan",return_value={"entries":[e]}),patch.object(batch,"read_private",side_effect=lambda p,*a:intent+abort if p==journal else b"synthetic manifest"):
            row,quiet=scheduler.approved_cleanup_window(self.db,self.clock,self.report_dir,resource_window=True)
            self.assertEqual(row["name"],"dubletten-ausfuehrung");self.assertFalse(quiet)
        with patch.object(batch,"exact_plan",return_value={"entries":[e]}),patch.object(batch,"read_private",side_effect=lambda p,*a:intent if p==journal else b"synthetic manifest"):
            self.assertEqual(scheduler.approved_cleanup_window(self.db,self.clock,self.report_dir,resource_window=True),(None,False))

    def test_cleanup_fairness_one_ordinary_slot_then_resume(self):
        self.cleanup_fixture()
        self.tick(lambda n,p:("DONE",p))
        name="dubletten-ausfuehrung"
        self.db.execute("UPDATE jobs SET attempts=4,last_started=? WHERE name=?",(self.clock-1,name))
        self.assertEqual(scheduler.tick(self.db,lambda n,p:("DONE",p),now=lambda:self.clock,
             migration_window=True,recovery_reports=self.report_dir)[0],"approved")
        self.assertEqual(scheduler.tick(self.db,lambda n,p:("CONTINUE",p),now=lambda:self.clock,
             migration_window=True,recovery_reports=self.report_dir)[0],name)

    def test_due_cache_never_preempts_priority_zero(self):
        self.pressure()
        self.assertEqual(self.tick(lambda n,p: ("DONE",p))[0],"volume")
        self.assertEqual(self.tick(lambda n,p: ("DONE",p))[0],"projekt-transportcache")

    def test_io_pressure_does_not_promote_cache(self):
        self.pressure("IO_PRESSURE")
        self.tick(lambda n,p: ("DONE",p))
        self.assertEqual(self.tick(lambda n,p: ("DONE",p))[0],"approved")

    def test_cache_waits_for_two_distinct_ordinary_jobs(self):
        self.pressure()
        self.tick(lambda n,p: ("DONE",p))
        self.tick(lambda n,p: ("CONTINUE",p))
        self.clock += 1
        self.assertIsNone(scheduler.due_cache_under_pressure(self.db,self.clock))
        self.assertEqual(self.tick(lambda n,p: ("DONE",p))[0],"approved")
        self.assertIsNone(scheduler.due_cache_under_pressure(self.db,self.clock))
        self.assertEqual(self.tick(lambda n,p: ("DONE",p))[0],"safe")
        self.assertIsNotNone(scheduler.due_cache_under_pressure(self.db,self.clock))

    def test_cache_due_and_state_gates(self):
        self.pressure()
        self.assertIsNone(scheduler.due_cache_under_pressure(self.db,self.clock-1))
        for state in ("WAIT_APPROVAL","WAIT_PROOF","RETRY","RUNNING","WAIT_RESOURCES"):
            self.db.execute("UPDATE jobs SET state=? WHERE name='projekt-transportcache'",(state,))
            self.assertIsNone(scheduler.due_cache_under_pressure(self.db,self.clock))

    def test_idle_cache_backoff_releases_priority_and_resets_on_new_work(self):
        self.pressure()
        name="projekt-transportcache"
        result={"reason":"PROTECTED_OR_NOT_READY","reclaimed_bytes":0,"matching_layout":1,
                "without_layout":17,"proof_attempted":True,"cursor":"fixture/pack"}
        for delay,streak in ((300,1),(900,2),(1800,3),(1800,3)):
            scheduler.finish(self.db,self.job(name),"DONE",result,self.clock)
            row=self.job(name)
            self.assertEqual(row["due"],self.clock+delay)
            self.assertEqual(json.loads(row["progress"])["cache_idle_streak"],streak)
            self.clock+=delay
            self.assertIsNone(scheduler.due_cache_under_pressure(self.db,self.clock))
        scheduler.finish(self.db,self.job(name),"DONE",dict(result,matching_layout=2),self.clock)
        row=self.job(name)
        self.assertEqual(row["due"],self.clock+60)
        self.assertNotIn("cache_idle_streak",json.loads(row["progress"]))
        scheduler.finish(self.db,row,"CONTINUE",dict(result,reclaimed_bytes=512),self.clock)
        self.assertEqual(self.job(name)["due"],self.clock+1)

    def test_new_verified_cloud_generation_wakes_idle_cache(self):
        self.pressure()
        name="projekt-transportcache"
        cloud="projekt-cloud/Synthetic"
        scheduler.register(self.db,{cloud:("backups",3,86400,0)},self.clock)
        self.db.execute("UPDATE jobs SET state='DONE',due=? WHERE name=?",(self.clock+1800,name))
        evidence={"generation":"new","restore_verified":True,"external_verified":True}
        scheduler.finish(self.db,self.job(cloud),"DONE",dict(evidence,external_verified=False),self.clock)
        self.assertEqual(self.job(name)["due"],self.clock+1800)
        scheduler.finish(self.db,self.job(cloud),"DONE",dict(evidence,generation="next"),self.clock)
        self.assertEqual(self.job(name)["due"],self.clock)
        self.db.execute("UPDATE jobs SET state='WAIT_APPROVAL',due=? WHERE name=?",(self.clock+1800,name))
        scheduler.finish(self.db,self.job(cloud),"DONE",dict(evidence,generation="third"),self.clock)
        self.assertEqual(self.job(name)["due"],self.clock+1800)

    def test_completed_duplicate_cycle_wakes_only_existing_preparation(self):
        name="dubletten-ausfuehrung";prep="dubletten-pruefung"
        scheduler.register(self.db,{name:("none",3,300,0),prep:("analyse",2,3600,0)},self.clock)
        self.db.execute("UPDATE jobs SET state='DONE',due=? WHERE name=?",(self.clock+3600,prep))
        result={"removed":2,"completed_files_all_cycles":458}
        scheduler.finish(self.db,self.job(name),"WAIT_PROOF",result,self.clock)
        self.assertEqual(self.job(prep)["due"],self.clock+3600)
        # A partial report cannot trigger the dependency. A new complete
        # receipt count is distinct from a previous incomplete observation.
        result["completed_files_all_cycles"]=459
        scheduler.finish(self.db,self.job(name),"DONE",result,self.clock)
        self.assertEqual(self.job(prep)["due"],self.clock)
        self.db.execute("UPDATE jobs SET due=? WHERE name=?",(self.clock+3600,prep))
        scheduler.finish(self.db,self.job(name),"DONE",result,self.clock)
        self.assertEqual(self.job(prep)["due"],self.clock+3600)

    def test_media_and_approval_wait_without_blocking_safe_work(self):
        captured = []
        outcomes = {"volume": "WAIT_MEDIA", "approved": "WAIT_APPROVAL", "safe": "DONE"}

        def work(name, progress):
            captured.append(name)
            return outcomes[name], {"cursor": 123}

        for _ in range(3):
            self.tick(work)
        self.assertEqual(captured, ["volume", "approved", "safe"])
        self.assertEqual(self.job("volume")["due"], self.clock + 180)
        scheduler.wake(self.db, "inventory", self.clock)
        self.assertEqual(self.job("approved")["due"], self.clock + 900)
        self.clock += 180
        self.assertEqual(self.tick(lambda n, p: ("CONTINUE", p)), ("volume", "CONTINUE"))
        self.assertEqual(self.tick(work)[0], "safe")
        self.assertEqual(json.loads(self.job("volume")["progress"]), {"cursor": 123})

    def test_interruption_keeps_checkpoint_after_reopen(self):
        self.tick(lambda name, progress: ("CONTINUE", {"cursor": 7}))
        self.clock += 1
        self.assertEqual(scheduler.claim(self.db, self.clock)["name"], "volume")
        with scheduler.connect(self.path) as restarted:
            result = scheduler.tick(restarted, lambda name, progress:
                                    ("DONE", {"recovered": progress["cursor"]}),
                                    now=lambda: self.clock)
            self.assertEqual(result, ("volume", "DONE"))
        row = self.job("volume")
        self.assertEqual(row["interrupted"], 1)
        self.assertEqual(row["attempts"], 3)
        self.assertEqual(json.loads(row["progress"]), {"recovered": 7})

    def test_error_backoff_and_no_private_exception_in_report(self):
        def failing(name, progress):
            raise OSError("/private/file")
        self.assertEqual(self.tick(failing), ("volume", "RETRY"))
        self.assertEqual(self.job("volume")["due"], self.clock + 60)
        self.assertEqual(self.tick(lambda n, p: ("DONE", p)), ("approved", "DONE"))
        scheduler.report(self.db, self.report_dir)
        text = (self.report_dir / "dauerbetrieb.json").read_text()
        self.assertIn("OSError", text)
        self.assertNotIn("/private/file", text)
        self.assertEqual((self.report_dir / "dauerbetrieb.html").stat().st_mode & 0o777, 0o600)

    def test_daily_counts_only_incremental_successful_hashes(self):
        name = "sha256/probe"
        scheduler.register(self.db, {name: ("analyse", 0, 60, 0)}, self.clock)
        scheduler.finish(self.db, self.job(name), "CONTINUE", {"cursor": 3, "confirmed": 2}, self.clock)
        scheduler.finish(self.db, self.job(name), "RETRY", {"cursor": 3, "confirmed": 2}, self.clock)
        scheduler.finish(self.db, self.job(name), "CONTINUE", {"cursor": 9, "confirmed": 3}, self.clock)
        scheduler.finish(self.db, self.job(name), "DONE", {"cursor": 0, "confirmed": 4}, self.clock)
        value = self.db.execute("SELECT value FROM daily_work WHERE metric='confirmed'").fetchone()[0]
        self.assertEqual(value, 4)

    def test_real_identity_failure_returns_wait_and_preserves_cursor(self):
        with patch.object(tasks, "catalog") as catalog, patch.object(tasks, "mounted", return_value=None):
            state, result = tasks.dispatch("inventur/WD30_RO", {"cursor": 18})
        self.assertEqual(state, "WAIT_MEDIA")
        self.assertEqual(result["cursor"], 18)

    def test_rescue_accepts_historical_table_without_rowid(self):
        from contextlib import closing
        import autopilot
        history = self.report_dir / "gaps.sqlite3"
        with closing(sqlite3.connect(history)) as db, db:
            db.execute("CREATE TABLE gaps(path TEXT PRIMARY KEY,size INTEGER,sha256 TEXT) WITHOUT ROWID")
            db.executemany("INSERT INTO gaps VALUES(?,100,NULL)",
                           ((f"old/{index:02}.pdf",) for index in range(45)))
        test_catalog = self.report_dir / "work.sqlite3"
        with closing(autopilot.database(test_catalog)) as db, db:
            tasks.space_optimizer.setup(db)
            db.execute("INSERT INTO scopes VALUES('/test',1,7,'now',NULL,'SCANNING',0)")
            db.execute("INSERT INTO files VALUES('/test/old/39.pdf','/test',7,100,3,'39.pdf','PDF')")
            with patch.object(tasks.compare_gaps, "GAPS", history), patch.object(
                    tasks, "confirmed_media", return_value={"WD30_RO": (Path("/test"), "id", 1)}):
                state, progress = tasks.rescue_slice(db, {})
                self.assertEqual(state, "CONTINUE")
                self.assertEqual(progress["after_path"], "old/39.pdf")
                self.assertEqual(progress["candidate_paths_by_evidence"], {"PFADENDE_UND_GROESSE": 1})
                state, progress = tasks.rescue_slice(db, progress)
                self.assertEqual(state, "DONE")
                self.assertEqual(progress["candidate_gaps"], 1)

    def test_large_hash_priority_requires_size_match_on_another_device(self):
        import autopilot
        with autopilot.database(self.report_dir / "large.sqlite3") as db:
            tasks.space_optimizer.setup(db)
            db.execute("CREATE INDEX dauer_size ON files(size)")
            db.executemany("INSERT INTO scopes VALUES(?,?,7,'now',NULL,'COMPLETE',0)",
                           (("/source", 1), ("/other", 2), ("/same", 1)))
            files = [("/source", "medium", 200), ("/source", "large", 450),
                     ("/source", "same", 500), ("/same", "same", 500),
                     ("/other", "match-large", 450), ("/other", "match-medium", 200)]
            db.executemany("INSERT INTO files VALUES(?,?,7,?,3,?,'')",
                           ((root + "/" + name, root, mib * 1024**2, name)
                            for root, name, mib in files))
            rows = tasks.large_cross_disk_candidates(db, ["/source"])
            self.assertEqual([row[1] for row in rows], ["/source/large", "/source/medium"])

    def test_ssd_keeper_priority_excludes_unrelated_and_already_hashed_files(self):
        import autopilot
        mib=1024**2
        with autopilot.database(self.report_dir/"ssd-priority.sqlite3") as db:
            tasks.space_optimizer.setup(db)
            db.execute("CREATE INDEX dauer_size ON files(size)")
            db.executemany("INSERT INTO scopes VALUES(?,?,7,'now',NULL,'COMPLETE',0)",
                           (("/ssd",1),("/peer",2),("/alias",1),("/noise",3)))
            files=[("/ssd/a","/ssd",7,450*mib,"a"),("/ssd/b","/ssd",7,200*mib,"b"),
                   ("/ssd/c","/ssd",7,600*mib,"c"),("/ssd/d","/ssd",7,300*mib,"d"),("/ssd/stale","/ssd",6,500*mib,"stale"),
                   ("/peer/a","/peer",7,450*mib,"a"),("/peer/b","/peer",7,200*mib,"b"),
                   ("/peer/c","/peer",7,600*mib,"c"),("/peer/d","/peer",7,300*mib,"d"),("/peer/stale","/peer",7,500*mib,"stale"),
                   ("/peer/renamed","/peer",7,450*mib,"renamed"),("/alias/a","/alias",7,450*mib,"a")]
            files.extend((f"/noise/{i}","/noise",7,900*mib,str(i)) for i in range(520))
            db.executemany("INSERT INTO files VALUES(?,?,?,?,3,?,'')",files)
            for path,root,size,device in (("/ssd/a","/ssd",450,1),("/ssd/b","/ssd",200,1),
                                          ("/ssd/stale","/ssd",500,1),("/ssd/d","/ssd",300,1),("/peer/b","/peer",200,2)):
                db.execute("INSERT INTO space_hash_evidence VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                           (path,root,device,4,size*mib,3,4,size*mib,1,None,"a"*64,"now"))
            self.assertEqual(tasks.large_cross_disk_candidates(db,["/peer"]),[])
            with patch.object(tasks,"NVME_DATA_ROOTS",("/ssd",)):
                rows=tasks.ssd_keeper_candidates(db,["/peer","/alias"],None)
                self.assertEqual([row[1] for row in rows],["/peer/a"])
                next_rows=tasks.ssd_keeper_candidates(db,["/peer"],[rows[0][4],rows[0][0]])
                self.assertEqual([row[1] for row in next_rows],["/peer/d"])
                self.assertEqual(tasks.ssd_keeper_candidates(db,["/peer"],[next_rows[0][4],next_rows[0][0]]),[])

    def test_ft_search_is_literal_and_checks_current_generation(self):
        test_catalog = self.report_dir / "catalog.sqlite3"
        import autopilot
        with autopilot.database(test_catalog) as db:
            tasks.setup_content(db)
            db.execute("INSERT INTO scopes VALUES('/test',1,7,'now',NULL,'SCANNING',0)")
            db.execute("INSERT INTO files VALUES('/test/a','/test',7,2,3,'a','Text')")
            db.execute("INSERT INTO dauer_content VALUES('/test/a',1,1,2,3,4,'[]','Text','OK',NULL)")
            db.execute("INSERT INTO dauer_fts(rowid,path,body) VALUES(1,'/test/a','Rechnung Test')")
        with patch.object(autopilot, "DATABASE", test_catalog):
            self.assertEqual(tasks.search("Rechnung")[0]["path"], "/test/a")
            self.assertEqual(tasks.search('Test" OR hidden'), [])
            with sqlite3.connect(test_catalog) as db:
                db.execute("UPDATE scopes SET generation=8")
            self.assertEqual(tasks.search("Rechnung"), [])


if __name__ == "__main__":
    unittest.main()
