"""Portable bounded proof tests; no physical media or live DB."""
import hashlib,json,os,sqlite3,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch,Mock
import migration_hash as m
import daueraufgaben as tasks

class MigrationHashTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.db=sqlite3.connect(":memory:");self.addCleanup(self.db.close)
        self.dev=self.root.stat().st_dev
        self.medium=(self.root,"fixture-uuid",self.dev)
        self.db.executescript("""CREATE TABLE files(path TEXT PRIMARY KEY,root TEXT,generation TEXT,size INTEGER,mtime_ns INTEGER);
        CREATE TABLE scopes(root TEXT PRIMARY KEY,device INTEGER,generation TEXT,state TEXT,errors INTEGER);""")
        self.db.execute("INSERT INTO scopes VALUES(?,?,?,?,?)",(str(self.root),self.dev,"g1","COMPLETE",0))
        self.db.commit()
        self.block=patch.object(m,"BLOCK",64);self.block.start();self.addCleanup(self.block.stop)
        self.slice=patch.object(m,"SLICE",128);self.slice.start();self.addCleanup(self.slice.stop)
    def add(self,name,data):
        p=self.root/name;p.write_bytes(data);s=p.stat()
        self.db.execute("INSERT INTO files VALUES(?,?,?,?,?)",(str(p),str(self.root),"g1",s.st_size,s.st_mtime_ns));self.db.commit()
        return p
    def step(self,p=None,**kw):
        opts=dict(roots=[str(self.root)],mounted=lambda r:self.medium,ready=lambda:None,epoch="boot-1",clock=time.monotonic,wall=lambda:100)
        opts.update(kw)
        return m.step(self.db,"fixture",self.medium,p or {},**opts)
    def remaining(self):
        state,p=self.step()
        self.assertEqual(p["phase"],"remaining")
        return p
    def test_resume_and_separate_manifest(self):
        raw=bytes(range(200));path=self.add("large.bin",raw)
        s,p=self.step(self.remaining())
        self.assertEqual((s,p["cursor"]),("CONTINUE",0))
        row=self.db.execute("SELECT blocks,manifest_sha256 FROM migration_block_evidence").fetchone()
        self.assertEqual(len(json.loads(row[0])),2);self.assertIsNone(row[1])
        s,p=self.step(p)
        self.assertEqual(s,"WAIT_PROOF");self.assertEqual(p["block_manifest_files"],1)
        row=self.db.execute("SELECT blocks,manifest_sha256 FROM migration_block_evidence").fetchone()
        expected=[hashlib.sha256(raw[i:i+64]).hexdigest() for i in range(0,len(raw),64)]
        self.assertEqual(json.loads(row[0]),expected);self.assertEqual(row[1],m.manifest(len(raw),expected))
        self.assertNotEqual(row[1],hashlib.sha256(raw).hexdigest())
        self.assertEqual(self.db.execute("SELECT count(*) FROM space_hash_evidence").fetchone()[0],0)
        self.assertFalse(p["authorizes_migration"]);self.assertFalse(p["full_backup_verified"])
    def test_small_and_empty_sha(self):
        a=self.add("small",b"abc");b=self.add("empty",b"")
        s,p=self.step(self.remaining());self.assertEqual(p["whole_sha_files"],2)
        got=dict(self.db.execute("SELECT path,full_sha256 FROM space_hash_evidence"))
        self.assertEqual(got,{str(a):hashlib.sha256(b"abc").hexdigest(),str(b):hashlib.sha256(b"").hexdigest()})
    def test_binding_changes(self):
        path=self.add("large",bytes(range(200)))
        _,p=self.step(self.remaining())
        info=m.space.current_record(self.db,str(path),str(self.root),200,path.stat().st_mtime_ns,self.dev)
        original=m.binding(info,"boot-1","fixture-uuid")
        self.assertEqual(len(m.load(self.db,info,original)[0]),2)
        for k,v in (("epoch","boot-2"),("uuid","different")):
            self.assertEqual(m.load(self.db,info,{**original,k:v}),([],None))
        path.write_bytes(b"x"*200)
        info2=m.space.current_record(self.db,str(path),str(self.root),200,path.stat().st_mtime_ns,self.dev)
        self.assertEqual(m.load(self.db,info2,m.binding(info2,"boot-1","fixture-uuid")),([],None))
    def test_timeout_preserves_partial(self):
        self.add("large",bytes(range(200)));p=self.remaining()
        original=m.read_block
        with patch.object(m,"read_block",side_effect=[original(m.space.current_record(self.db,str(self.root/"large"),str(self.root),200,(self.root/"large").stat().st_mtime_ns,self.dev),0,100,clock=lambda:0),TimeoutError()]):
            s,p=self.step(p)
        self.assertEqual((s,p["cursor"]),("WAIT_RESOURCES",0))
        self.assertEqual(len(json.loads(self.db.execute("SELECT blocks FROM migration_block_evidence").fetchone()[0])),1)
    def test_stale_media(self):
        self.add("small",b"x")
        s,p=self.step(mounted=lambda r:None)
        self.assertEqual(s,"WAIT_MEDIA")
    def test_resource_gate(self):
        with patch.object(m,"setup") as setup:
            s,p=self.step(ready=lambda:"IO_PRESSURE")
            self.assertEqual(s,"WAIT_RESOURCES");setup.assert_not_called()
    def test_partial_scope_not_full_proof(self):
        self.db.execute("UPDATE scopes SET state='PARTIAL',errors=1");self.db.commit()
        self.add("x",b"x")
        s,p=self.step(self.remaining());self.assertEqual(s,"WAIT_PROOF");self.assertTrue(p["partial_scope"])
        self.assertFalse(p["authorizes_deletion"])
    def test_link_refused(self):
        p=self.add("small",b"x")
        p.unlink();(self.root/"target").write_bytes(b"x");p.symlink_to("target")
        s,p=self.step(self.remaining());self.assertEqual(p["blocked"],1)
    def test_malformed_checkpoint_blocked(self):
        self.add("large",bytes(range(200)));_,p=self.step(self.remaining())
        self.db.execute("UPDATE migration_block_evidence SET blocks='[\"bad\"]'");self.db.commit()
        s,p=self.step(p);self.assertEqual(p["blocked"],1)
    def test_missing_manifest_digest(self):
        raw=bytes(range(100));path=self.add("large",raw)
        _,p=self.step(self.remaining())
        info=m.space.current_record(self.db,str(path),str(self.root),len(raw),path.stat().st_mtime_ns,self.dev)
        self.db.execute("UPDATE migration_block_evidence SET manifest_sha256=NULL");self.db.commit()
        with self.assertRaisesRegex(ValueError,"CHECKPOINT_DIGEST"):m.load(self.db,info,m.binding(info,"boot-1","fixture-uuid"))
    def test_caps_and_range(self):
        p=self.add("a",b"abc")
        info=m.space.current_record(self.db,str(p),str(self.root),3,p.stat().st_mtime_ns,self.dev)
        with self.assertRaises(ValueError):m.read_block(info,1,100,clock=lambda:0)
        with self.assertRaises(ValueError):m.manifest(100,["a"*64])
    def test_scheduler_no_lock(self):
        self.assertIn("migration-hash/WD30_RO",tasks.SPECS)
        s,p=tasks.dispatch("migration-hash/WD30_RO",{},cache_lock=None)
        self.assertEqual((s,p["reason"]),("WAIT_RESOURCES","OWNER_LOCK_REQUIRED"))

    def test_inventory_generation_resets_cursor_not_unchanged_block_data(self):
        path=self.add("large",bytes(range(200)));_,p=self.step(self.remaining())
        self.db.execute("UPDATE scopes SET generation='g2'")
        self.db.execute("UPDATE files SET generation='g2'");self.db.commit()
        state,p=self.step(p);self.assertEqual(p["phase"],"remaining")
        state,p=self.step(p)
        self.assertEqual(p["block_manifest_files"],1)
        self.assertEqual(p["attempted_read_bytes"],72)
    def test_large_priority(self):
        self.add("small",b"abc");self.add("large",bytes(range(200)))
        with patch.object(m,"LARGE_PRIORITY",128):
            state,p=self.step()
            self.assertEqual((state,p["phase"],p["whole_sha_files"]),("CONTINUE","large",0))
            state,p=self.step(p)
            self.assertEqual((p["phase"],p["block_manifest_files"]),("remaining",1))
            state,p=self.step(p)
            self.assertEqual(p["whole_sha_files"],1)
    def test_valid_hex_partial_corruption(self):
        self.add("large",bytes(range(200)));_,p=self.step(self.remaining())
        self.db.execute("UPDATE migration_block_evidence SET blocks=?",(json.dumps(["a"*64,"b"*64]),));self.db.commit()
        state,p=self.step(p);self.assertEqual(p["blocked"],1)
    def test_inventory_in_progress_waits(self):
        self.db.execute("UPDATE scopes SET state='SCANNING'");self.db.commit()
        state,p=self.step();self.assertEqual((state,p["reason"]),("WAIT_PROOF","INVENTORY_IN_PROGRESS"))
    def test_cached_whole_sha_reused(self):
        self.add("small",b"abc")
        self.step(self.remaining())
        with patch.object(m.space,"full_digest") as read:
            state,p=self.step(self.remaining())
            read.assert_not_called();self.assertEqual(p["whole_sha_files"],1)

    def test_adaptive_slice_still_checks_pressure_per_block(self):
        self.add("large",bytes(range(200)))
        p=self.remaining()
        gate=Mock(side_effect=[None,None,None,"IO_PRESSURE"])
        s,p=self.step(p,budget=256,ready=gate)
        self.assertEqual((s,p["reason"],p["cursor"]),("WAIT_RESOURCES","IO_PRESSURE",0))
        self.assertEqual(p["slice_budget_bytes"],256)
        self.assertEqual(len(json.loads(self.db.execute("SELECT blocks FROM migration_block_evidence").fetchone()[0])),1)
    def test_larger_budget_finishes_within_same_slice(self):
        self.add("large",bytes(range(200)))
        s,p=self.step(self.remaining(),budget=256)
        self.assertEqual((s,p["block_manifest_files"],p["attempted_read_bytes"]),("WAIT_PROOF",1,200))
    def test_invalid_budget_refused(self):
        p=self.remaining()
        for bad in (127,True,m.MAX_SLICE+1):
            with self.assertRaisesRegex(ValueError,"SLICE_BUDGET"):self.step(p,budget=bad)

    def test_timing_records_integer_aggregates_and_exception(self):
        ticks=iter([0,1000,4000,5000,10000,12000])
        timer=m.PhaseTiming(clock_ns=lambda:next(ticks))
        self.assertEqual(timer.call("block_read",lambda:7),7)
        with self.assertRaisesRegex(ValueError,"fixture"):
            def fail():raise ValueError("fixture")
            timer.call("block_read",fail)
        got=timer.snapshot()
        self.assertEqual(got["phases"],{"block_read":{"calls":2,"total_us":8,"max_us":5}})
        self.assertEqual(got["wall_us"],12)
        self.assertEqual(got["committed_bytes"],0)

    def test_timing_records_only_successfully_committed_blocks(self):
        self.add("fixture-content",bytes(range(200)))
        timer=m.PhaseTiming()
        state,p=self.step(self.remaining(),timing=timer)
        self.assertEqual(state,"CONTINUE")
        got=timer.snapshot()
        self.assertEqual((got["read_bytes"],got["committed_bytes"],got["committed_blocks"]),(128,128,2))
        self.assertEqual(got["phases"]["block_read"]["calls"],2)
        self.assertEqual(got["budget_bytes"],128)
        self.assertEqual(got["phases"]["block_commit"]["calls"],2)
        self.assertNotIn(str(self.root),json.dumps(got))
        timer=m.PhaseTiming()
        state,p=self.step(p,timing=timer)
        self.assertEqual((state,p["block_manifest_files"]),("WAIT_PROOF",1))
        self.assertEqual(timer.snapshot()["committed_bytes"],72)

    def test_timing_does_not_count_failed_save_as_committed(self):
        self.add("fixture-content",bytes(range(200)))
        timer=m.PhaseTiming()
        with patch.object(m,"save",side_effect=OSError("fixture")):
            state,p=self.step(self.remaining(),timing=timer)
        got=timer.snapshot()
        self.assertEqual((got["read_bytes"],got["committed_bytes"],got["committed_blocks"]),(64,0,0))
        self.assertEqual(got["phases"]["block_commit"]["calls"],1)
        self.assertEqual((state,p["reason"],p["cursor"],p["blocked"]),("WAIT_RESOURCES","CHECKPOINT_WRITE_FAILED",0,0))

    def test_timing_does_not_count_failed_read_as_success(self):
        self.add("fixture-content",bytes(range(200)))
        timer=m.PhaseTiming()
        with patch.object(m,"read_block",side_effect=TimeoutError()):
            state,p=self.step(self.remaining(),timing=timer)
        self.assertEqual((state,p["cursor"]),("WAIT_RESOURCES",0))
        got=timer.snapshot()
        self.assertEqual((got["read_bytes"],got["committed_bytes"],got["committed_blocks"]),(0,0,0))
        self.assertEqual(got["phases"]["block_read"]["calls"],1)

    def test_timing_whole_file_and_cache(self):
        self.add("small",b"abc")
        timer=m.PhaseTiming()
        state,p=self.step(self.remaining(),timing=timer)
        self.assertEqual((timer.read_bytes,timer.committed_bytes,timer.committed_blocks),(3,3,0))
        timer=m.PhaseTiming()
        state,p=self.step(self.remaining(),timing=timer)
        self.assertEqual((timer.read_bytes,timer.committed_bytes,timer.committed_blocks),(0,0,0))
        self.assertNotIn("whole_read",timer.snapshot()["phases"])

    def pressure_tree(self):
        uid=1000
        root=self.root/"cgroup";root.mkdir()
        relative="/user.slice/user-1000.slice/user@1000.service/app.slice/jodata-dauerbetrieb.service"
        own=root/relative.lstrip("/");own.mkdir(parents=True)
        def pressure(n):return f"some avg10={n} avg60=0 avg300=0 total=1\nfull avg10={n} avg60=0 avg300=0 total=1\n"
        (own/"io.pressure").write_text(pressure(5))
        peer=own.parent/"foreground.service";peer.mkdir()
        (peer/"io.pressure").write_text(pressure(0))
        system=root/"system.slice";system.mkdir()
        (system/"io.pressure").write_text(pressure(1))
        opts=dict(root=root,membership="0::"+relative,host=pressure(3),uid=uid)
        return opts,own,peer,system,pressure

    def test_self_io_requires_local_evidence_and_quiet_peers(self):
        opts,own,peer,system,p=self.pressure_tree()
        self.assertTrue(m.own_io_window(**opts))
        (peer/"io.pressure").write_text(p(3))
        self.assertFalse(m.own_io_window(**opts))
        (peer/"io.pressure").write_text(p(0))
        (system/"io.pressure").write_text(p(3))
        self.assertFalse(m.own_io_window(**opts))
        (system/"io.pressure").write_text(p(0))
        (own/"io.pressure").write_text(p(1))
        self.assertFalse(m.own_io_window(**opts))

    def test_self_io_uses_fresh_interval_before_avg10_catches_up(self):
        opts,own,peer,system,p=self.pressure_tree()
        def pressure(n,total):
            return p(n).replace("total=1",f"total={total}")
        (own/"io.pressure").write_text(pressure(0,100))
        base=m.own_io_sample(**{**opts,"host":pressure(0,1000)})
        self.assertIsNotNone(base)
        (own/"io.pressure").write_text(pressure(1,190))
        now={**opts,"host":pressure(3,1100),"baseline":base}
        self.assertTrue(m.own_io_window(**now))
        (own/"io.pressure").write_text(pressure(1,189))
        self.assertFalse(m.own_io_window(**now))
        (own/"io.pressure").write_text(pressure(1,200))
        (peer/"io.pressure").write_text(p(3))
        self.assertFalse(m.own_io_window(**now))

    def test_self_io_interval_refuses_reset_invalid_and_no_progress(self):
        opts,own,peer,system,p=self.pressure_tree()
        (own/"io.pressure").write_text(p(1))
        base=m.own_io_sample(**opts)
        self.assertIsNotNone(base)
        for baseline in (None,base,(base[0],base[1]+1,0,0),(base[0],base[1],2,2),(base[0],base[1],False,0)):
            self.assertFalse(m.own_io_window(**opts,baseline=baseline))
        self.assertIsNone(m.own_io_sample(**{**opts,"host":p(3).replace("total=1","total=nan")}))

    def test_self_io_unknown_or_severe_fails_closed(self):
        opts,own,peer,system,p=self.pressure_tree()
        for host in (p(11),p(2),p("nan"),p(-1),"",p(3)+p(3)):
            self.assertFalse(m.own_io_window(**{**opts,"host":host}))
        self.assertFalse(m.own_io_window(**{**opts,"membership":"0::/other"}))
        self.assertFalse(m.own_io_window(**{**opts,"uid":0}))
        (peer/"io.pressure").unlink()
        self.assertFalse(m.own_io_window(**opts))

    def test_dispatch_own_io_only_after_commit_and_health_still_required(self):
        import duplicate_review_cycle7 as h
        import jodata_workload_guard as g
        def step(db,role,medium,progress,**kw):
            self.assertIsNone(kw["ready"]())
            kw["timing"].committed_bytes=64
            io.return_value="IO_PRESSURE"
            self.assertIsNone(kw["ready"]())
            health.return_value=False
            self.assertEqual(kw["ready"](),"HEALTH")
            own.return_value=False
            self.assertEqual(kw["ready"](),"IO_PRESSURE")
            return "CONTINUE",{}
        with patch.object(h,"held_lock",return_value=True),patch.object(g,"reason",return_value=None),patch.object(tasks,"background_load_reason",return_value=None),patch.object(h,"io_reason",return_value=None) as io,patch.object(h,"health_ok",return_value=True) as health,patch.object(m,"own_io_window",return_value=True) as own,patch.object(tasks,"mounted",return_value=self.medium),patch.object(tasks.subprocess,"check_output",return_value="12 ro"),patch.object(tasks,"catalog") as catalog,patch.object(tasks,"roots_for",return_value=[str(self.root)]),patch.object(m,"step",side_effect=step):
            catalog.return_value.__enter__.return_value=self.db
            state,result=tasks.migration_dispatch({},object())
            self.assertEqual(state,"CONTINUE")
            self.assertEqual(own.call_count,3)
            self.assertEqual(result["migration_timing"]["phases"]["own_io_window"]["calls"],3)

    def test_dispatch_timing_on_owner_denial(self):
        state,p=tasks.dispatch("migration-hash/WD30_RO",{"migration_timing":{"stale":True}},cache_lock=None)
        self.assertEqual((state,p["reason"]),("WAIT_RESOURCES","OWNER_LOCK_REQUIRED"))
        timing=p["migration_timing"]
        self.assertEqual(set(timing["phases"]),{"owner_lock"})
        self.assertEqual(timing["read_bytes"],0)
        self.assertEqual(timing["budget_bytes"],0)
        self.assertNotIn("stale",timing)

    def test_dispatch_timing_keeps_short_circuit(self):
        import duplicate_review_cycle7 as h
        import jodata_workload_guard as g
        with patch.object(h,"held_lock",return_value=True),patch.object(g,"reason",return_value=None),patch.object(tasks,"background_load_reason",return_value=None),patch.object(h,"io_reason",return_value="IO_PRESSURE"),patch.object(h,"health_ok") as health,patch.object(tasks,"mounted") as mounted,patch.object(tasks,"catalog") as catalog:
            state,p=tasks.dispatch("migration-hash/WD30_RO",{"cursor":9},cache_lock=object())
            self.assertEqual((state,p["reason"],p["cursor"]),("WAIT_RESOURCES","IO_PRESSURE",9))
            self.assertEqual(set(p["migration_timing"]["phases"]),{"owner_lock","workload_guard","load_guard","io_guard"})
            for mock in (health,mounted,catalog):mock.assert_not_called()

    def test_reboot_archives_previous_and_requires_fresh_reads(self):
        path=self.add("large",bytes(range(200)))
        _,p=self.step(self.remaining())
        old=self.db.execute("SELECT * FROM migration_block_evidence").fetchone()
        self.assertIsNone(old[3])
        self.assertEqual(len(json.loads(old[2])),2)
        state,p=self.step(p,epoch="boot-2")
        self.assertEqual(p["phase"],"remaining")
        timer=m.PhaseTiming()
        state,p=self.step(p,epoch="boot-2",timing=timer)
        self.assertEqual(timer.committed_bytes,128)
        self.assertEqual(self.db.execute("SELECT * FROM migration_previous_evidence").fetchone(),old)
        self.assertEqual(json.loads(self.db.execute("SELECT binding FROM migration_block_evidence").fetchone()[0])["epoch"],"boot-2")
        state,p=self.step(p,epoch="boot-2")
        self.assertEqual((state,p["block_manifest_files"]),("WAIT_PROOF",1))
        self.assertEqual(self.db.execute("SELECT * FROM migration_previous_evidence").fetchone(),old)

    def test_archive_and_replacement_are_atomic(self):
        path=self.add("large",bytes(range(200)))
        _,p=self.step(self.remaining())
        old=self.db.execute("SELECT * FROM migration_block_evidence").fetchone()
        info=m.space.current_record(self.db,str(path),str(self.root),200,path.stat().st_mtime_ns,self.dev)
        self.db.execute("""CREATE TRIGGER reject_update BEFORE UPDATE ON migration_block_evidence
            BEGIN SELECT RAISE(ABORT,'fixture interrupted commit'); END""")
        self.db.commit()
        with self.assertRaises(sqlite3.IntegrityError):
            m.save(self.db,info,m.binding(info,"boot-2","fixture-uuid"),["a"*64])
        self.assertEqual(self.db.execute("SELECT * FROM migration_block_evidence").fetchone(),old)
        self.assertEqual(self.db.execute("SELECT count(*) FROM migration_previous_evidence").fetchone()[0],0)

    def test_corrupt_previous_checkpoint_is_not_silently_overwritten(self):
        path=self.add("large",bytes(range(200)))
        _,p=self.step(self.remaining())
        self.db.execute("UPDATE migration_block_evidence SET checkpoint_sha256=?",("f"*64,))
        self.db.commit()
        old=self.db.execute("SELECT * FROM migration_block_evidence").fetchone()
        _,p=self.step(p,epoch="boot-2")
        _,p=self.step(p,epoch="boot-2")
        self.assertEqual(p["blocked"],1)
        self.assertEqual(self.db.execute("SELECT * FROM migration_block_evidence").fetchone(),old)
        self.assertEqual(self.db.execute("SELECT count(*) FROM migration_previous_evidence").fetchone()[0],0)

    def test_transient_block_read_failure_retries_without_advancing(self):
        self.add("large",bytes(range(200)))
        p=self.remaining()
        with patch.object(m,"read_block",side_effect=OSError("fixture")):
            state,p=self.step(p)
        self.assertEqual((state,p["reason"],p["cursor"],p["blocked"]),("WAIT_RESOURCES","SOURCE_READ_RETRY",0,0))
        self.assertEqual(p["read_retry"]["attempts"],1)
        state,p=self.step(p)
        state,p=self.step(p)
        self.assertEqual((state,p["block_manifest_files"],p["blocked"]),("WAIT_PROOF",1,0))
        self.assertNotIn("read_retry",p)

    def test_persistent_source_read_error_does_not_starve_other_file(self):
        self.add("bad",bytes(range(200)))
        self.add("good",b"good")
        p=self.remaining()
        with patch.object(m,"read_block",side_effect=OSError("fixture")):
            for i in range(2):
                state,p=self.step(p)
                self.assertEqual((state,p["read_retry"]["attempts"]),("WAIT_RESOURCES",i+1))
            state,p=self.step(p)
        self.assertEqual((state,p["blocked"],p["source_read_failed"],p["whole_sha_files"]),("WAIT_PROOF",1,1,1))
        self.assertFalse(p["full_backup_verified"])

    def test_whole_file_read_error_retries(self):
        self.add("small",b"abc")
        p=self.remaining()
        with patch.object(m.space,"full_digest",side_effect=OSError("fixture")):
            state,p=self.step(p)
        self.assertEqual((state,p["cursor"],p["reason"]),("WAIT_RESOURCES",0,"SOURCE_READ_RETRY"))
        state,p=self.step(p)
        self.assertEqual((state,p["whole_sha_files"]),("WAIT_PROOF",1))

    def test_reboot_invalidates_retry_counter(self):
        self.add("large",bytes(range(200)))
        p=self.remaining()
        with patch.object(m,"read_block",side_effect=OSError("fixture")):
            _,p=self.step(p)
            _,p=self.step(p)
            _,p=self.step(p,epoch="boot-2")
            state,p=self.step(p,epoch="boot-2")
        self.assertEqual((state,p["read_retry"]["attempts"],p["blocked"]),("WAIT_RESOURCES",1,0))

    def test_committed_prefix_survives_read_error_and_recovery(self):
        path=self.add("large",bytes(range(200)))
        p=self.remaining()
        original=m.read_block
        info=m.space.current_record(self.db,str(path),str(self.root),200,path.stat().st_mtime_ns,self.dev)
        first=original(info,0,time.monotonic()+5)
        with patch.object(m,"read_block",side_effect=[first,OSError("fixture")]):
            state,p=self.step(p)
        self.assertEqual((state,p["reason"],p["cursor"]),("WAIT_RESOURCES","SOURCE_READ_RETRY",0))
        got=self.db.execute("SELECT blocks FROM migration_block_evidence").fetchone()[0]
        self.assertEqual(json.loads(got),[first])
        with patch.object(m,"read_block",wraps=original) as reads:
            state,p=self.step(p,budget=256)
        self.assertEqual([x.args[1] for x in reads.call_args_list],[1,2,3])
        self.assertEqual((state,p["block_manifest_files"],p["blocked"]),("WAIT_PROOF",1,0))

    def test_disk_backed_catalog_preserves_both_receipts_after_reopen(self):
        path=self.add("large",bytes(range(100)))
        info=m.space.current_record(self.db,str(path),str(self.root),100,path.stat().st_mtime_ns,self.dev)
        a=m.binding(info,"boot-1","fixture-uuid")
        b=m.binding(info,"boot-2","fixture-uuid")
        hashes=[hashlib.sha256(bytes(range(100))[i:i+64]).hexdigest() for i in (0,64)]
        dbpath=self.root/"fixture-catalog.sqlite"
        c=sqlite3.connect(dbpath)
        try:
            m.setup(c)
            m.save(c,info,a,hashes)
            old=c.execute("SELECT * FROM migration_block_evidence").fetchone()
            m.save(c,info,b,hashes[:1])
        finally:c.close()
        c=sqlite3.connect(dbpath)
        try:
            self.assertEqual(c.execute("PRAGMA quick_check").fetchone()[0],"ok")
            self.assertEqual(c.execute("SELECT * FROM migration_previous_evidence").fetchone(),old)
            self.assertEqual(m.load(c,info,a),([],None))
            self.assertEqual(m.load(c,info,b),(hashes[:1],None))
        finally:c.close()
