"""Portable admission and cursor tests for existing analysis workers."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, Mock
import daueraufgaben as t
import dauerbetrieb as d
import autopilot

class CooperativeAnalysis(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.medium=(self.root,"fixture",1)
        self.db=sqlite3.connect(":memory:");self.addCleanup(self.db.close)
        self.rows=[(11,str(self.root/"a.txt"),str(self.root),1,3,7),
                   (12,str(self.root/"b.txt"),str(self.root),1,3,7)]

    def test_gate_before_catalog(self):
        for name in ("sha256/WD1003","inhalt/WD30_RO"):
            with patch.object(t,"analysis_pressure_reason",return_value="IO_PRESSURE"),patch.object(t,"catalog") as catalog:
                state,progress=t.dispatch(name,{"cursor":9,"confirmed":2})
                self.assertEqual((state,progress["reason"],progress["cursor"],progress["confirmed"]),
                                 ("WAIT_RESOURCES","IO_PRESSURE",9,2))
                catalog.assert_not_called()

    def test_existing_threshold_and_unknown_are_preserved(self):
        import duplicate_review_cycle7 as guard
        for reason in (None,"IO_PRESSURE","IO_PRESSURE_UNKNOWN"):
            with patch.object(t,"background_load_reason",return_value=None),patch.object(guard,"io_reason",return_value=reason):
                self.assertEqual(t.analysis_pressure_reason(),reason)
        with patch.object(t,"background_load_reason",return_value="MEMORY"),patch.object(guard,"io_reason") as io:
            self.assertEqual(t.analysis_pressure_reason(),"MEMORY");io.assert_not_called()

    def test_hash_stops_before_read_and_keeps_cursor(self):
        with patch.object(t,"roots_for",return_value=[str(self.root)]),patch.object(t.space_optimizer,"setup"),patch.object(t,"catalog_rows",return_value=self.rows),patch.object(t.space_optimizer,"current_record") as record:
            state,p=t.hash_slice(self.db,"fixture",self.medium,{"cursor":10,"confirmed":3},ready=lambda:"IO_PRESSURE")
            self.assertEqual((state,p["cursor"],p["confirmed"]),("WAIT_RESOURCES",10,3))
            record.assert_not_called()

    def test_hash_pressure_after_one_success_keeps_next_row(self):
        with patch.object(t,"roots_for",return_value=[str(self.root)]),patch.object(t.space_optimizer,"setup"),patch.object(t,"catalog_rows",return_value=self.rows),patch.object(t.space_optimizer,"current_record",return_value={}),patch.object(t.space_optimizer,"load_cached",return_value=(None,None)),patch.object(t,"mounted",return_value=self.medium),patch.object(t.space_optimizer,"full_digest",return_value="a"*64) as read,patch.object(t.space_optimizer,"save_cached"):
            gate=Mock(side_effect=[None,None,"IO_PRESSURE"])
            state,p=t.hash_slice(self.db,"fixture",self.medium,{"cursor":10,"confirmed":3},ready=gate)
            self.assertEqual((state,p["cursor"],p["confirmed"],p["unread"]),("WAIT_RESOURCES",11,4,0))
            read.assert_called_once()

    def hash_pressure_fixture(self, reasons, *, own=True, second_size=3, baseline=(1,2,3,4), cache=None):
        """Model the real read/commit boundary; no pressure or file access on host."""
        import migration_hash as mh
        rows=[self.rows[0],(*self.rows[1][:4],second_size,self.rows[1][5])]
        with patch.object(t,"roots_for",return_value=[str(self.root)]),patch.object(t.space_optimizer,"setup"),patch.object(t,"catalog_rows",return_value=rows),patch.object(t.space_optimizer,"current_record",return_value={}),patch.object(t.space_optimizer,"load_cached",return_value=(None,cache)),patch.object(t,"mounted",return_value=self.medium),patch.object(t.space_optimizer,"full_digest",return_value="a"*64) as read,patch.object(t.space_optimizer,"save_cached"),patch.object(mh,"own_io_sample",return_value=baseline),patch.object(mh,"own_io_window",return_value=own) as window:
            gate=Mock(side_effect=reasons)
            state,p=t.hash_slice(self.db,"fixture",self.medium,{"cursor":10,"confirmed":3},ready=gate)
            return state,p,read.call_count,window.call_count

    def test_hash_own_pressure_continues_after_fresh_committed_read(self):
        state,p,reads,windows=self.hash_pressure_fixture([None,None,"IO_PRESSURE","IO_PRESSURE"])
        self.assertEqual((state,p["confirmed"],reads,windows),("DONE",5,2,2))

    def test_hash_own_pressure_never_admits_initial_slice_from_old_counter(self):
        state,p,reads,windows=self.hash_pressure_fixture(["IO_PRESSURE"])
        self.assertEqual((state,p["cursor"],reads,windows),("WAIT_RESOURCES",10,0,0))

    def test_hash_own_pressure_never_ignores_peer_or_unknown_pressure(self):
        for reason,own in (("IO_PRESSURE",False),("IO_PRESSURE_UNKNOWN",True),("MEMORY",True)):
            state,p,reads,_=self.hash_pressure_fixture([None,None,reason],own=own)
            self.assertEqual((state,p["cursor"],p["confirmed"],reads,p["reason"]),
                             ("WAIT_RESOURCES",11,4,1,reason))

    def test_hash_own_pressure_never_expands_bounded_read_window(self):
        import migration_hash as mh
        state,p,reads,windows=self.hash_pressure_fixture([None,None,"IO_PRESSURE"],second_size=mh.SLICE)
        self.assertEqual((state,p["cursor"],p["confirmed"],reads,windows),("WAIT_RESOURCES",11,4,1,0))

    def test_hash_own_pressure_never_admits_without_same_tick_baseline(self):
        state,p,reads,windows=self.hash_pressure_fixture([None,None,"IO_PRESSURE"],baseline=None)
        self.assertEqual((state,p["cursor"],reads,windows),("WAIT_RESOURCES",11,1,0))

    def test_hash_own_pressure_cached_file_is_not_fresh_read_evidence(self):
        state,p,reads,windows=self.hash_pressure_fixture([None,"IO_PRESSURE"],cache="a"*64)
        self.assertEqual((state,p["cursor"],p["cached"],reads,windows),("WAIT_RESOURCES",11,1,0,0))

    def test_hash_pressure_between_identity_and_content(self):
        with patch.object(t,"roots_for",return_value=[str(self.root)]),patch.object(t.space_optimizer,"setup"),patch.object(t,"catalog_rows",return_value=self.rows),patch.object(t.space_optimizer,"current_record",return_value={}),patch.object(t.space_optimizer,"load_cached",return_value=(None,None)),patch.object(t,"mounted",return_value=self.medium),patch.object(t.space_optimizer,"full_digest") as read:
            state,p=t.hash_slice(self.db,"fixture",self.medium,{"cursor":10},ready=Mock(side_effect=[None,"IO_PRESSURE"]))
            self.assertEqual((state,p["cursor"]),("WAIT_RESOURCES",10));read.assert_not_called()

    def test_ssd_keeper_priority_does_not_starve_normal_cursor(self):
        priority=(99,str(self.root/"priority.mp4"),str(self.root),1,64*1024**2,7)
        with patch.object(t,"roots_for",return_value=[str(self.root)]),patch.object(t.space_optimizer,"setup"),patch.object(t,"catalog_rows",return_value=self.rows),patch.object(t,"ssd_keeper_candidates",return_value=[priority],create=True) as choose,patch.object(t.space_optimizer,"current_record",return_value={}),patch.object(t.space_optimizer,"load_cached",return_value=(None,None)),patch.object(t,"mounted",return_value=self.medium),patch.object(t.space_optimizer,"full_digest",return_value="a"*64) as read,patch.object(t.space_optimizer,"save_cached"),patch("migration_hash.own_io_sample",return_value=None):
            state,p=t.hash_slice(self.db,"WD1003",self.medium,{"cursor":10},ready=Mock(side_effect=[None,None,"IO_PRESSURE"]))
            self.assertEqual((state,p["cursor"],p["confirmed"],p["ssd_priority_cursor"]),("WAIT_RESOURCES",10,1,10))
            self.assertEqual(p["ssd_priority_after"],[priority[4],priority[0]])
            choose.assert_called_once()
            state,p=t.hash_slice(self.db,"WD1003",self.medium,p,ready=lambda:None)
            self.assertEqual((state,p["examined"],p["confirmed"]),("DONE",2,3))
            choose.assert_called_once()
            self.assertEqual(read.call_count,3)

    def test_ssd_priority_never_reads_when_initial_pressure_blocks(self):
        priority=(99,str(self.root/"priority.mp4"),str(self.root),1,64*1024**2,7)
        with patch.object(t,"roots_for",return_value=[str(self.root)]),patch.object(t.space_optimizer,"setup"),patch.object(t,"catalog_rows",return_value=self.rows),patch.object(t,"ssd_keeper_candidates",return_value=[priority],create=True),patch.object(t.space_optimizer,"current_record") as record,patch.object(t.space_optimizer,"full_digest") as read:
            state,p=t.hash_slice(self.db,"WD1003",self.medium,{"cursor":10},ready=lambda:"IO_PRESSURE")
            self.assertEqual((state,p["cursor"]),("WAIT_RESOURCES",10))
            self.assertNotEqual(p.get("ssd_priority_cursor"),10)
            record.assert_not_called();read.assert_not_called()

    def test_content_pressure_before_open(self):
        with patch.object(t,"roots_for",return_value=[str(self.root)]),patch.object(t,"catalog_rows",return_value=self.rows),patch.object(t.enrich,"open_checked") as open_file:
            state,p=t.inspect_slice(self.db,"fixture",self.medium,{"cursor":10,"classified":4},ready=lambda:"IO_PRESSURE")
            self.assertEqual((state,p["cursor"],p["classified"]),("WAIT_RESOURCES",10,4))
            open_file.assert_not_called()

    def test_dispatch_preserves_other_roles(self):
        with patch.object(t,"analysis_pressure_reason",return_value="IO_PRESSURE") as check,patch.object(t,"catalog"),patch.object(t,"mounted",return_value=None):
            state,p=t.dispatch("inventur/WD30_RO",{"cursor":9})
            self.assertEqual((state,p["cursor"]),("WAIT_MEDIA",9));check.assert_not_called()

    def test_priority_zero_and_aging_unchanged(self):
        db=d.connect(self.root/"queue.sqlite");self.addCleanup(db.close)
        now=1000
        name="migration-hash/WD30_RO"
        self.assertEqual(t.SPECS[name][1],2)
        d.register(db,{name:t.SPECS[name],"old":("analyse",4,60,-1000),"health":("nvme",0,300,0)},now)
        with db:db.execute("update jobs set due=? where name=?",(now,name))
        self.assertEqual(d.claim(db,now)["name"],"health")
        self.assertEqual(d.claim(db,now)["name"],"old")
        self.assertEqual(d.claim(db,now)["name"],name)

    def test_wait_progress_not_lost_in_daily_metrics(self):
        db=d.connect(self.root/"metrics.sqlite");self.addCleanup(db.close)
        name="sha256/probe"
        d.register(db,{name:("analyse",4,60,0)},100)
        def job():return db.execute("select * from jobs where name=?",(name,)).fetchone()
        d.finish(db,job(),"CONTINUE",{"cursor":10,"confirmed":2},100)
        d.finish(db,job(),"WAIT_RESOURCES",{"cursor":11,"confirmed":3,"reason":"IO_PRESSURE"},101)
        d.finish(db,job(),"WAIT_RESOURCES",{"cursor":11,"confirmed":3,"reason":"IO_PRESSURE"},401)
        d.finish(db,job(),"DONE",{"cursor":0,"confirmed":4},701)
        self.assertEqual(db.execute("select value from daily_work where metric='confirmed'").fetchone()[0],4)

    def test_wait_after_completed_cycle_does_not_count_old_work(self):
        db=d.connect(self.root/"metrics2.sqlite");self.addCleanup(db.close)
        name="sha256/probe"
        d.register(db,{name:("analyse",4,60,0)},100)
        def job():return db.execute("select * from jobs where name=?",(name,)).fetchone()
        d.finish(db,job(),"DONE",{"cursor":0,"confirmed":4},100)
        for now in (200,500):
            d.finish(db,job(),"WAIT_RESOURCES",{"cursor":0,"confirmed":4,"reason":"IO_PRESSURE"},now)
        self.assertEqual(db.execute("select value from daily_work where metric='confirmed'").fetchone()[0],4)
