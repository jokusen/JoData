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

    def test_hash_pressure_between_identity_and_content(self):
        with patch.object(t,"roots_for",return_value=[str(self.root)]),patch.object(t.space_optimizer,"setup"),patch.object(t,"catalog_rows",return_value=self.rows),patch.object(t.space_optimizer,"current_record",return_value={}),patch.object(t.space_optimizer,"load_cached",return_value=(None,None)),patch.object(t,"mounted",return_value=self.medium),patch.object(t.space_optimizer,"full_digest") as read:
            state,p=t.hash_slice(self.db,"fixture",self.medium,{"cursor":10},ready=Mock(side_effect=[None,"IO_PRESSURE"]))
            self.assertEqual((state,p["cursor"]),("WAIT_RESOURCES",10));read.assert_not_called()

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
