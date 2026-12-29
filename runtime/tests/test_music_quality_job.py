"""Portable fixtures for the already installed music review worker."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, sentinel

import daueraufgaben as tasks
import music_quality_job as music
import duplicate_review_cycle7 as health


class MusicQualityCompatibility(unittest.TestCase):
    def setUp(self):
        box = tempfile.TemporaryDirectory()
        self.addCleanup(box.cleanup)
        self.root = Path(box.name)
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript("""
            CREATE TABLE queue(path TEXT PRIMARY KEY,extension TEXT,priority INTEGER);
            ATTACH DATABASE ':memory:' AS inventory;
            CREATE TABLE inventory.scopes(root TEXT,device INTEGER,generation INTEGER);
            CREATE TABLE inventory.files(path TEXT,root TEXT,size INTEGER,mtime_ns INTEGER,
                generation INTEGER,category TEXT);
        """)
        music.init(self.db)
        self.mount = self.root / "media"
        self.path = str(self.mount / "track.flac")
        self.row = (self.path,str(self.mount),100,1,7)
        self.db.execute("INSERT INTO inventory.scopes VALUES(?,7,1)",(str(self.mount),))
        self.db.execute("INSERT INTO inventory.files VALUES(?,?,?,?,1,'Musik')",
                        self.row[:4])
        self.db.execute("INSERT INTO queue VALUES(?,'.flac',1)",(self.path,))

    def select(self, protected=()):
        return music.select_row(self.db,7,(".flac",),set(protected),self.mount)

    def test_select_and_protect(self):
        self.assertEqual(self.select(),self.row)
        self.assertIsNone(self.select([self.path]))
        self.assertIsNone(music.select_row(self.db,8,(".flac",),set(),self.mount))

    def test_completed_prefix_not_repeated_until_identity_changes(self):
        music.store(self.db,self.row,{"recording_identity_proven":False})
        self.assertIsNone(self.select())
        result=music.summary(self.db)
        self.assertEqual(result["technical_evidence"],1)
        self.assertFalse(result["quality_proven"])
        self.assertFalse(result["recording_identity_proven"])
        self.assertFalse(result["authorizes_deletion"])
        self.db.execute("UPDATE inventory.files SET mtime_ns=2")
        self.assertEqual(self.select()[3],2)

    def test_retry_limit_and_reset_on_change(self):
        for i in range(3):
            self.assertEqual(self.select(),self.row)
            music.store(self.db,self.row,reason="ValueError")
        self.assertIsNone(self.select())
        self.assertEqual(music.summary(self.db)["retry_exhausted"],1)
        self.db.execute("UPDATE inventory.files SET mtime_ns=2")
        new=self.select()
        music.store(self.db,new,reason="ValueError")
        self.assertEqual(self.db.execute("SELECT attempts FROM live_evidence").fetchone()[0],1)

    def test_missing_owner_lock_waits_without_catalog(self):
        with patch.object(health,"held_lock",return_value=False):
            state,result=music.step({},reports=self.root,catalog_path=self.root/"absent",
                mounted=lambda _:None,host_health=lambda:None,load_reason=lambda:None,
                workload_reason=lambda:None,lock=None)
        self.assertEqual(state,"WAIT_RESOURCES")
        self.assertEqual(result["reason"],"OWNER_LOCK_REQUIRED")
        self.assertFalse(result["authorizes_deletion"])
        self.assertEqual(list(self.root.iterdir()),[])

    def test_existing_job_registration_and_dispatch(self):
        self.assertIn("musik-qualitaetspruefung",tasks.SPECS)
        with patch.object(music,"step",return_value=("CONTINUE",{})) as step:
            self.assertEqual(tasks.dispatch("musik-qualitaetspruefung",{},cache_lock=sentinel.lock),
                             ("CONTINUE",{}))
        self.assertIs(step.call_args.kwargs["lock"],sentinel.lock)
        self.assertEqual(step.call_args.kwargs["catalog_path"],tasks.autopilot.DATABASE)
