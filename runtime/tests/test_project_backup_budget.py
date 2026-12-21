import json
import hashlib
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
import project_backup_budget as b
import project_backup_jobs as j
import project_backup_control as c

class PeakBudgetTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.source=self.root/"live.sqlite3"
        with closing(sqlite3.connect(self.source)) as db:
            db.execute("create table t(x)");db.commit()
        self.target=self.root/"databases/0";self.target.mkdir(parents=True)
    def test_exact_boundary(self):
        self.assertTrue(b.plan(b.STORE_CEILING-100,b.DISK_RESERVE+100,100)["allowed"])
        self.assertFalse(b.plan(b.STORE_CEILING-99,b.DISK_RESERVE+100,100)["allowed"])
    def test_disk_reserve(self):
        self.assertEqual(b.plan(0,b.DISK_RESERVE,1)["disk_shortfall_bytes"],1)
    def test_invalid_quantities(self):
        for v in (True,-1,1.0,"1"):
            with self.assertRaises(ValueError):b.plan(0,0,v)
    def test_large_capture_two_copies(self):
        with patch.object(b,"logical_size",return_value=2*b.GIB):
            self.assertEqual(b.capture_peak(self.source,self.target,{}),4*b.GIB+b.OVERHEAD)
    def test_small_capture_budget(self):
        self.assertGreaterEqual(b.capture_peak(self.source,self.target,{}),self.source.stat().st_size*3+b.OVERHEAD)
    def test_restore_phase_only_needs_one_copy(self):
        sha="a"*64;f=self.target/(sha+".sqlite3");f.write_bytes(b"fixture")
        self.assertEqual(b.capture_peak(self.source,self.target,dict(phase="check",file=f.name,sha256=sha)),b.OVERHEAD)
        self.assertEqual(b.capture_peak(self.source,self.target,dict(phase="restore",file=f.name,sha256=sha)),f.stat().st_size+b.OVERHEAD)
    def test_invalid_resume(self):
        with self.assertRaises(ValueError):b.capture_peak(self.source,self.target,dict(phase="restore",file="../bad",sha256="bad"))
    def test_archive_chunk_peak(self):
        self.assertGreater(b.archive_peak(2*b.GIB),4*b.GIB)
        self.assertGreater(b.archive_peak(4096),4096)
    def test_capture_blocked_before_writer(self):
        with patch.object(j,"DATABASES",(self.source,)),patch.object(j,"STORE",self.root),patch.object(j,"HOME",self.root),patch.object(j,"media_ready",return_value=None),patch.object(b,"admission",return_value=b.plan(b.STORE_CEILING,100*b.GIB,100)),patch.object(j,"sqlite_capture") as fn:
            s,p=j.databases({"cursor":0},index=0)
        self.assertEqual(s,"WAIT_RESOURCES");self.assertEqual(p["cursor"],0);fn.assert_not_called()
    def test_archive_blocked_before_compressor(self):
        reports=self.root/"reports/projektsicherung";reports.mkdir(parents=True)
        sha=hashlib.sha256(b"fixture").hexdigest()
        dst=self.target/(sha+".sqlite3");dst.write_bytes(b"fixture")
        (reports/"database-0.json").write_text(json.dumps(dict(file=dst.name,restore_verified=True,sha256=sha,bytes=7)))
        with patch.object(j,"STORE",self.root),patch.object(j,"REPORTS",reports.parent),patch.object(j,"HOME",self.root),patch.object(j,"media_ready",return_value=None),patch.object(b,"admission",return_value=b.plan(b.STORE_CEILING,100*b.GIB,100)),patch.object(c,"compress_object") as fn:
            s,p=c.database_object(0,{"cursor":9})
        self.assertEqual(s,"WAIT_RESOURCES");self.assertEqual(p["cursor"],9);fn.assert_not_called()
    def test_current_large_db_blocked_and_small_fits(self):
        used=19717369856;free=35222634496
        self.assertTrue(b.plan(used,free,3*61440+b.OVERHEAD)["allowed"])
        self.assertFalse(b.plan(used,free,2*2279337984+b.OVERHEAD)["allowed"])
