import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import autopilot
import backup_verify as backup
import large_p0


class LargeP0Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name)
        self.root=self.base/"download"
        self.root.mkdir()
        self.reports=self.base/"berichte"
        self.reports.mkdir(mode=0o700)
        self.db=autopilot.database(self.base/"test.sqlite3")
        self.addCleanup(self.db.close)

    def make(self, name, contents):
        file=self.root/name
        file.write_bytes(contents)
        return file

    def scan(self):
        autopilot.scan(self.db,[str(self.root)],max_files=50,max_seconds=10)

    def run_safe(self,prev=None,files=1,mib=4):
        fake_media={"NVMe_OS":{"root":str(self.root),
                    "device":self.root.stat().st_dev,
                    "uuid":"synthetic","role":"active"}}
        with patch.object(large_p0,"ALLOWED_SCOPES",(str(self.root),)):
            return large_p0.run(self.db,previous={} if prev is None else prev,
                                media=fake_media,max_files=files,
                                total_mib=mib,seconds=10)

    def test_large_file_full_hash_and_no_source_change(self):
        data=b"a"*(2*1024*1024+19)
        f=self.make("proj.py",data)
        before=f.stat()
        self.scan()
        result=self.run_safe()
        self.assertEqual(1,result["fresh_sha256_this_run"])
        row=result["files"][0]
        self.assertEqual(hashlib.sha256(data).hexdigest(),row["sha256"])
        self.assertFalse(result["backup_approved"])
        self.assertFalse(result["deletion_approved"])
        self.assertEqual(before.st_mtime_ns,f.stat().st_mtime_ns)
        self.assertEqual(data,f.read_bytes())

    def test_bounded_one_per_run_and_resume(self):
        data=b"x"*(2*1024*1024+100)
        f1=self.make("a.py",data)
        f2=self.make("b.qxw",data+b"z")
        self.scan()
        first=self.run_safe()
        self.assertEqual(1,first["fresh_sha256_this_run"])
        self.assertIn("WAITING_FOR_BOUNDED_NEXT_RUN",
                      [v["status"] for v in first["files"]])
        previous={r["source"]:r for r in first["files"]}
        second=self.run_safe(previous)
        self.assertEqual(1,second["fresh_sha256_this_run"])
        self.assertEqual(1,second["cached_metadata_unchanged"])

    def test_cache_is_not_trusted_after_file_changed(self):
        data=b"a"*(2*1024*1024+12)
        f=self.make("a.py",data)
        self.scan()
        first=self.run_safe()
        second=self.run_safe({first["files"][0]["source"]:first["files"][0]})
        self.assertEqual(0,second["fresh_sha256_this_run"])
        self.assertEqual(1,second["cached_metadata_unchanged"])
        f.write_bytes(b"b"*len(data))
        third=self.run_safe({second["files"][0]["source"]:second["files"][0]})
        self.assertEqual(1,third["fresh_sha256_this_run"])
        self.assertNotEqual(first["files"][0]["sha256"],third["files"][0]["sha256"])

    def test_reject_symlink_after_inventory(self):
        x=self.make("a.py",b"z"*(2*1024*1024+1))
        self.scan()
        x.unlink()
        x.symlink_to("/etc/passwd")
        r=self.run_safe()
        self.assertEqual(0,r["fresh_sha256_this_run"])
        self.assertTrue(r["files"][0]["status"].startswith("SOURCE_CHANGED"))

    def test_strict_budgets_and_private_report(self):
        self.make("x.py",b"d"*(2*1024*1024+7))
        self.scan()
        for kwargs in ({"max_files":6},{"total_mib":97},{"seconds":101}):
            with self.assertRaises(ValueError):
                large_p0.run(self.db,media={},previous={},**kwargs)
        result=self.run_safe()
        large_p0.write(result,self.reports)
        for filename in ("grosse_p0_pruefung.json","grosse_p0_pruefung.html"):
            f=self.reports/filename
            self.assertEqual(0o600,f.stat().st_mode&0o777)
        self.assertFalse(json.loads(
            (self.reports/"grosse_p0_pruefung.json").read_text()
        )["backup_approved"])


if __name__=="__main__":
    unittest.main()
