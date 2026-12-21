import gzip,hashlib,sqlite3,tempfile,unittest,os
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
import project_backup_stream as s
class StreamTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup)
        self.root=Path(self.t.name);self.objects=self.root/"objects";self.objects.mkdir(mode=0o700)
        self.source=self.root/"source";self.raw=b"A"*8192+b"B"*4096+b"tail";self.source.write_bytes(self.raw)
        self.hash=hashlib.sha256(self.raw).hexdigest()
    def publish(self,limit=100000):
        return s.publish_members(self.source,self.objects,self.hash,max_new_bytes=limit,block=4096)
    def test_roundtrip_legacy_gzip(self):
        r=self.publish();packed=b"".join((self.objects/e["sha256"]).read_bytes() for e in r["chunks"])
        self.assertEqual(gzip.decompress(packed),self.raw)
        self.assertEqual(hashlib.sha256(packed).hexdigest(),r["sha256"])
        self.assertTrue(s.verify_stream(self.objects,r))
        self.assertEqual(len(list(self.objects.iterdir())),3)
        self.assertFalse((self.objects/r["sha256"]).exists())
    def test_deterministic_reuse(self):
        first=self.publish();second=self.publish(0)
        self.assertEqual(first["chunks"],second["chunks"]);self.assertEqual(second["new_object_bytes"],0)
    def test_changed_one_block(self):
        first=self.publish();self.source.write_bytes(b"A"*8192+b"C"*4096+b"tail");self.hash=hashlib.sha256(self.source.read_bytes()).hexdigest()
        second=self.publish();self.assertEqual(first["chunks"][:2],second["chunks"][:2]);self.assertEqual(first["chunks"][-1],second["chunks"][-1])
        self.assertEqual(second["new_object_bytes"],second["chunks"][2]["size"])
    def test_capacity_before_write(self):
        with self.assertRaisesRegex(ValueError,"CAPACITY"):self.publish(1)
        self.assertEqual(list(self.objects.iterdir()),[])
    def test_wrong_expected_source(self):
        self.hash="0"*64
        with self.assertRaisesRegex(ValueError,"EXPECTED_EXPORT_HASH"):self.publish()
        self.assertEqual(list(self.objects.iterdir()),[])
    def test_corrupt_member(self):
        r=self.publish();p=self.objects/r["chunks"][0]["sha256"];p.write_bytes(b"bad")
        with self.assertRaises(ValueError):s.verify_stream(self.objects,r)
        with self.assertRaisesRegex(ValueError,"EXISTING_CORRUPT"):self.publish()
    def test_reordered_members(self):
        r=self.publish();r["chunks"].reverse()
        with self.assertRaisesRegex(ValueError,"STREAM_RESTORE"):s.verify_stream(self.objects,r)
    def test_missing_member(self):
        r=self.publish();(self.objects/r["chunks"][0]["sha256"]).unlink()
        with self.assertRaises(FileNotFoundError):s.verify_stream(self.objects,r)
    def test_expired_budget(self):
        with self.assertRaisesRegex(ValueError,"BUDGET"):s.scan(self.source,seconds=-1,block=4096)
    def test_source_change_after_plan(self):
        real=s.scan;calls=0
        def changed(*a,**kw):
            nonlocal calls
            calls+=1
            r=real(*a,**kw)
            if calls==1:self.source.write_bytes(b"X"*len(self.raw))
            return r
        with patch.object(s,"scan",side_effect=changed):
            with self.assertRaises(ValueError):self.publish()
    def test_sqlite_one_scratch_restore(self):
        db=self.root/"fixture.sqlite3"
        with closing(sqlite3.connect(db)) as c:c.execute("create table evidence(x)");c.execute("insert into evidence values (41)");c.commit()
        before=db.read_bytes()
        r=s.capture_fixture(db,self.root,self.objects,max_snapshot_bytes=1024**2,max_new_bytes=1024**2,block=4096)
        self.assertEqual(db.read_bytes(),before);self.assertTrue(r["scratch_removed"])
        raw=gzip.decompress(b"".join((self.objects/e["sha256"]).read_bytes() for e in r["chunks"]))
        restored=self.root/"restored.sqlite3";restored.write_bytes(raw)
        with closing(sqlite3.connect(restored.as_uri()+"?mode=ro",uri=True)) as c:self.assertEqual(c.execute("select x from evidence").fetchall(),[(41,)])
        self.assertFalse(list(self.root.glob("sqlite-scratch-*")))
    def test_snapshot_budget_denies(self):
        db=self.root/"fixture.sqlite3"
        with closing(sqlite3.connect(db)) as c:c.execute("create table t(x)");c.commit()
        with self.assertRaisesRegex(ValueError,"SNAPSHOT_CAPACITY"):s.capture_fixture(db,self.root,self.objects,max_snapshot_bytes=1,max_new_bytes=100000)
        self.assertFalse(list(self.root.glob("sqlite-scratch-*")));self.assertEqual(list(self.objects.iterdir()),[])
if __name__=="__main__":unittest.main()
