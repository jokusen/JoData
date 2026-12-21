import tempfile,unittest,sqlite3,os
from pathlib import Path
from unittest.mock import patch
from contextlib import closing
import duplicate_reference_v4 as r
class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup)
        self.home=Path(self.t.name)
        (self.home/"JoStage").mkdir();(self.home/".mixxx").mkdir()
        self.db=self.home/".mixxx/mixxxdb.sqlite"
        with closing(sqlite3.connect(self.db)) as c:c.execute("create table track_locations(location text)");c.execute("insert into track_locations values ('/library/mIx.MP3')");c.commit()
        self.entries=[dict(source="/music/song.mp3",allocated_bytes=4096),dict(source="/music/mix.mp3",allocated_bytes=8192),dict(source="/music/free.mp3",allocated_bytes=16384)]
        self.p=self.home/"JoStage/a.json";self.p.write_text("SONG.MP3")
        (self.home/"JoStage/b.json").write_text("nothing")
    def test_sliced_and_mixxx(self):
        with patch.object(r,"SLICE_FILES",1):
            s,i=r.step(self.home,self.entries);self.assertFalse(i["complete"])
            s,i=r.step(self.home,self.entries,s)
        self.assertTrue(i["complete"]);self.assertEqual(s["found"],[0,1]);self.assertEqual(i["candidate_allocated_bytes"],16384);self.assertFalse(i["authorizes_deletion"])
    def test_scope_change_denied(self):
        with patch.object(r,"SLICE_FILES",1):
            s,i=r.step(self.home,self.entries);self.p.write_text("changed")
            s,i=r.step(self.home,self.entries,s)
            self.assertFalse(i["complete"])
            s,i=r.step(self.home,self.entries,s)
            self.assertTrue(i["complete"])
    def test_added_reference_denied(self):
        with patch.object(r,"SLICE_FILES",1):
            s,i=r.step(self.home,self.entries);(self.home/"JoStage/new.json").write_text("free.mp3")
            s,i=r.step(self.home,self.entries,s)
            self.assertFalse(i["complete"])
            s,i=r.step(self.home,self.entries,s)
            self.assertTrue(i["complete"]);self.assertIn(2,s["found"])
    def test_wrong_candidate_binding(self):
        with patch.object(r,"SLICE_FILES",1):
            s,i=r.step(self.home,self.entries)
            with self.assertRaisesRegex(ValueError,"CANDIDATES_CHANGED"):r.step(self.home,self.entries[::-1],s)
    def test_large_included(self):
        (self.home/"JoStage/large.json").write_bytes(b"x"*r.SMALL_FILE+b"free.mp3")
        s,i=r.step(self.home,self.entries)
        self.assertTrue(i["complete"]);self.assertEqual(i["large_files"],1)
        self.assertEqual(i["excluded_large"],0);self.assertIn(2,s["found"])
    def test_over_limit_never_complete(self):
        with patch.object(r,"MAX_FILE",16):
            (self.home/"JoStage/large.json").write_bytes(b"x"*17)
            with self.assertRaisesRegex(ValueError,"REFERENCE_FILE_LIMIT"):
                r.step(self.home,self.entries)
    def test_chunk_boundary_utf8_and_casefold(self):
        p=self.home/"JoStage/large.json";p.write_bytes("xxStraße.mp3".encode())
        entries=[dict(source="/music/STRASSE.mp3",allocated_bytes=4096)]
        with patch.object(r,"CHUNK",3):
            s,i=r.step(self.home,entries)
        self.assertTrue(i["complete"]);self.assertEqual(s["found"],[0])
    def test_old_checkpoint_not_accepted(self):
        with self.assertRaisesRegex(ValueError,"CANDIDATES_CHANGED"):
            r.step(self.home,self.entries,dict(binding=r.digest(self.entries),proofs={}))
    def test_large_change_between_slices(self):
        p=self.home/"JoStage/large.json";p.write_bytes(b"x"*128)
        with patch.object(r,"SMALL_FILE",16),patch.object(r,"SLICE_FILES",1):
            s,i=r.step(self.home,self.entries)
            p.write_text("free.mp3")
            for _ in range(5):
                s,i=r.step(self.home,self.entries,s)
                if i["complete"]:break
        self.assertTrue(i["complete"]);self.assertIn(2,s["found"])
    def test_missing_mixxx_fails(self):
        self.db.unlink()
        with self.assertRaises(OSError):r.step(self.home,self.entries)
    def test_bad_checkpoint_denied(self):
        with patch.object(r,"SLICE_FILES",1):
            s,i=r.step(self.home,self.entries);s["proofs"][next(iter(s["proofs"]))]=[999]
            with self.assertRaisesRegex(ValueError,"CHECKPOINT_MATCH"):r.step(self.home,self.entries,s)
    def test_volatile_file_not_accepted(self):
        real=r.match_file
        def volatile(row,patterns,deadline=None):
            if row[0]==str(self.p):raise ValueError("REFERENCE_CHANGED")
            return real(row,patterns,deadline)
        with patch.object(r,"match_file",side_effect=volatile):
            s,i=r.step(self.home,self.entries)
        self.assertFalse(i["complete"]);self.assertEqual(i["remaining_files"],1)
        s,i=r.step(self.home,self.entries,s)
        self.assertTrue(i["complete"]);self.assertIn(0,s["found"])
if __name__=="__main__":unittest.main()
