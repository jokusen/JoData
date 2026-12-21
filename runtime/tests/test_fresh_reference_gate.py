import tempfile,unittest,time,sqlite3
from pathlib import Path
from contextlib import closing
from unittest.mock import patch
import fresh_reference_gate as g
class GateTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup)
        self.h=Path(self.t.name);(self.h/"JoStage").mkdir();(self.h/".mixxx").mkdir()
        self.db=self.h/".mixxx/mixxxdb.sqlite"
        with closing(sqlite3.connect(self.db)) as c, c:
            c.execute("create table track_locations(location text)")
            c.execute("insert into track_locations values ('/library/mix.mp3')")
        self.p=self.h/"JoStage/ref.json";self.p.write_text("nothing")
        self.e=[{"source":"/music/song.mp3"},{"source":"/music/mix.mp3"}]
    def fresh(self):return g.fresh(self.e,time.monotonic()+10,self.h)
    def test_fresh_includes_large_file_and_db(self):
        self.p.write_bytes(b"x"*(2*1024**2)+b"SoNg.Mp3")
        p=self.fresh();self.assertEqual(p["found"],{e["source"] for e in self.e})
        self.assertEqual(p["large_files"],1)
        self.assertTrue(g.current(p,self.e,time.monotonic()+10,self.h))
    def test_reference_after_previous_proof(self):
        p=self.fresh();self.p.write_text("song.mp3")
        self.assertFalse(g.current(p,self.e,time.monotonic()+10,self.h))
        self.assertIn(self.e[0]["source"],self.fresh()["found"])
    def test_new_file_invalidates(self):
        p=self.fresh();(self.h/"JoStage/new.json").write_text("song.mp3")
        self.assertFalse(g.current(p,self.e,time.monotonic()+10,self.h))
    def test_changed_db_invalidates(self):
        p=self.fresh()
        with closing(sqlite3.connect(self.db)) as c, c:c.execute("insert into track_locations values ('/x/song.mp3')")
        self.assertFalse(g.current(p,self.e,time.monotonic()+10,self.h))
    def test_different_candidates_invalidates(self):
        p=self.fresh();self.assertFalse(g.current(p,self.e[::-1],time.monotonic()+10,self.h))
    def test_byte_budget_blocks(self):
        with patch.object(g,"MAX_BYTES",1),self.assertRaises(TimeoutError):self.fresh()
    def test_missing_db_blocks(self):
        self.db.unlink()
        with self.assertRaises(ValueError):self.fresh()
    def test_nonregular_reference_blocks(self):
        (self.h/"JoStage/link.json").symlink_to(self.p)
        with self.assertRaisesRegex(ValueError,"UNSUPPORTED_ENTRY"):self.fresh()
    def test_continuously_changed_during_scan_blocks(self):
        original=g.scanner.match_file
        def change(*args):
            result=original(*args);self.p.write_text(str(time.monotonic_ns()));return result
        with patch.object(g.scanner,"match_file",side_effect=change),self.assertRaisesRegex(ValueError,"SCOPE_CHANGED"):self.fresh()
    def test_one_change_reconciles_and_detects_new_reference(self):
        original=g.scanner.match_file;changed=False
        def change(*args):
            nonlocal changed
            result=original(*args)
            if not changed:
                self.p.write_text("song.mp3");changed=True
            return result
        with patch.object(g.scanner,"match_file",side_effect=change):
            p=self.fresh()
        self.assertIn(self.e[0]["source"],p["found"]);self.assertGreater(p["attempted_files"],p["files"])
    def test_retries_charge_same_budget(self):
        original=g.scanner.match_file
        def change(*args):
            result=original(*args);self.p.write_text("song.mp3");return result
        with patch.object(g.scanner,"match_file",side_effect=change),patch.object(g,"MAX_BYTES",16),self.assertRaises(TimeoutError):self.fresh()
