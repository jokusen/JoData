import tempfile,unittest,time,sqlite3
from pathlib import Path
from contextlib import closing
from unittest.mock import patch
import reference_fixture as g
class GateTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup)
        self.h=Path(self.t.name);(self.h/"refs").mkdir();(self.h/"music-index").mkdir()
        self.db=self.h/"music-index/tracks.sqlite"
        with closing(sqlite3.connect(self.db)) as c, c:
            c.execute("create table track_locations(location text)")
            c.execute("insert into track_locations values ('/library/mix.mp3')")
        self.p=self.h/"refs/ref.json";self.p.write_text("nothing")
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
        p=self.fresh();(self.h/"refs/new.json").write_text("song.mp3")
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
        (self.h/"refs/link.json").symlink_to(self.p)
        with self.assertRaisesRegex(ValueError,"UNSUPPORTED_ENTRY"):self.fresh()
    def test_continuously_changed_during_scan_blocks(self):
        original=g.match_file
        def change(*args):
            result=original(*args);self.p.write_text(str(time.monotonic_ns()));return result
        with patch.object(g,"match_file",side_effect=change),self.assertRaisesRegex(ValueError,"SCOPE_CHANGED"):self.fresh()
    def test_one_change_reconciles_and_detects_new_reference(self):
        original=g.match_file;changed=False
        def change(*args):
            nonlocal changed
            result=original(*args)
            if not changed:
                self.p.write_text("song.mp3");changed=True
            return result
        with patch.object(g,"match_file",side_effect=change):
            p=self.fresh()
        self.assertIn(self.e[0]["source"],p["found"]);self.assertGreater(p["attempted_files"],p["files"])
    def test_retries_charge_same_budget(self):
        original=g.match_file
        def change(*args):
            result=original(*args);self.p.write_text("song.mp3");return result
        with patch.object(g,"match_file",side_effect=change),patch.object(g,"MAX_BYTES",16),self.assertRaises(TimeoutError):self.fresh()

    def test_final_inventory_is_next_input(self):
        original=g.inventory;calls=0
        def change(home,deadline):
            nonlocal calls
            calls+=1
            if calls==2:self.p.write_text("song.mp3")
            return original(home,deadline)
        with patch.object(g,"inventory",side_effect=change):
            proof=self.fresh()
        self.assertEqual(calls,3)
        self.assertIn(self.e[0]["source"],proof["found"])
        self.assertEqual(proof["attempted_files"],2)

    def test_removed_reference_loses_old_proof(self):
        original=g.inventory;calls=0
        self.p.write_text("song.mp3")
        def change(home,deadline):
            nonlocal calls
            calls+=1
            if calls==2:self.p.unlink()
            return original(home,deadline)
        with patch.object(g,"inventory",side_effect=change):
            proof=self.fresh()
        self.assertEqual(calls,3)
        self.assertNotIn(self.e[0]["source"],proof["found"])
        self.assertEqual(proof["files"],0)

    def test_new_entry_in_reconcile_is_scanned(self):
        original=g.inventory;calls=0
        def change(home,deadline):
            nonlocal calls
            calls+=1
            if calls==2:(self.h/"refs/new.json").write_text("song.mp3")
            return original(home,deadline)
        with patch.object(g,"inventory",side_effect=change):
            proof=self.fresh()
        self.assertEqual(calls,3)
        self.assertEqual(proof["files"],2)
        self.assertIn(self.e[0]["source"],proof["found"])

    def test_db_change_during_final_inventory_rechecks_db(self):
        original=g.inventory;calls=0
        def change(home,deadline):
            nonlocal calls
            calls+=1
            if calls==2:
                with closing(sqlite3.connect(self.db)) as c,c:
                    c.execute("insert into track_locations values ('/x/song.mp3')")
            return original(home,deadline)
        with patch.object(g,"inventory",side_effect=change):
            proof=self.fresh()
        self.assertEqual(calls,3)
        self.assertIn(self.e[0]["source"],proof["found"])
        self.assertEqual(proof["attempted_files"],1)

    def test_reconciled_unsupported_entry_blocks(self):
        original=g.inventory;calls=0
        def change(home,deadline):
            nonlocal calls
            calls+=1
            if calls==2:(self.h/"refs/link.json").symlink_to(self.p)
            return original(home,deadline)
        with patch.object(g,"inventory",side_effect=change),self.assertRaisesRegex(ValueError,"UNSUPPORTED_ENTRY"):
            self.fresh()

    def test_duplicate_identity_in_inventory_blocks(self):
        original=g.inventory
        def duplicated(home,deadline):
            result=original(home,deadline)
            result["files"]*=2
            return result
        with patch.object(g,"inventory",side_effect=duplicated),self.assertRaisesRegex(ValueError,"DUPLICATE_ENTRY"):
            self.fresh()

    def test_inventory_path_order_suffix_and_link_policy(self):
        nested=self.h/"refs/nested";nested.mkdir()
        (nested/"B.JSON").write_text("a")
        (nested/"a.json").write_text("b")
        (nested/".json").write_text("ignored")
        (nested/"other.txt").write_text("ignored")
        (self.h/"refs/.git").mkdir()
        (self.h/"refs/.git/ignored.json").write_text("ignored")
        (self.h/"refs/alias").symlink_to(nested,target_is_directory=True)
        (nested/"link.json").symlink_to(self.p)
        inv=g.inventory(self.h,time.monotonic()+10)
        expected=[self.p,nested/"B.JSON",nested/"a.json"]
        from jodata.reference_checks import fp
        self.assertEqual(inv["files"],[[str(p),fp(p.lstat())] for p in expected])
        self.assertEqual(inv["skipped"],1)
