import tempfile
import unittest
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import tiering

class TieringTests(unittest.TestCase):
    def test_read_only_metadata_and_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d)
            (folder/"data.txt").write_text("correct",encoding="utf8")
            (folder/"skip").symlink_to("/etc/passwd")
            before=(folder/"data.txt").read_bytes()
            r=tiering.walk_stats(folder)
            self.assertEqual(1,r["files"])
            self.assertEqual(7,r["logical_bytes"])
            self.assertEqual(before,(folder/"data.txt").read_bytes())

    def test_active_project_held_on_ssd(self):
        tier,explanation=tiering.advice("SSD_GESCHUETZT",0,True)
        self.assertEqual("SSD behalten",tier)

    def test_backup_not_automatically_moved(self):
        tier,reason=tiering.advice("HDD_KANDIDAT",0,True)
        self.assertIn("nicht freigegeben",tier)

    def test_real_user_event_count_only(self):
        with tempfile.TemporaryDirectory() as d:
            home=Path(d)/"musik_1"
            home.mkdir()
            target=home/"a.txt";target.write_text("hi")
            old=(tiering.BASE,tiering.REPORT,tiering.EVENT_DB)
            tiering.BASE=home
            tiering.REPORT=home/"bericht"
            tiering.EVENT_DB=tiering.REPORT/"access.sqlite3"
            try:
                tiering.record_user_open(target)
                self.assertEqual(1,tiering.confirmed_uses(home))
                self.assertEqual(0o600,tiering.EVENT_DB.stat().st_mode & 0o777)
                self.assertEqual(0,tiering.confirmed_uses(home/"unknown"))
            finally:
                tiering.BASE,tiering.REPORT,tiering.EVENT_DB=old

    def test_many_opens_do_not_promote_whole_archive(self):
        tier,reason=tiering.advice("HDD_KANDIDAT",9,True)
        self.assertIn("Archiv HDD",tier)
        self.assertIn("einzelne",tier)

    def test_external_file_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            old=tiering.BASE
            tiering.BASE=Path(d)/"allowed";tiering.BASE.mkdir()
            outside=Path(d)/"outside.txt";outside.write_text("private")
            try:
                with self.assertRaises(ValueError):
                    tiering.record_user_open(outside)
            finally:
                tiering.BASE=old
