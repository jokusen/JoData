"""JoData read-only backup preparedness tests; synthetic data only."""
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import autopilot
import backup_readiness as b


class ReadinessTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.base=Path(t.name)
        self.home=self.base/"musikhomedir"
        self.home.mkdir()
        self.photos=self.home/"Privat"
        self.photos.mkdir()
        self.reports=self.home/"reports"
        self.reports.mkdir(mode=0o700)
        self.db=autopilot.database(self.home/"inventory.sqlite3")
        self.addCleanup(self.db.close)

    def indexed(self,name,contents=b"x"):
        file=self.photos/name
        file.write_bytes(contents)
        autopilot.scan(self.db,[str(self.photos)],max_files=40,max_seconds=5)
        return file

    def test_readiness_never_authorizes_raw_free_space(self):
        fake={"Toshiba_SATA":{
            "root":str(self.base),"uuid":"correct-simulated",
            "device":self.base.stat().st_dev,"read_only":False}}
        row=b.assess_target("Toshiba_SATA",fake)
        self.assertGreater(row["raw_available_bytes"],0)
        self.assertFalse(row["new_backup_target_approved"])
        self.assertEqual(0,row["approved_write_bytes"])
        self.assertFalse(row["write_probe_performed"])
        self.assertFalse(row["health_checked_now"])

    def test_usb_and_recovery_are_never_write_targets(self):
        fake={"WD20EARX_USB":{"root":str(self.base),"uuid":"simulated",
                              "device":9,"read_only":False},
              "WD1003":{"root":str(self.base),"uuid":"simulated2",
                        "device":10,"read_only":False}}
        for role in fake:
            row=b.assess_target(role,fake)
            self.assertEqual(0,row["approved_write_bytes"])
            self.assertFalse(row["new_backup_target_approved"])

    def test_careful_p0_groups_and_heuristic_labels(self):
        (self.photos/"JoStage_Show.qxw").write_bytes(b"show")
        (self.photos/"notes.db").write_bytes(b"database")
        (self.photos/"script.py").write_text("print('synthetic')")
        (self.photos/"rechnung.pdf").write_bytes(b"receipt")
        (self.photos/"old.deb").write_bytes(b"replacable")
        autopilot.scan(self.db,[str(self.photos)],max_files=40,max_seconds=5)
        work=b.protect_worklist(self.db)
        self.assertGreaterEqual(work["total_p0_entries"],4)
        self.assertTrue(all(not p["copy_approved"] and not p["delete_approved"]
                            for p in work["priority_examples_only"]))
        self.assertIn("projektdatenbanken_und_shows",work["families"])

    def test_project_metadata_only_skips_symlinks_and_deps(self):
        root=self.home/"JoStage"
        root.mkdir()
        (root/"live.py").write_text("x")
        cache=root/"node_modules"
        cache.mkdir()
        (cache/"ignored.py").write_bytes(b"ignore")
        (root/"external").symlink_to(self.base,target_is_directory=True)
        x=b.project_inventory(home=self.home,source_dev=self.home.stat().st_dev,
                              max_files=50,seconds_per_root=2)
        selected=next(y for y in x if y["project"]=="JoStage")
        self.assertEqual(1,selected["file_count_in_bounded_probe"])
        self.assertEqual(1,selected["critical_type_count_in_probe"])
        self.assertFalse(selected["backup_verified"])
        self.assertFalse(selected["incomplete"])

    def test_project_walk_bound_and_unknown_root(self):
        root=self.home/"JoStage"
        root.mkdir()
        for j in range(12): (root/f"file{j}.py").write_bytes(b"a")
        out=b.project_inventory(home=self.home,source_dev=root.stat().st_dev,
                                max_files=3,seconds_per_root=2)
        entry=next(y for y in out if y["project"]=="JoStage")
        self.assertEqual(3,entry["file_count_in_bounded_probe"])
        self.assertTrue(entry["incomplete"])
        with self.assertRaises(ValueError):
            b.project_inventory(home=self.home,max_files=30001)

    def test_real_report_is_safe_and_only_private(self):
        self.indexed("Show.qxw")
        r=b.build(self.db,home=self.home,media={})
        self.assertEqual(0,r["new_files_copied"])
        self.assertFalse(r["new_backup_approved"])
        self.assertFalse(r["deletion_approved"])
        self.assertFalse(r["format_approved"])
        self.assertEqual(0,r["target_preconditions"]["approved_total_new_backup_bytes"])
        b.write(r,reports=self.reports)
        for name in ("backup_bereitschaft.json","backup_bereitschaft.html"):
            p=self.reports/name
            self.assertTrue(p.exists())
            self.assertEqual(0o600,p.stat().st_mode & 0o777)
        self.assertIn("Noch keine neuen Sicherungskopien",
                      (self.reports/"backup_bereitschaft.html").read_text())

    def test_bad_file_and_offline_media_not_assumed_safe(self):
        self.indexed("dummy.txt")
        r=b.build(self.db,home=self.home,media={})
        self.assertEqual(0,sum(x["new_backup_target_approved"]
                               for x in r["target_readiness"]))
        self.assertFalse(r["scope_status"]["existing_four_scopes_complete"])

if __name__=="__main__":
    unittest.main()
