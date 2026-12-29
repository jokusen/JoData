import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import jodata_export as staging


class ExportHousekeepingTests(unittest.TestCase):
    def test_killed_export_preserves_last_complete_csv(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "existing.csv"
            target.write_text("last successful export")
            child = subprocess.run([sys.executable, "-B", "-c", """
import os, signal, sys
import jodata_export
with jodata_export.export_lock(sys.argv[1]) as parent:
    fd = os.open(".", os.O_TMPFILE | os.O_RDWR, 0o600, dir_fd=parent)
    os.write(fd, b"partial")
    os.kill(os.getpid(), signal.SIGKILL)
""", directory], check=False)
            self.assertEqual(child.returncode, -signal.SIGKILL)
            self.assertEqual(target.read_text(), "last successful export")
            self.assertEqual(list(Path(directory).iterdir()), [target])

    def test_only_old_unused_staging_file_is_removed(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory)
            stage = reports / staging.STAGING
            stage.mkdir(mode=0o700)
            now = 2 * staging.MIN_AGE

            def owned(letter, age, header=staging.HEADER):
                file = stage / ("export-" + letter * 32 + ".ready")
                file.write_bytes(header + b"\n")
                os.utime(file, (now - age, now - age))
                return file

            abandoned = owned("a", staging.MIN_AGE)
            too_new = owned("b", 1)
            active = owned("c", staging.MIN_AGE)
            unknown = owned("d", staging.MIN_AGE, b"other content")
            linked = owned("e", staging.MIN_AGE)
            outside = reports / ".schutzstatus_dateien.csv.legacy"
            os.link(linked, outside)
            with patch.object(staging, "unused", side_effect=lambda path: path != active):
                result = staging.cleanup(reports, clock=lambda: now)
            self.assertEqual(result["removed"], 1)
            self.assertFalse(abandoned.exists())
            self.assertTrue(all(file.exists() for file in [too_new, active, unknown, linked, outside]))

    def test_active_export_holds_lock_until_finished(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory)
            (reports / staging.STAGING).mkdir(mode=0o700)
            with staging.export_lock(reports), self.assertRaises(BlockingIOError):
                staging.cleanup(reports)

    def test_paged_sweep_reaches_old_files_behind_new_entries(self):
        with tempfile.TemporaryDirectory() as directory:
            reports=Path(directory);stage=reports/staging.STAGING
            stage.mkdir(mode=0o700);now=2*staging.MIN_AGE
            def owned(i,age):
                p=stage/("export-%032x.ready"%i)
                p.write_bytes(staging.HEADER+b"\n");os.utime(p,(now-age,now-age))
                return p
            newer=[owned(i,1) for i in range(staging.MAX_SCAN)]
            old=owned(staging.MAX_SCAN,staging.MIN_AGE)
            with patch.object(staging,"unused",return_value=True):
                first=staging.cleanup(reports,clock=lambda:now)
                self.assertEqual(first["scanned"],staging.MAX_SCAN)
                self.assertEqual(first["removed"],0)
                self.assertTrue(first["more"])
                second=staging.cleanup(reports,clock=lambda:now,cursor=first["next_cursor"])
            self.assertEqual(second["removed"],1)
            self.assertFalse(second["more"])
            self.assertIsNone(second["next_cursor"])
            self.assertFalse(old.exists())
            self.assertTrue(all(p.exists() for p in newer))

    def test_removal_bound_resumes_without_losing_remaining_files(self):
        with tempfile.TemporaryDirectory() as directory:
            reports=Path(directory);stage=reports/staging.STAGING
            stage.mkdir(mode=0o700);now=2*staging.MIN_AGE
            for i in range(staging.MAX_FILES+1):
                p=stage/("export-%032x.ready"%i)
                p.write_bytes(staging.HEADER+b"\n")
                os.utime(p,(0,0))
            with patch.object(staging,"unused",return_value=True):
                first=staging.cleanup(reports,clock=lambda:now)
                self.assertEqual(first["removed"],staging.MAX_FILES)
                self.assertTrue(first["more"])
                second=staging.cleanup(reports,clock=lambda:now,cursor=first["next_cursor"])
            self.assertEqual(second["removed"],1)
            self.assertFalse(second["more"])
            self.assertEqual(list(stage.iterdir()),[])

    def test_disappearing_entry_does_not_abort_page(self):
        with tempfile.TemporaryDirectory() as directory:
            reports=Path(directory);stage=reports/staging.STAGING
            stage.mkdir(mode=0o700);now=2*staging.MIN_AGE
            paths=[stage/("export-%032x.ready"%i) for i in range(2)]
            for p in paths:
                p.write_bytes(staging.HEADER+b"\n");os.utime(p,(0,0))
            def unused(path):
                if path==paths[0]:
                    path.unlink()
                return True
            with patch.object(staging,"unused",side_effect=unused):
                result=staging.cleanup(reports,clock=lambda:now)
            self.assertEqual(result["removed"],1)
            self.assertEqual(result["scanned"],2)

    def test_directory_bound_and_invalid_cursor_do_not_remove(self):
        with tempfile.TemporaryDirectory() as directory:
            reports=Path(directory);stage=reports/staging.STAGING
            stage.mkdir(mode=0o700)
            files=[stage/("export-%032x.ready"%i) for i in range(3)]
            for p in files:
                p.write_bytes(staging.HEADER+b"\n");os.utime(p,(0,0))
            with patch.object(staging,"MAX_DIRECTORY_ENTRIES",2), patch.object(staging,"unused") as use:
                result=staging.cleanup(reports,clock=lambda:2*staging.MIN_AGE)
                self.assertEqual(result["blocked"],"STAGING_DIRECTORY_LIMIT")
                use.assert_not_called()
            with self.assertRaises(ValueError):
                staging.cleanup(reports,cursor="../outside")
            self.assertTrue(all(p.exists() for p in files))

    def test_existing_scheduler_resumes_page_and_reports_completion(self):
        import daueraufgaben as tasks
        page={"removed":0,"more":True,"next_cursor":"export-"+"a"*32+".ready"}
        end={"removed":1,"more":False,"next_cursor":None}
        with patch.object(staging,"cleanup",side_effect=[page,end,{"blocked":"STAGING_DIRECTORY_LIMIT","more":False}]) as clean:
            self.assertEqual(tasks.dispatch("export-temp-aufraeumen",{}),("CONTINUE",page))
            self.assertEqual(tasks.dispatch("export-temp-aufraeumen",page),("DONE",end))
            self.assertEqual(clean.call_args.kwargs["cursor"],page["next_cursor"])
            self.assertEqual(tasks.dispatch("export-temp-aufraeumen",{})[0],"WAIT_PROOF")
