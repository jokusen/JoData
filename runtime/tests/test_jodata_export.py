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
