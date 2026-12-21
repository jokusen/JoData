"""CLI backup jobs remain bound to their original four metadata scopes."""
import contextlib
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import autopilot
import backup_readiness
import backup_verify


class BackupScopeBindingTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.reports = Path(tmp.name)
        self.reports.chmod(0o700)
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript("""
            CREATE TABLE scopes(root TEXT PRIMARY KEY, device INTEGER,
                generation INTEGER, state TEXT);
            CREATE TABLE files(path TEXT PRIMARY KEY, root TEXT,
                generation INTEGER, size INTEGER, mtime_ns INTEGER, category TEXT);
        """)
        allowed = autopilot.DEFAULT_ROOTS[0]
        for root, state in ((allowed, "COMPLETE"),
                            ("/synthetic-new-media-scope", "RUNNING")):
            self.db.execute("INSERT INTO scopes VALUES (?, 1, 1, ?)", (root,state))
            self.db.execute("INSERT INTO files VALUES (?, ?, 1, 10, 0, 'Dokumente')",
                            (root + "/contract.py",root))
        self.db.commit()

    def test_readiness_cli_does_not_count_new_unrelated_media_scopes(self):
        with patch.object(backup_readiness,"REPORTS",self.reports), \
             patch.object(backup_readiness.sqlite3,"connect",return_value=self.db), \
             patch.object(backup_readiness.bv,"verify_media",return_value={}), \
             patch.object(backup_readiness,"project_inventory",return_value=[]), \
             patch.object(backup_readiness.write,"__defaults__",(self.reports,)), \
             patch("sys.argv",["backup_readiness.py"]), \
             contextlib.redirect_stdout(io.StringIO()):
            backup_readiness.main()
        report = json.loads((self.reports/"backup_bereitschaft.json").read_text())
        self.assertEqual(1,report["priority_worklist"]["total_p0_entries"])
        self.assertEqual([autopilot.DEFAULT_ROOTS[0]],
                         [r["root"] for r in report["scope_status"]["scopes"]])
        self.assertFalse(report["new_backup_approved"])

    def test_verify_cli_counts_only_original_metadata_scopes(self):
        with patch.object(backup_verify,"REPORTS",self.reports), \
             patch.object(backup_verify,"LOCK",self.reports/"lock"), \
             patch.object(backup_verify.sqlite3,"connect",return_value=self.db), \
             patch.object(backup_verify,"verify_media",return_value={}), \
             patch.object(backup_verify.write_report,"__defaults__",(self.reports,)), \
             contextlib.redirect_stdout(io.StringIO()):
            backup_verify.main(["--current","0","--archive","0","--seconds","1"])
        report = json.loads((self.reports/"schutzkopien_stichprobe.json").read_text())
        self.assertEqual(1,report["current_p0_scope"]["total"])
        self.assertFalse(report["backup_approved"])
        self.assertFalse(report["deletion_approved"])


if __name__ == "__main__":
    unittest.main()
