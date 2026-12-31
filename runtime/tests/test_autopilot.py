from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import autopilot


class AutoPilotSafetyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)
        self.root = self.home / "eingang"
        self.root.mkdir()
        self.db = autopilot.database(self.home / "scan.sqlite3")
        self.addCleanup(self.db.close)

    def test_sqlite_file_private(self):
        self.assertEqual(0o600, (self.home/"scan.sqlite3").stat().st_mode & 0o777)

    def test_bounded_resume_and_unmodified_files(self):
        nested = self.root / "sub"
        nested.mkdir()
        for i in range(7):
            (nested / f"file{i}.txt").write_text("daten")
        before = {p.name:p.read_bytes() for p in nested.iterdir()}
        first = autopilot.scan(self.db, [str(self.root)],max_files=2,max_seconds=10)
        self.assertEqual(2,first["new_metadata_entries"])
        self.assertEqual(2,self.db.execute("SELECT COUNT(*) FROM files").fetchone()[0])
        for _ in range(12):
            autopilot.scan(self.db,[str(self.root)],max_files=2,max_seconds=10)
        status = autopilot.status(self.db)
        self.assertEqual("COMPLETE",status["roots"][0]["state"])
        self.assertEqual(7,status["roots"][0]["files"])
        self.assertEqual(before,{p.name:p.read_bytes() for p in nested.iterdir()})

    def _finished_scope(self, hours=8):
        from datetime import datetime, timedelta, timezone
        from time import time
        (self.root/"before.txt").write_text("data")
        autopilot.scan(self.db,[str(self.root)])
        finished=datetime.now(timezone.utc)-timedelta(hours=hours)
        self.db.execute("UPDATE scopes SET finished=?",(finished.isoformat(),))
        self.db.commit()
        os.utime(self.root,(finished.timestamp()-1,finished.timestamp()-1))
        return finished

    def test_changed_small_scope_refreshes_moved_file_without_touching_data(self):
        self._finished_scope()
        old=self.root/"before.txt";new=self.root/"renamed.txt"
        old.rename(new)
        first=autopilot.scan(self.db,[str(self.root)],refresh_changed=True)
        self.assertEqual(first["new_metadata_entries"],1)
        self.assertEqual(self.db.execute("SELECT generation,state FROM scopes").fetchone(),(2,"COMPLETE"))
        self.assertEqual(self.db.execute("SELECT path,generation FROM files").fetchall(),[(str(new),2)])
        self.assertEqual(new.read_text(),"data")
        self.assertFalse(old.exists())
        self.assertEqual(autopilot.scan(self.db,[str(self.root)],refresh_changed=True)["new_metadata_entries"],0)

    def test_early_refresh_only_for_opted_in_scans(self):
        self._finished_scope()
        (self.root/"new.txt").write_text("new")
        self.assertEqual(autopilot.scan(self.db,[str(self.root)])["new_metadata_entries"],0)
        self.assertEqual(self.db.execute("SELECT generation FROM scopes").fetchone()[0],1)

    def test_recent_and_unchanged_scopes_not_restarted(self):
        self._finished_scope(hours=1)
        (self.root/"new.txt").write_text("new")
        self.assertEqual(autopilot.scan(self.db,[str(self.root)],refresh_changed=True)["new_metadata_entries"],0)
        from datetime import datetime,timedelta,timezone
        older=datetime.now(timezone.utc)-timedelta(hours=8)
        self.db.execute("UPDATE scopes SET finished=?",(older.isoformat(),))
        self.db.commit()
        os.utime(self.root,(older.timestamp()-1,older.timestamp()-1))
        self.assertEqual(autopilot.scan(self.db,[str(self.root)],refresh_changed=True)["new_metadata_entries"],0)
        self.assertEqual(self.db.execute("SELECT generation FROM scopes").fetchone()[0],1)

    def test_large_scope_waits_for_normal_rescan(self):
        self._finished_scope()
        (self.root/"new.txt").write_text("new")
        with patch.object(autopilot,"EARLY_REFRESH_MAX_FILES",0):
            self.assertEqual(autopilot.scan(self.db,[str(self.root)],refresh_changed=True)["new_metadata_entries"],0)
        self.assertEqual(self.db.execute("SELECT generation FROM scopes").fetchone()[0],1)

    def test_partial_and_future_timestamp_not_used_for_early_refresh(self):
        from time import time
        self._finished_scope()
        (self.root/"new.txt").write_text("new")
        self.db.execute("UPDATE scopes SET state='PARTIAL',errors=1")
        self.db.commit()
        self.assertEqual(autopilot.scan(self.db,[str(self.root)],refresh_changed=True)["new_metadata_entries"],0)
        self.db.execute("UPDATE scopes SET state='COMPLETE',errors=0")
        self.db.commit()
        os.utime(self.root,(time()+3600,time()+3600))
        self.assertEqual(autopilot.scan(self.db,[str(self.root)],refresh_changed=True)["new_metadata_entries"],0)
        self.assertEqual(self.db.execute("SELECT generation FROM scopes").fetchone()[0],1)

    def test_early_refresh_retains_in_progress_generation(self):
        self._finished_scope()
        for i in range(5):(self.root/f"new{i}.txt").write_text("new")
        autopilot.scan(self.db,[str(self.root)],max_files=1,refresh_changed=True)
        self.assertEqual(self.db.execute("SELECT generation,state FROM scopes").fetchone(),(2,"SCANNING"))
        for _ in range(8):
            autopilot.scan(self.db,[str(self.root)],max_files=1,refresh_changed=True)
        self.assertEqual(self.db.execute("SELECT generation,state FROM scopes").fetchone(),(2,"COMPLETE"))
        self.assertEqual(self.db.execute("SELECT count(*) FROM files").fetchone()[0],6)

    def test_ignores_links_and_crosses_no_symlink(self):
        (self.root/"yes.txt").write_text("safe")
        (self.root/"outside").symlink_to("/etc",target_is_directory=True)
        (self.root/"passwd").symlink_to("/etc/passwd")
        autopilot.scan(self.db,[str(self.root)],max_files=100,max_seconds=10)
        self.assertEqual(["yes.txt"],[Path(x[0]).name for x in
                         self.db.execute("SELECT path FROM files")])

    def test_offline_root_no_error_or_access(self):
        self.assertEqual("OFFLINE", autopilot.ensure_scope(
            self.db,str(self.home/"disconnected")))
        self.assertEqual(0,self.db.execute("SELECT COUNT(*) FROM scopes").fetchone()[0])

    def test_device_change_blocks_scan(self):
        (self.root/"a.txt").write_text("alpha")
        autopilot.scan(self.db,[str(self.root)],max_files=20,max_seconds=10)
        self.db.execute("UPDATE scopes SET device=device+42")
        self.db.commit()
        result = autopilot.scan(self.db,[str(self.root)],max_files=20,max_seconds=10)
        self.assertEqual("DEVICE_CHANGED_STOP",
                         result["warnings"][str(self.root)])

    def test_resume_rejects_symlink_in_parent_and_marks_partial(self):
        folder = self.root / 'nested' / 'child'
        folder.mkdir(parents=True)
        self.assertEqual('SCANNING', autopilot.ensure_scope(self.db, str(self.root)))
        self.db.execute('DELETE FROM dirs')
        self.db.execute('INSERT INTO dirs(root,folder) VALUES (?,?)', (str(self.root), str(folder)))
        self.db.commit()
        outside = self.home / 'different'
        (outside / 'child').mkdir(parents=True)
        (outside / 'child' / 'foreign.txt').write_text('outside')
        folder.parent.rename(self.root / 'old')
        folder.parent.symlink_to(outside, target_is_directory=True)
        result = autopilot.scan(self.db, [str(self.root)])
        self.assertEqual(0, result['new_metadata_entries'])
        self.assertEqual(('PARTIAL', 1), self.db.execute('SELECT state,errors FROM scopes').fetchone())
        self.assertEqual('PARTIAL', autopilot.ensure_scope(self.db,str(self.root)))

    def test_search_uses_literal_casefold_current_generation_and_limit(self):
        for name in ('Straße%_1.txt', 'STRASSE%_2.txt', 'STRASSEaa3.txt'):
            (self.root / name).write_text('test')
        autopilot.scan(self.db,[str(self.root)])
        self.db.execute("UPDATE files SET generation=0 WHERE path LIKE '%1.txt'")
        self.db.commit()
        output = io.StringIO()
        with patch.object(autopilot,'DATABASE',self.home/'scan.sqlite3'), \
             patch.object(autopilot,'private_reports',side_effect=AssertionError('no report writes')), \
             redirect_stdout(output):
            self.assertEqual(0,autopilot.main(['search','--query','straße%_','--limit','1']))
        answer=json.loads(output.getvalue())
        self.assertFalse(answer['more_matches'])
        self.assertEqual(['STRASSE%_2.txt'],[Path(row['path']).name for row in answer['matches']])
        self.assertEqual('COMPLETE', answer['matches'][0]['scope_state'])

    def test_same_name_size_is_candidate_not_proof(self):
        left,right=self.root/"a",self.root/"b"
        left.mkdir();right.mkdir()
        (left/"example.txt").write_text("AB")
        (right/"example.txt").write_text("CD")
        autopilot.scan(self.db,[str(self.root)],max_files=100,max_seconds=10)
        state = autopilot.status(self.db)
        self.assertEqual(1,state["metadata_duplicate_groups_unverified"])
        self.assertFalse(state["deletion_approved"])
        self.assertFalse(state["backup_approved"])

    def test_invalid_ntfs_timestamp_leaves_scope_partial_and_resumes(self):
        from types import SimpleNamespace
        (self.root/'ancient.txt').write_text('file')
        (self.root/'normal.txt').write_text('file')
        real_stat=os.stat
        def historical_stat(path,*args,**kwargs):
            current=real_stat(path,*args,**kwargs)
            if path=='ancient.txt' and 'dir_fd' in kwargs:
                return SimpleNamespace(st_dev=current.st_dev,st_mode=current.st_mode,
                                       st_size=current.st_size,st_mtime_ns=-10**21)
            return current
        with patch.object(autopilot.os,'stat',side_effect=historical_stat):
            autopilot.scan(self.db,[str(self.root)])
        self.assertEqual(('PARTIAL',1),self.db.execute('SELECT state,errors FROM scopes').fetchone())
        self.assertEqual([(str(self.root/'normal.txt'),)],self.db.execute('SELECT path FROM files').fetchall())

    def test_invalid_scan_roots_and_budget_rejected(self):
        with self.assertRaises(ValueError):
            autopilot.valid_root("/")
        with self.assertRaises(ValueError):
            autopilot.valid_root(autopilot._SITE["worker"]["home"])
        with self.assertRaises(ValueError):
            autopilot.scan(self.db,[str(self.root)],max_files=10001)
        with self.assertRaises(ValueError):
            autopilot.scan(self.db,[str(self.root)],max_seconds=91)

    def test_private_offline_status_report(self):
        (self.root/"foo.md").write_text("abc")
        autopilot.scan(self.db,[str(self.root)])
        with patch.object(autopilot,"REPORTS",self.home/"reports"), \
             patch.object(autopilot,"volume_status",return_value=[]):
            result=autopilot.status(self.db)
            autopilot.write_status(result)
            a=self.home/"reports"/"autopilot_status.json"
            b=self.home/"reports"/"autopilot.html"
            self.assertEqual(0o600, a.stat().st_mode & 0o777)
            self.assertEqual(0o600, b.stat().st_mode & 0o777)
            self.assertIn("NO_DELETE", json.loads(a.read_text())["policy"])


if __name__=="__main__":
    unittest.main()
