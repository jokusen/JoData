"""Existing scheduler entry guard. Synthetic paths and ordinary owner locks only."""
from contextlib import redirect_stdout, ExitStack
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
import argparse
import builtins
import fcntl
import json
import os
import runpy
import stat
import tempfile
import unittest
from unittest.mock import patch, Mock
import dauerbetrieb as s

ACTIONS=("tick","wake","status","search","approve-copy","approve-cleanup","approve-batch","approve-batch-recovery")

class MaintenanceEntryTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.reports=self.root/"berichte"
        self.reports.mkdir(mode=0o700)
        self.path=self.reports/"dauerbetrieb.lock"
        self.path.touch(mode=0o600)
        self.patch=patch.object(s,"REPORTS",self.reports)
        self.patch.start()
        self.addCleanup(self.patch.stop)
    def args(self,action,arg="inventory"):
        return SimpleNamespace(action=action,argument=arg,sha256="a"*64)
    def invoke(self,action,arg="inventory"):
        with redirect_stdout(StringIO()) as out:
            code=s.guarded_entry(self.args(action,arg),argparse.ArgumentParser())
        return code,out.getvalue()
    def assert_locked(self):
        with self.path.open("rb") as other:
            with self.assertRaises(BlockingIOError):
                fcntl.flock(other,fcntl.LOCK_EX|fcntl.LOCK_NB)
    def test_all_actions_blocked_before_import_and_lock(self):
        with patch.object(s,"maintenance_reason",return_value="MAINTENANCE_BLOCKED"),patch.object(s,"owner_lock") as lock,patch.object(s,"load_runtime") as load:
            for a in ACTIONS:
                code,out=self.invoke(a)
                self.assertEqual((code,json.loads(out)["advanced"]),(75,0))
            lock.assert_not_called();load.assert_not_called()
    def test_marker_rechecked_under_lock(self):
        with patch.object(s,"maintenance_reason",side_effect=[None,"MAINTENANCE_BLOCKED"]),patch.object(s,"load_runtime") as load:
            self.assertEqual(self.invoke("approve-batch")[0],75)
            load.assert_not_called()
        with s.owner_lock():self.assert_locked()
    def test_unknown_marker_fails_closed(self):
        with patch.object(s,"maintenance_reason",return_value="MAINTENANCE_STATE_UNKNOWN"),patch.object(s,"load_runtime") as load:
            self.assertEqual(self.invoke("tick")[0],75);load.assert_not_called()
    def test_busy_explicit_actions_not_success(self):
        with self.path.open("rb") as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with patch.object(s,"maintenance_reason",return_value=None),patch.object(s,"load_runtime") as load:
                for a in ACTIONS:
                    code,out=self.invoke(a)
                    self.assertEqual(code,0 if a in {"tick","wake"} else 75)
                    self.assertEqual(json.loads(out)["coordination"],"OWNER_LOCK_BUSY")
                load.assert_not_called()
    def test_missing_established_lock_refused(self):
        self.path.unlink();(self.reports/"aufgaben.sqlite3").touch()
        with patch.object(s,"maintenance_reason",return_value=None),patch.object(s,"load_runtime") as load:
            self.assertEqual(self.invoke("tick")[0],75);load.assert_not_called()
        self.assertFalse(self.path.exists())
    def test_bad_lock_mode_link_or_symlink(self):
        for kind in ("mode","hardlink","symlink"):
            with self.subTest(kind=kind):
                if kind=="mode":self.path.chmod(0o644)
                elif kind=="hardlink":os.link(self.path,self.root/"hardlink")
                else:self.path.unlink();self.path.symlink_to(self.root/"missing")
                with patch.object(s,"maintenance_reason",return_value=None),patch.object(s,"load_runtime") as load:
                    self.assertEqual(self.invoke("tick")[0],75);load.assert_not_called()
                if kind=="mode":self.path.chmod(0o600)
                if kind=="hardlink":(self.root/"hardlink").unlink()
    def test_existing_lock_not_truncated(self):
        self.path.write_bytes(b"fixture-lock")
        before=self.path.stat()
        with s.owner_lock():self.assert_locked()
        self.assertEqual(self.path.read_bytes(),b"fixture-lock")
        self.assertEqual(self.path.stat().st_ino,before.st_ino)
    def test_bootstrap_without_queue(self):
        self.path.unlink()
        with s.owner_lock():self.assert_locked()
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode),0o600)
    def test_loaded_and_dispatch_under_same_lock(self):
        def run(args,parser,lock):
            self.assert_locked()
            self.assertEqual(os.fstat(lock.fileno()).st_ino,self.path.stat().st_ino)
            return 0
        with patch.object(s,"maintenance_reason",return_value=None),patch.object(s,"load_runtime",side_effect=self.assert_locked),patch.object(s,"run_locked",side_effect=run):
            for a in ACTIONS:self.assertEqual(self.invoke(a)[0],0)
    def test_all_mutating_paths_hold_lock_through_queue_write(self):
        names=("migration-ausfuehrung","bereinigung-ausfuehrung","dubletten-ausfuehrung")
        dbpath=self.reports/"fixture.sqlite3"
        real_connect=s.connect
        def connect():
            self.assert_locked()
            return real_connect(dbpath)
        def checked(*a,**kw):self.assert_locked()
        def checked_tick(db,dispatch,**kw):
            self.assert_locked();dispatch("fixture",{});return None
        def dispatch(name,progress,cache_lock):
            self.assert_locked();s.check_lock_identity(cache_lock)
            return "DONE",{}
        specs={n:("backups",1,100,0) for n in names}
        with ExitStack() as e:
            for p in (patch.object(s,"maintenance_reason",return_value=None),
                      patch.object(s,"load_runtime",side_effect=self.assert_locked),
                      patch.object(s.autopilot,"private_reports",side_effect=checked),
                      patch.object(s,"connect",side_effect=connect),
                      patch.object(s.tasks,"SPECS",specs),
                      patch.object(s.genehmigte_kopie,"register",side_effect=checked),
                      patch.object(s.dubletten_zyklen,"register",side_effect=checked),
                      patch.object(s.dubletten_zyklen,"register_recovery",side_effect=checked),
                      patch.object(s.workload_guard,"reason",return_value=None),
                      patch.object(s.tasks.project_backup_jobs,"media_ready",return_value=None),
                      patch.object(s,"wake_database",side_effect=lambda *a:(self.assert_locked(),0)[1]),
                      patch.object(s,"tick",side_effect=checked_tick),
                      patch.object(s.tasks,"dispatch",side_effect=dispatch),
                      patch.object(s,"report",side_effect=checked)):
                e.enter_context(p)
            for a in ("approve-copy","approve-cleanup","approve-batch","approve-batch-recovery","wake","tick"):
                self.assertEqual(self.invoke(a)[0],0)
            self.assertEqual(self.invoke("wake","projekt-datenbank/0")[0],0)
    def test_marker_trust_and_absence(self):
        good=SimpleNamespace(st_mode=stat.S_IFDIR|0o755,st_uid=0)
        def result(path,issue):
            if path==s.MAINTENANCE_DIR:
                if issue=="absent":raise FileNotFoundError()
                if issue=="untrusted":return SimpleNamespace(st_mode=stat.S_IFDIR|0o777,st_uid=0)
                if issue=="link":return SimpleNamespace(st_mode=stat.S_IFLNK|0o777,st_uid=0)
            if path==s.MAINTENANCE_DIR/"blocked":
                if issue=="clear":raise FileNotFoundError()
                if issue=="denied":raise PermissionError()
            return good
        for issue,expected in (("absent",None),("clear",None),("untrusted","MAINTENANCE_STATE_UNKNOWN"),("link","MAINTENANCE_STATE_UNKNOWN"),("denied","MAINTENANCE_STATE_UNKNOWN"),("present","MAINTENANCE_BLOCKED")):
            with patch.object(Path,"lstat",autospec=True,side_effect=lambda p:result(p,issue)):
                self.assertEqual(s.maintenance_reason(),expected)
    def test_actual_cli_no_producer_import_when_blocked(self):
        real_lstat=Path.lstat
        actual_import=builtins.__import__
        marker=s.MAINTENANCE_DIR
        def fake_lstat(p):
            if p==marker or p==marker/"blocked":
                return SimpleNamespace(st_mode=stat.S_IFDIR|0o755,st_uid=0)
            return real_lstat(p)
        def importing(name,*args,**kwargs):
            if name in {"autopilot","daueraufgaben","genehmigte_kopie","dubletten_zyklen"}:
                self.fail("producer imported before guard")
            return actual_import(name,*args,**kwargs)
        import sys
        with patch.object(Path,"lstat",fake_lstat),patch("builtins.__import__",side_effect=importing),patch.object(sys,"argv",[s.__file__,"tick"]),redirect_stdout(StringIO()) as out:
            with self.assertRaises(SystemExit) as exc:runpy.run_path(s.__file__,run_name="__main__")
            self.assertEqual(exc.exception.code,75)
            self.assertEqual(json.loads(out.getvalue())["coordination"],"MAINTENANCE_BLOCKED")
