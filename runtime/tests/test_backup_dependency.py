import json
from pathlib import Path
import tempfile
import unittest
import dauerbetrieb as s

class BackupDependencyTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db=s.connect(Path(self.tmp.name)/"queue.sqlite3")
        self.addCleanup(self.db.close)
        self.now=1000000
        self.capture="projekt-datenbank/2"
        self.archive="projekt-db-archiv/2"
        self.control="projekt-kontrollarchiv"
        self.cloud="projekt-cloud/JoData-Kontrollzustand"
        self.names=(self.capture,self.archive,self.control,self.cloud,"projekt-datenbank/1","projekt-db-archiv/1")
        s.register(self.db,{n:("backups",2,600,0) for n in self.names},self.now)
        with self.db:
            self.db.execute("UPDATE jobs SET state='DONE',due=?,last_finished=?,progress='{}'",(self.now+300,self.now-400))
    def row(self,n):
        return dict(self.db.execute("select * from jobs where name=?",(n,)).fetchone())
    def change(self,n,**kw):
        with self.db:
            for k,v in kw.items():
                self.db.execute("update jobs set "+k+"=? where name=?",(v,n))
    def finish(self,n,state="DONE",progress=None):
        s.finish(self.db,self.row(n),state,progress or {},self.now)
    def test_capture_advances_exact_archive(self):
        before=self.row("projekt-db-archiv/1")
        self.finish(self.capture)
        self.assertEqual(self.row(self.archive)["due"],self.now)
        self.assertEqual(self.row("projekt-db-archiv/1"),before)
        self.assertGreater(self.row(self.control)["due"],self.now)
    def test_failed_or_partial_capture_never_advances(self):
        for state in ("CONTINUE","RETRY","WAIT_RESOURCES","WAIT_PROOF","WAIT_APPROVAL"):
            self.finish(self.capture,state)
            self.assertGreater(self.row(self.archive)["due"],self.now)
    def test_archive_wait_states_not_overridden(self):
        for state in ("RUNNING","CONTINUE","RETRY","WAIT_APPROVAL","WAIT_RESOURCES","WAIT_MEDIA"):
            self.change(self.archive,state=state,progress='{"cursor":5}')
            before=self.row(self.archive)
            self.finish(self.capture)
            self.assertEqual(self.row(self.archive),before)
    def test_new_export_unblocks_proof_wait(self):
        self.change(self.archive,state="WAIT_PROOF")
        self.finish(self.capture)
        self.assertEqual(self.row(self.archive)["due"],self.now)
        self.assertEqual(self.row(self.archive)["state"],"WAIT_PROOF")
    def test_verified_archive_advances_control_only(self):
        self.finish(self.archive,progress={"restore_verified":True})
        self.assertEqual(self.row(self.control)["due"],self.now)
        self.assertGreater(self.row(self.cloud)["due"],self.now)
    def test_unverified_archive_does_not_advance(self):
        self.finish(self.archive,progress={"restore_verified":1})
        self.assertGreater(self.row(self.control)["due"],self.now)
    def control_result(self,missing):
        return dict(missing=missing,restore_verified=4,coverage="PARTIAL" if missing else "VERIFIED_ARTIFACTS_COMPLETE",manifest="manifests/control.json")
    def test_recovered_coverage_advances_completed_cloud(self):
        self.change(self.control,progress=json.dumps({"missing":["compressed-database-2-stale","compressed-database-1-stale"]}))
        self.finish(self.control,progress=self.control_result(["compressed-database-1-stale"]))
        self.assertEqual(self.row(self.cloud)["due"],self.now)
    def test_still_missing_or_unproven_control_never_advances(self):
        self.change(self.control,progress=json.dumps({"missing":["compressed-database-2-stale"]}))
        self.finish(self.control,progress=self.control_result(["compressed-database-2"]))
        self.assertGreater(self.row(self.cloud)["due"],self.now)
        self.finish(self.control,progress={"missing":[]})
        self.assertGreater(self.row(self.cloud)["due"],self.now)
    def test_cloud_checkpoint_preserved(self):
        for state in ("RUNNING","CONTINUE","RETRY","WAIT_APPROVAL","WAIT_PROOF","WAIT_RESOURCES"):
            self.change(self.cloud,state=state,progress='{"generation":"pinned","part":4}')
            self.change(self.control,progress=json.dumps({"missing":["compressed-database-2-stale"]}))
            before=self.row(self.cloud)
            self.finish(self.control,progress=self.control_result([]))
            self.assertEqual(self.row(self.cloud),before)
    def test_scoped_wake_and_idempotence(self):
        before={n:self.row(n) for n in self.names if n!=self.capture}
        self.assertEqual(s.wake_database(self.db,self.capture,self.now),1)
        self.assertEqual(s.wake_database(self.db,self.capture,self.now),0)
        self.assertEqual(before,{n:self.row(n) for n in before})
        self.assertEqual(self.row(self.capture)["due"],self.now)
    def test_wake_not_eligible_or_active(self):
        self.change(self.capture,last_finished=self.now-10)
        self.assertEqual(s.wake_database(self.db,self.capture,self.now),0)
        self.change(self.capture,last_finished=self.now-400,state="CONTINUE",progress='{"cursor":3}')
        before=self.row(self.capture)
        self.assertEqual(s.wake_database(self.db,self.capture,self.now),0)
        self.assertEqual(self.row(self.capture),before)
        with self.assertRaises(ValueError):s.wake_database(self.db,self.cloud,self.now)
    def test_priority_zero_remains_first(self):
        s.register(self.db,{"fixture-priority":("nvme",0,300,0)},self.now)
        s.wake_database(self.db,self.capture,self.now)
        self.assertEqual(s.claim(self.db,self.now)["name"],"fixture-priority")
