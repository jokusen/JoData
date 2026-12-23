"""Existing queue capacity polling only; no storage or deletion operations."""
import json, tempfile, unittest
from pathlib import Path
import dauerbetrieb as s

class BackoffTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db=s.connect(Path(self.tmp.name)/"queue.db")
        self.addCleanup(self.db.close)
        self.now=1000
        self.name="projekt-db-archiv/1"
        s.register(self.db,{self.name:("backups",2,86400,0)},self.now)
    def row(self,name=None):
        return self.db.execute("select * from jobs where name=?",(name or self.name,)).fetchone()
    def finish(self,state="WAIT_RESOURCES",progress=None,name=None):
        row=self.row(name)
        s.finish(self.db,row,state,progress if progress is not None else {"reason":s.CAPACITY_WAIT_REASON,"cursor":7},self.now)
        out=self.row(name)
        return out["due"]-self.now,json.loads(out["progress"])
    def test_bounded_repeated_wait_and_cursor(self):
        for delay,streak in ((300,1),(900,2),(1800,3),(3600,4),(3600,4)):
            d,p=self.finish()
            self.assertEqual((d,p["capacity_wait_streak"],p["cursor"]),(delay,streak,7))
            self.now+=d
        self.assertEqual(self.row()["failures"],0)
    def test_reason_change_resets_wait(self):
        self.finish();self.finish()
        d,p=self.finish(progress={"reason":"IO_PRESSURE","capacity_wait_streak":3})
        self.assertEqual(d,300);self.assertNotIn("capacity_wait_streak",p)
        self.assertEqual(self.finish()[0],300)
    def test_done_clears_streak(self):
        self.finish();self.finish()
        d,p=self.finish("DONE",{"capacity_wait_streak":3})
        self.assertEqual(d,86400);self.assertNotIn("capacity_wait_streak",p)
    def test_old_wait_without_counter_and_bad_counter(self):
        with self.db:
            self.db.execute("update jobs set state='WAIT_RESOURCES',progress=? where name=?",(json.dumps({"reason":s.CAPACITY_WAIT_REASON}),self.name))
        self.assertEqual(self.finish()[0],900)
        with self.db:
            self.db.execute("update jobs set progress=? where name=?",(json.dumps({"reason":s.CAPACITY_WAIT_REASON,"capacity_wait_streak":True}),self.name))
        self.assertEqual(self.finish()[0],900)
    def test_other_groups_and_reclaim_job_unchanged(self):
        for name,group in (("medien-foto-pruefung","analyse"),("projekt-transportcache","backups")):
            s.register(self.db,{name:(group,2,60,0)},self.now)
            for _ in range(3):
                d,p=self.finish(name=name)
                self.assertEqual(d,300);self.assertNotIn("capacity_wait_streak",p)
    def test_approval_and_proof_not_woken(self):
        for state,delay in (("WAIT_PROOF",300),("WAIT_APPROVAL",900)):
            d,p=self.finish(state,{"reason":s.CAPACITY_WAIT_REASON,"capacity_wait_streak":3})
            self.assertEqual(d,delay);self.assertNotIn("capacity_wait_streak",p)
    def test_fairness_after_repeat_capacity_wait(self):
        for i in range(20):
            name="projektsicherung/fixture"+str(i)
            s.register(self.db,{name:("backups",2,86400,0)},self.now)
            self.finish(name=name);self.finish(name=name)
        s.register(self.db,{"medien-foto-pruefung":("analyse",5,86400,0)},self.now)
        self.finish(name=self.name);self.finish(name=self.name)
        self.now+=301
        self.assertEqual(s.claim(self.db,self.now)["name"],"medien-foto-pruefung")
