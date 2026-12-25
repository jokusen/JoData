"""Existing scheduler, synthetic queue and bounded admission only."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import dauerbetrieb as d
import migration_hash as m

class IdleWindowTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.db=d.connect(Path(tmp.name)/"queue.db");self.addCleanup(self.db.close)
        self.now=1000;self.name=d.MIGRATION_WINDOW_JOB
        d.register(self.db,{self.name:("analyse",2,86400,0),
                            "old":("analyse",4,60,-1000)},self.now)
    def row(self,name=None):
        return self.db.execute("select * from jobs where name=?",(name or self.name,)).fetchone()
    def choose(self,window=True):
        return d.claim(self.db,self.now,migration_window=window)["name"]
    def postpone(self,state,reason,elapsed=60):
        with self.db:
            self.db.execute("update jobs set state=?,progress=?,last_finished=?,due=? where name=?",
                            (state,json.dumps({"reason":reason,"cursor":7}),self.now-elapsed,self.now+240,self.name))
    def test_one_preferred_slot_per_three(self):
        for i in range(6):
            # Maintain a competing backlog, so a normal aged claim would
            # never select migration. A naturally due claim is not a bonus.
            with self.db:self.db.execute("update jobs set due=? where name='old'",(self.now-1000,))
            name=self.choose()
            self.assertEqual(name,self.name if i%3==0 else "old")
            d.finish(self.db,self.row(name),"CONTINUE",{},self.now)
            self.now+=1
    def test_safety_priority_zero_always_wins(self):
        d.register(self.db,{"safety":("nvme",0,300,0)},self.now)
        self.assertEqual(self.choose(),"safety")
    def test_disabled_window_preserves_aging(self):
        self.assertEqual(self.choose(False),"old")
    def test_early_reconsider_exact_pressure(self):
        self.postpone("WAIT_RESOURCES","IO_PRESSURE")
        self.assertEqual(self.choose(),self.name)
        self.assertEqual(json.loads(self.row()["progress"])["cursor"],7)
    def test_no_early_reconsider_other_reasons(self):
        for state,reason in (("WAIT_RESOURCES","HEALTH"),("WAIT_RESOURCES","IO_PRESSURE_UNKNOWN"),
                             ("WAIT_RESOURCES","SLICE_TIME"),("WAIT_MEDIA","MEDIA_CHANGED"),
                             ("WAIT_PROOF","IO_PRESSURE"),("WAIT_APPROVAL","IO_PRESSURE"),
                             ("RETRY","IO_PRESSURE"),("DONE","IO_PRESSURE")):
            self.postpone(state,reason)
            self.assertIsNone(d.migration_window_candidate(self.db,self.now))
    def test_wait_at_least_one_minute(self):
        self.postpone("WAIT_RESOURCES","IO_PRESSURE",59)
        self.assertIsNone(d.migration_window_candidate(self.db,self.now))
    def test_disabled_window_no_early_wake(self):
        self.postpone("WAIT_RESOURCES","IO_PRESSURE")
        self.assertEqual(self.choose(False),"old")
    def test_bad_checkpoint_does_not_get_early_wake(self):
        self.postpone("WAIT_RESOURCES","IO_PRESSURE")
        for raw in ('{','[]','null'):
            with self.db:self.db.execute("update jobs set progress=? where name=?",(raw,self.name))
            self.assertIsNone(d.migration_window_candidate(self.db,self.now))
    def test_running_and_wrong_role_not_preferred(self):
        with self.db:self.db.execute("update jobs set state='RUNNING' where name=?",(self.name,))
        self.assertIsNone(d.migration_window_candidate(self.db,self.now))
        with self.db:self.db.execute("update jobs set state='READY',priority=3 where name=?",(self.name,))
        self.assertIsNone(d.migration_window_candidate(self.db,self.now))
    def test_adaptive_budget(self):
        def sample(a,b):return "some avg10=0.1 avg60=0.2 avg300=0.3 total=7\nfull avg10="+str(a)+" avg60="+str(b)+" avg300=0.3 total=7"
        self.assertEqual(m.adaptive_budget(sample(.1,.4)),512*1024**2)
        self.assertEqual(m.adaptive_budget(sample(.4,.8)),256*1024**2)
        for a,b in ((1.5,.4),(2.1,1.3),(-1,0),("nan",0),(0,"inf"),(.1,2)):
            self.assertEqual(m.adaptive_budget(sample(a,b)),128*1024**2)
        for raw in ("","full avg10=0.1","full garbage",None):
            self.assertEqual(m.adaptive_budget(raw),128*1024**2)

    def test_failed_dispatch_cannot_republish_old_timing(self):
        with self.db:
            self.db.execute("UPDATE jobs SET progress=?,due=? WHERE name=?",
                            (json.dumps({"cursor":7,"migration_timing":{"stale":True}}),self.now,self.name))
        def dispatch(name,progress):
            self.assertEqual(name,self.name)
            self.assertNotIn("migration_timing",progress)
            raise OSError("fixture")
        self.assertEqual(d.tick(self.db,dispatch,now=lambda:self.now,migration_window=True),(self.name,"RETRY"))
        got=json.loads(self.row()["progress"])
        self.assertEqual(got["cursor"],7)
        self.assertNotIn("migration_timing",got)

    def productive(self,elapsed=20,**changes):
        self.postpone("WAIT_RESOURCES","IO_PRESSURE",elapsed)
        timing=dict(version=1,budget_bytes=128*1024**2,read_bytes=16*1024**2,
                    committed_bytes=16*1024**2,committed_blocks=1)
        timing.update(changes)
        with self.db:
            self.db.execute("update jobs set progress=?,last_started=? where name=?",
                            (json.dumps({"reason":"IO_PRESSURE","migration_timing":timing}),
                             self.now-elapsed-2,self.name))

    def test_productive_resume_with_intervening_ordinary_claim(self):
        self.productive()
        with self.db:self.db.execute("update jobs set last_started=?,attempts=2 where name='old'",(self.now-1,))
        self.assertEqual(self.choose(),self.name)

    def test_productive_no_competition_does_not_depend_on_parity(self):
        self.productive()
        with self.db:self.db.execute("update jobs set due=?,attempts=1 where name='old'",(self.now+100,))
        self.assertEqual(self.choose(),self.name)

    def test_productive_waits_at_least_one_timer_interval(self):
        self.productive(19)
        self.assertIsNone(d.migration_window_candidate(self.db,self.now,competing=False))

    def test_productive_does_not_displace_consecutive_ordinary_work(self):
        self.productive()
        self.assertEqual(self.choose(),"old")

    def test_productive_safety_claim_does_not_satisfy_fairness(self):
        self.productive()
        d.register(self.db,{"safety":("nvme",0,300,0)},self.now)
        with self.db:self.db.execute("update jobs set last_started=?,attempts=2,due=? where name='safety'",(self.now-1,self.now+100))
        self.assertEqual(self.choose(),"old")

    def test_productive_safety_priority_remains_absolute(self):
        self.productive()
        with self.db:self.db.execute("update jobs set last_started=?,attempts=2 where name='old'",(self.now-1,))
        d.register(self.db,{"safety":("nvme",0,300,0)},self.now)
        self.assertEqual(self.choose(),"safety")

    def test_productive_disabled_window_no_early_resume(self):
        self.productive()
        with self.db:self.db.execute("update jobs set last_started=?,attempts=2 where name='old'",(self.now-1,))
        self.assertEqual(self.choose(False),"old")

    def test_malformed_or_zero_progress_uses_original_wait(self):
        for change in (dict(committed_bytes=0),dict(committed_blocks=True),dict(version=True),
                       dict(read_bytes=0),dict(budget_bytes=123),dict(committed_blocks=33),
                       dict(committed_bytes=32*1024**2,read_bytes=32*1024**2)):
            self.productive(20,**change)
            self.assertIsNone(d.migration_window_candidate(self.db,self.now,competing=False))
        self.productive(60,committed_bytes=0)
        self.assertEqual(d.migration_window_candidate(self.db,self.now)["name"],self.name)

    def test_productive_other_reasons_not_advanced(self):
        self.productive()
        p=json.loads(self.row()["progress"])
        for reason in ("HEALTH","IO_PRESSURE_UNKNOWN","SLICE_TIME","OWNER_LOCK_REQUIRED"):
            p["reason"]=reason
            with self.db:self.db.execute("update jobs set progress=? where name=?",(json.dumps(p),self.name))
            self.assertIsNone(d.migration_window_candidate(self.db,self.now,competing=False))

    def test_productive_odd_claim_count_yields_to_ordinary(self):
        self.productive()
        with self.db:self.db.execute("update jobs set last_started=?,attempts=1 where name='old'",(self.now-1,))
        self.assertEqual(self.choose(),"old")
