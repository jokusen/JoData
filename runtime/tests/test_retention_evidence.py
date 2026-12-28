import sqlite3
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import retention_evidence as evidence
import retention_catalog as catalog


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime.now(timezone.utc)
        self.stat = SimpleNamespace(st_dev=1, st_ino=2, st_size=100,
                                    st_mtime_ns=3, st_ctime_ns=4,
                                    st_nlink=1, st_blocks=1)
        self.kw = dict(path="/source/track.flac",root="/source",generation=7,
                       role="NVMe_OS",digest="a"*64,expected=(1,2,100,3,4),
                       allocated=512,links=1,checked=self.now.isoformat(),
                       category="Musik",observed=self.stat,now=self.now)
        self.row = dict(path=self.kw["path"],role="NVMe_OS",
                        standalone_link=True,allocated_bytes=512)
        self.live = {"NVMe_OS": (Path("/source"),"uuid",1)}

    def test_exact_hash_observation(self):
        o = evidence.observe(**self.kw)
        self.assertTrue(evidence.matches(o,self.row,"a"*64,100,self.live,now=self.now))
        self.assertFalse(evidence.matches(o,self.row,"b"*64,100,self.live,now=self.now))
        self.assertFalse(evidence.matches(o,self.row,"a"*64,101,self.live,now=self.now))
        self.assertFalse(evidence.matches(o,self.row,"a"*64,100,
                                          {"NVMe_OS":(Path("/source"),"uuid",9)},now=self.now))

    def test_drift_rejects_reuse(self):
        for changed in (dict(st_ino=8),dict(st_ctime_ns=9),dict(st_nlink=2),dict(st_blocks=2)):
            with self.subTest(changed=changed):
                self.assertIsNone(evidence.observe(**(self.kw | {
                    "observed":SimpleNamespace(**(vars(self.stat)|changed))})))

    def test_invalid_stale_future_or_naive_timestamp(self):
        for value in ("bad", None,(self.now-timedelta(days=30)).isoformat(),
                      (self.now+timedelta(seconds=1)).isoformat(),
                      self.now.replace(tzinfo=None).isoformat()):
            self.assertIsNone(evidence.observe(**(self.kw | {"checked":value})))

    def test_history_is_exact_source_only_not_current_restore(self):
        o=evidence.observe(**self.kw)
        with sqlite3.connect(":memory:") as db:
            db.execute("""CREATE TABLE nvme_copy_checks(path TEXT PRIMARY KEY,root TEXT,
                scan_generation INTEGER,device INTEGER,inode INTEGER,size INTEGER,
                mtime_ns INTEGER,ctime_ns INTEGER,source_sha256 TEXT,checked_utc TEXT,
                status TEXT,restore_status TEXT,deletion_approved INTEGER)""")
            db.execute("INSERT INTO nvme_copy_checks VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (o.path,o.root,o.generation,*o.fingerprint,o.digest,self.now.isoformat(),
                 evidence.HISTORY_GOOD,evidence.HISTORY_RESTORED,0))
            read=evidence.history_reader(db)
            self.assertEqual(read(o),"EXACT_SOURCE_HISTORICAL_RESTORE_NOT_CURRENT_KEEPER_PROOF")
            self.assertEqual(read(replace(o,generation=8)),"HISTORY_STALE_OR_DIFFERENT_SOURCE")
            db.execute("UPDATE nvme_copy_checks SET status=?,restore_status=?",
                       (evidence.HISTORY_NO_MATCH,"NOT_ATTEMPTED_NO_MATCH"))
            self.assertEqual(read(o),"EXACT_SOURCE_NO_MATCH_IN_SELECTED_MANIFESTS")
            db.execute("UPDATE nvme_copy_checks SET deletion_approved=1")
            self.assertEqual(read(o),"HISTORY_STALE_OR_DIFFERENT_SOURCE")

    def test_absent_history(self):
        with sqlite3.connect(":memory:") as db:
            self.assertEqual(evidence.history_reader(db)(evidence.observe(**self.kw)),
                             "NO_APPLICABLE_HISTORY")

    def test_p0_positive_hold_and_never_promote_history(self):
        path="/source/vertrag.pdf"
        o=evidence.observe(**(self.kw|{"path":path,"category":"PDF"}))
        self.assertEqual(o.protection_priority,"P0")
        a=self.row|{"path":path}
        b=self.row|{"path":"/backup/vertrag.pdf","role":"WD1003"}
        group={"files":[a,b],"sha256":"a"*64,"logical_bytes_each":100}
        result=catalog.review_page([group],self.live|{"WD1003":(Path("/backup"),"u2",2)},
                  source_roles=("NVMe_OS",),keeper_roles=("WD1003",),
                  observations={path:o},history_lookup=lambda o:
                  "EXACT_SOURCE_HISTORICAL_RESTORE_NOT_CURRENT_KEEPER_PROOF")
        self.assertEqual(result["rows"][0]["decision"],"KEEP")
        self.assertEqual(result["summary"]["p0_protection_holds"],1)
        self.assertEqual(result["summary"]["verified_review_bytes"],0)
        self.assertIn("REMAINING_RECOVERY_PROOF",result["rows"][0]["missing_proofs"])
        self.assertFalse(result["authorizes_deletion"])
