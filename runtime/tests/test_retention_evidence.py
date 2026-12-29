import sqlite3
import json
import tempfile
import time
from unittest.mock import patch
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

    def test_mixxx_positive_hold_and_no_negative_release(self):
        o=evidence.observe(**self.kw)
        b=self.row|{"path":"/backup/track.flac","role":"WD1003"}
        group={"files":[self.row,b],"sha256":"a"*64,"logical_bytes_each":100}
        live=self.live|{"WD1003":(Path("/backup"),"u2",2)}
        def run(hits):
            return catalog.review_page([group],live,source_roles=("NVMe_OS",),
                keeper_roles=("WD1003",),observations={o.path:o},
                reference_probe=lambda paths: ("BOUNDED_MIXXX_CHECK_ONLY",hits))
        hit=run({o.path})
        self.assertEqual(hit["rows"][0]["decision"],"KEEP")
        self.assertEqual(hit["summary"]["mixxx_reference_holds"],1)
        self.assertEqual(run(set())["rows"][0]["decision"],"NEEDS_PROOF")
        self.assertEqual(hit["summary"]["approved_reclaim_bytes"],0)

    def test_mixxx_probe_uses_existing_readonly_scanner(self):
        with tempfile.TemporaryDirectory() as tmp:
            home=Path(tmp);(home/".mixxx").mkdir()
            with sqlite3.connect(home/".mixxx/mixxxdb.sqlite") as db:
                db.execute("CREATE TABLE track_locations(location TEXT)")
                db.execute("INSERT INTO track_locations VALUES(?)",(self.kw["path"],))
            paths=(self.kw["path"],"/other/absent.flac")
            state,hits=evidence.mixxx_hints(paths,home=home,ready=lambda:None,
                                             deadline=time.monotonic()+3)
            self.assertEqual(state,"BOUNDED_MIXXX_CHECK_ONLY")
            self.assertEqual(hits,{paths[0]})
            state,hits=evidence.mixxx_hints(paths,home=home,ready=lambda:"IO",
                                             deadline=time.monotonic()+3)
            self.assertEqual((state,hits),("DEFERRED_RESOURCES",set()))

    def test_restore_report_requires_exact_copy_binding(self):
        o=replace(evidence.observe(**self.kw),role="WD1003")
        live={"WD1003":(Path("/source"),"uuid",1)}
        proof={"path":o.path,"uuid":"uuid","sha256":o.digest,
               "fingerprint":list(o.fingerprint),"verified_utc":self.now.isoformat(),
               "status":evidence.HISTORY_RESTORED}
        row={"restore_by_copy":{"WD1003":evidence.HISTORY_RESTORED}}
        report={"policy":"THREE_MEDIA_VERIFIED_BEFORE_ANONYMOUS_RESTORE_NO_RELEASE",
                "backup_approved":False,"delete_approved":False,"migration_approved":False,
                "current_restore_entries":[row]}
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"bestands_restore.json"
            def save():
                p.write_text(json.dumps(report));p.chmod(0o600)
            save()
            self.assertFalse(evidence.restore_reader(Path(tmp))(o,live))
            row["copy_restore_evidence"]={"WD1003":proof}
            save()
            read=evidence.restore_reader(Path(tmp))
            self.assertTrue(read(o,live))
            self.assertFalse(read(replace(o,digest="b"*64),live))
            self.assertFalse(read(replace(o,fingerprint=(1,3,100,3,4)),live))
            self.assertFalse(read(o,{"WD1003":(Path("/source"),"other",1)}))
            proof["verified_utc"]=(self.now-timedelta(days=31)).isoformat()
            save()
            self.assertFalse(evidence.restore_reader(Path(tmp))(o,live))
            p.chmod(0o644)
            self.assertFalse(evidence.restore_reader(Path(tmp))(o,live))
