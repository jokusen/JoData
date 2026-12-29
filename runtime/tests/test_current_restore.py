"""JoData v1.1 backup restore eligibility and fail-closed gates."""
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import current_restore as r
import triple_live as t


class CurrentRestoreTests(unittest.TestCase):
    def setUp(self):
        box=tempfile.TemporaryDirectory()
        self.addCleanup(box.cleanup)
        self.base=Path(box.name)
        self.reports=self.base/"private"
        self.reports.mkdir(mode=0o700)
        self.db=sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.path=str(self.base/"source.txt")
        self.media={
            role:{"root":str(self.base),"uuid":role,"device":i+100,
                  "read_only":role=="SanDisk_RO"}
            for i,role in enumerate(("NVMe_OS","SanDisk_RO","WD1003"))}
        self.candidate={
            "size":256,"sha256":"a"*64,
            "paths":{"NVMe_OS":self.path,
                     "SanDisk_RO":str(self.base/"sandisk.txt"),
                     "WD1003":str(self.base/"wd.txt")}
        }
        self.good={
            "counts":{t.GOOD:1},"bytes_read_upper_bound":768,
            "results":[{"source":self.path,"size_bytes":256,
                        "status":t.GOOD,"sha256":"a"*64}]}

    def run_case(self,*,triplet=None,candidates=None,backup=None):
        return self._run(
            triplet if triplet is not None else self.good,
            candidates if candidates is not None else [self.candidate],
            backup if backup is not None else {
                "status":r.SUCCESS,"bytes":256})

    def _run(self,triplet,candidates,backup):
        with patch.object(r.triple,"audit",return_value=triplet),\
             patch.object(r.triple,"historical_candidates",return_value=(candidates,"TEST")) ,\
             patch.object(r.bv,"temp_restore_from_toshiba",
                          return_value=backup) as probe:
            out=r.audit(db=self.db,reports=self.reports,media=self.media,
                        max_files=1,budget=4*1024*1024,seconds=10)
            return out,probe.call_count

    def test_success_requires_both_copy_restores(self):
        out,called=self.run_case()
        self.assertEqual(2,called)
        self.assertEqual(1,out["counts"]["BOTH_EXISTING_COPIES_TEMP_RESTORED_AND_REHASHED"])
        self.assertFalse(out["backup_approved"])
        self.assertFalse(out["delete_approved"])

    def test_exact_restore_observation_is_bound_to_same_probe(self):
        role="WD1003";fp={"device":102,"inode":3,"size":256,"mtime_ns":4,"ctime_ns":5}
        self.good["results"][0]["copy_fingerprints"]={role:fp}
        self.good["results"][0]["media_uuids"]={role:role}
        proof={"status":r.SUCCESS,"bytes":256,"copy_path":self.candidate["paths"][role],
               "copy_uuid":role,"copy_sha256":self.candidate["sha256"],
               "copy_fingerprint":list(fp.values()),"at":"2026-01-01T00:00:00+00:00",
               "restored_persistently":False,"source_unchanged":True}
        out,_=self.run_case(backup=proof)
        bound=out["current_restore_entries"][0]["copy_restore_evidence"]
        self.assertEqual(set(bound),{role})
        self.assertEqual(bound[role]["fingerprint"],list(fp.values()))
        out,_=self.run_case(backup=proof|{"copy_fingerprint":[102,9,256,4,5]})
        self.assertEqual(out["current_restore_entries"][0]["copy_restore_evidence"],{})

    def test_source_no_fresh_three_media_hash_skips(self):
        bad={"counts":{},"bytes_read_upper_bound":0,
             "results":[{"source":self.path,"size_bytes":256,
                         "status":"NOT_VERIFIED"}]}
        out,called=self.run_case(triplet=bad)
        self.assertEqual(0,called)
        self.assertEqual(0,out["counts"].get(
            "BOTH_EXISTING_COPIES_TEMP_RESTORED_AND_REHASHED",0))

    def test_unrecognized_manifest_no_copy(self):
        out,called=self.run_case(candidates=[])
        self.assertEqual(0,called)
        self.assertEqual("NOT_ATTEMPTED_MANIFEST_MISMATCH",
                         out["current_restore_entries"][0]["status"])

    def test_one_copy_unsupported_reports_not_all_restored(self):
        out,called=self.run_case(backup={"status":"RESTORE_NOT_ELIGIBLE","bytes":0})
        self.assertEqual(2,called)
        self.assertEqual("NOT_ALL_EXISTING_COPIES_RESTORED",
                         out["current_restore_entries"][0]["status"])

    def test_strict_limits_reject_unbounded_calls(self):
        for kw in ({"max_files":3},{"seconds":91},
                   {"budget":65*1024*1024}):
            with self.assertRaises(ValueError):
                r.audit(db=self.db,media={},**kw)

    def test_reports_private(self):
        out,_=self.run_case()
        r.write(out,reports=self.reports)
        for filename in ("bestands_restore.json","bestands_restore.html"):
            path=self.reports/filename
            self.assertEqual(0o600,path.stat().st_mode&0o777)
        self.assertFalse(json.loads(
            (self.reports/"bestands_restore.json").read_text()
        )["backup_approved"])

if __name__=="__main__":
    unittest.main()
