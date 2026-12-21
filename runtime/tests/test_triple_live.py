"""JoData: bestehende Dreifachkopien nochmals streng prüfen."""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import autopilot
import triple_live as t


class TripleLiveTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base=Path(temp.name)
        self.src=self.base/"Privat"
        self.sandisk=self.base/"SanDisk"
        self.wd1003=self.base/"WD1003"
        self.reports=self.base/"berichte"
        for p in (self.src,self.sandisk,self.wd1003,self.reports):
            p.mkdir(mode=0o700)
        self.filename="document.txt"
        self.paths={k:str(p/self.filename) for k,p in
                    (("NVMe_OS",self.src),("SanDisk_RO",self.sandisk),
                     ("WD1003",self.wd1003))}
        self.media={
            role:{"root":str(p),"uuid":"uuid-"+role,
                  "device":self.base.stat().st_dev+i,
                  "read_only":role=="SanDisk_RO"}
            for i,(role,p) in enumerate((
                ("NVMe_OS",self.src),("SanDisk_RO",self.sandisk),
                ("WD1003",self.wd1003)))}
        self.db=autopilot.database(self.base/"inventory.sqlite3")
        self.addCleanup(self.db.close)
        self.override=patch.object(t,"CURRENT_ROOT",str(self.src))
        self.override.start()
        self.addCleanup(self.override.stop)
        self.content=b"This is test evidence"
        for p in self.paths.values():Path(p).write_bytes(self.content)
        self.digest=hashlib.sha256(self.content).hexdigest()
        self.hist=self.reports/"triples.json"
        self.write_manifest()
        autopilot.scan(self.db,[str(self.src)],max_files=50,max_seconds=10)

    def write_manifest(self,*,identical=True,sha=None):
        self.hist.write_text(json.dumps({
            "status":"READ_ONLY_VERIFIED_SAMPLES_NOT_A_DELETION_APPROVAL",
            "mount_ids_verified":True,
            "files":[{
                "NVMe":self.paths["NVMe_OS"],
                "SanDisk":self.paths["SanDisk_RO"],
                "WD1003":self.paths["WD1003"],
                "bytes":len(self.content),
                "sha256":[sha or self.digest]*3,
                "all_three_identical":identical,"safe_to_delete":False
            }]
        }))

    def test_existing_manifest_is_only_candidate(self):
        rows,state=t.historical_candidates(
            historical=self.hist,media=self.media,catalog=self.db)
        self.assertEqual("HISTORICAL_CANDIDATES_ONLY",state)
        self.assertEqual(1,len(rows))
        self.assertEqual(self.digest,rows[0]["sha256"])

    def test_wrong_mount_or_sandisk_rw_fail_closed(self):
        media={k:dict(v) for k,v in self.media.items()}
        media["SanDisk_RO"]["read_only"]=False
        self.assertEqual([],t.historical_candidates(
            historical=self.hist,media=media,catalog=self.db)[0])
        media["SanDisk_RO"]["read_only"]=True
        media["WD1003"]["device"]=media["SanDisk_RO"]["device"]
        self.assertEqual([],t.historical_candidates(
            historical=self.hist,media=media,catalog=self.db)[0])

    def test_changed_source_is_untrusted_without_catalog_match(self):
        self.db.execute("DELETE FROM files WHERE path=?",
                        (self.paths["NVMe_OS"],))
        self.db.commit()
        self.assertEqual([],t.historical_candidates(
            historical=self.hist,media=self.media,catalog=self.db)[0])

    def test_hist_source_not_accepted_if_marked_for_delete(self):
        x=json.loads(self.hist.read_text())
        x["files"][0]["safe_to_delete"]=True
        self.hist.write_text(json.dumps(x))
        self.assertEqual([],t.historical_candidates(
            historical=self.hist,media=self.media,catalog=self.db)[0])

    def test_full_digest_comparison_requires_all_three(self):
        def verified_digest(path,root,size,deadline,device,**kwargs):
            content=Path(path).read_bytes()
            return hashlib.sha256(content).hexdigest(),{
                "device":device,"inode":1,"size":size,
                "mtime_ns":1,"ctime_ns":1}
        with patch.object(t.bv,"checked_digest",side_effect=verified_digest):
            outcome=t.audit(db=self.db,media=self.media,historical=self.hist,
                            max_files=1,budget=4*1024*1024,seconds=8)
        self.assertEqual(1,outcome["counts"][t.GOOD])
        self.assertFalse(outcome["global_deletion_approved"])
        self.assertFalse(outcome["restore_test_performed"])

    def test_backup_mismatch_never_passes(self):
        Path(self.paths["WD1003"]).write_bytes(b"Different contents")
        def verified_digest(path,root,size,deadline,device,**kwargs):
            content=Path(path).read_bytes()
            return hashlib.sha256(content).hexdigest(),{
                "device":device,"inode":1,"size":size,
                "mtime_ns":1,"ctime_ns":1}
        with patch.object(t.bv,"checked_digest",side_effect=verified_digest):
            outcome=t.audit(db=self.db,media=self.media,historical=self.hist,
                            max_files=1,budget=4*1024*1024,seconds=8)
        self.assertEqual(0,outcome["counts"].get(t.GOOD,0))
        self.assertFalse(outcome["global_backup_approved"])

    def test_strict_limits_and_private_reports(self):
        for kwargs in ({"max_files":4},{"budget":65*1024*1024},
                       {"seconds":71}):
            with self.assertRaises(ValueError):
                t.audit(db=self.db,media={},historical=self.hist,**kwargs)
        report=t.audit(db=self.db,media={},historical=self.hist)
        t.write(report,self.reports)
        for name in ("triple_live_belege.json","triple_live_belege.html"):
            p=self.reports/name
            self.assertEqual(0o600,p.stat().st_mode & 0o777)


if __name__=="__main__":
    unittest.main()
