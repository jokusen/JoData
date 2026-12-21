import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import space_optimizer as s


class OptimizerTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.base=Path(t.name)
        self.root=self.base/"private"
        self.root.mkdir(mode=0o700)
        self.reports=self.base/"reports"
        self.reports.mkdir(mode=0o700)
        self.db=sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        s.setup(self.db)

    def file(self,name,data):
        p=self.root/name
        p.write_bytes(data)
        st=p.stat()
        return {"path":str(p),"root":str(self.root),
                "size":st.st_size,"dev":st.st_dev,"inode":st.st_ino,
                "mtime":st.st_mtime_ns,"ctime":st.st_ctime_ns,
                "allocated":st.st_blocks*512,"links":st.st_nlink}

    def test_same_size_but_different_bytes_is_not_duplicate(self):
        a=self.file("a.rar",b"a"*65536)
        b=self.file("b.rar",b"b"*65536)
        x=s.evaluate(self.db,[("index",65536,[a,b])],
                    seconds=12,full_mib=64)
        self.assertEqual(0,x["groups_verified_exact_content_same_filesystem"])
        self.assertEqual(1,x["groups_disproved_by_different_sample_bytes"])
        self.assertEqual(0,x["actual_reclaimable_now_bytes"])

    def test_full_sha_two_distinct_inodes_verifies_proof_only(self):
        a=self.file("a.mp3",b"same content"*16000)
        b=self.file("b.mp3",b"same content"*16000)
        self.assertNotEqual(a["inode"],b["inode"])
        x=s.evaluate(self.db,[("index",a["size"],[a,b])],
                    seconds=12,full_mib=64)
        self.assertEqual(1,x["groups_verified_exact_content_same_filesystem"])
        self.assertEqual(2,x["full_new_hash_files"])
        self.assertGreater(x["same_filesystem_technical_max_savings_bytes"],0)
        self.assertEqual(0,x["actual_reclaimable_now_bytes"])
        self.assertFalse(x["verified_groups"][0]["deletion_approved"])
        cached=s.evaluate(self.db,[("index",a["size"],[a,b])],
                    seconds=12,full_mib=64)
        self.assertEqual(0,cached["full_new_hash_files"])
        self.assertEqual(1,cached["groups_verified_exact_content_same_filesystem"])

    def test_changed_file_cannot_reuse_old_hash(self):
        a=self.file("a.mp3",b"aaaa"*100000)
        b=self.file("b.mp3",b"aaaa"*100000)
        first=s.evaluate(self.db,[("index",a["size"],[a,b])],
                         seconds=12,full_mib=64)
        self.assertEqual(1,first["groups_verified_exact_content_same_filesystem"])
        Path(b["path"]).write_bytes(b"bbbb"*100000)
        # After rescan the stat identity must match the new file.
        newst=Path(b["path"]).stat()
        b.update(mtime=newst.st_mtime_ns,ctime=newst.st_ctime_ns)
        second=s.evaluate(self.db,[("index",a["size"],[a,b])],
                          seconds=12,full_mib=64)
        self.assertEqual(0,second["groups_verified_exact_content_same_filesystem"])
        self.assertEqual(1,second["groups_disproved_by_different_sample_bytes"])

    def test_hardlink_not_distinct_space(self):
        a=self.file("a.flac",b"same"*10000)
        p=self.root/"link.flac"
        os.link(a["path"],p)
        st=p.stat()
        b={"path":str(p),"root":str(self.root),"dev":st.st_dev,
           "inode":st.st_ino,"size":st.st_size,"mtime":st.st_mtime_ns,
           "ctime":st.st_ctime_ns,"allocated":st.st_blocks*512,
           "links":st.st_nlink}
        x=s.evaluate(self.db,[("index",a["size"],[a,b])],
                    seconds=12,full_mib=64)
        self.assertEqual(0,x["groups_verified_exact_content_same_filesystem"])
        self.assertEqual(0,x["size_only_possible_overlap_bytes"])

    def test_scan_tree_stops_at_file_limit_inside_one_directory(self):
        for number in range(5):
            self.file(f"file{number}.txt", b"fixture")

        files, status = s.scan_tree(self.root, self.root.stat().st_dev,
                                    time.monotonic() + 10, max_items=2)

        self.assertEqual(2, len(files))
        self.assertTrue(status["incomplete"])

    def test_scan_tree_stops_when_deadline_expires_inside_one_directory(self):
        for number in range(3):
            self.file(f"file{number}.txt", b"fixture")
        clock = iter((0, 0))

        with patch.object(s.time, "monotonic", side_effect=lambda: next(clock, 2)):
            files, status = s.scan_tree(self.root, self.root.stat().st_dev, deadline=1)

        self.assertEqual([], files)
        self.assertTrue(status["incomplete"])

    def test_fully_sampled_group_remains_open_when_full_hash_is_capped(self):
        a = self.file("a.bin", b"x" * (s.MIB + 1))
        b = self.file("b.bin", b"x" * (s.MIB + 1))

        result = s.evaluate(self.db, [("index", a["size"], [a, b])],
                            seconds=12, full_mib=64, max_file_mib=1)

        self.assertFalse(result["scan_complete"])
        self.assertEqual(0, result["groups_not_fully_sampled"])
        self.assertEqual(1, result["groups_not_fully_hashed"])

    def test_failed_full_hash_attempt_consumes_its_byte_allowance(self):
        a = self.file("a.bin", b"x" * 65536)
        b = self.file("b.bin", b"x" * 65536)

        with patch.object(s, "MIB", 1024), \
             patch.object(s, "full_digest", side_effect=OSError("interrupted read")) as digest:
            result = s.evaluate(self.db, [("index", a["size"], [a, b])],
                                seconds=12, full_mib=64)

        self.assertEqual(1, digest.call_count)
        self.assertEqual(0, result["full_file_bytes_read"])
        self.assertEqual(1, result["read_errors"])

    def test_replacement_after_sample_invalidates_full_hash_proof(self):
        a = self.file("a.bin", b"x" * 4096)
        b = self.file("b.bin", b"x" * 4096)
        replacement = self.file("replacement.bin", b"x" * 4096)
        read_sample = s.sampled_digest

        def sample_then_replace(info, deadline):
            sample = read_sample(info, deadline)
            if info["path"] == b["path"]:
                os.replace(replacement["path"], b["path"])
            return sample

        with patch.object(s, "sampled_digest", side_effect=sample_then_replace):
            result = s.evaluate(self.db, [("index", a["size"], [a, b])],
                                seconds=12, full_mib=64)

        self.assertEqual(0, result["groups_verified_exact_content_same_filesystem"])
        self.assertEqual(1, result["groups_not_fully_hashed"])
        self.assertEqual(1, result["read_errors"])
        cached_hash = self.db.execute(
            "SELECT full_sha256 FROM space_hash_evidence WHERE path=?", (b["path"],)
        ).fetchone()[0]
        self.assertIsNone(cached_hash)

    def test_missing_or_symlink_never_trusted(self):
        a=self.file("a.mp3",b"equal"*5000)
        b=self.file("b.mp3",b"equal"*5000)
        Path(b["path"]).unlink()
        Path(b["path"]).symlink_to(a["path"])
        x=s.evaluate(self.db,[("index",a["size"],[a,b])],
                     seconds=12,full_mib=64)
        self.assertEqual(0,x["groups_verified_exact_content_same_filesystem"])
        self.assertGreater(x["read_errors"],0)

    def test_output_private_and_never_delete(self):
        a=self.file("a.mp3",b"same"*1000)
        b=self.file("b.mp3",b"same"*1000)
        data=s.evaluate(self.db,[("index",a["size"],[a,b])],
                        seconds=12,full_mib=64)
        ov={"candidate_group_count":1,
            "top20_individual_files_in_scanned_subsets":[],
            "file_scope_note":"synthetic"}
        du={"top20_folders":[],"complete":True}
        s.write(data,du,ov,reports=self.reports)
        for name in ("aufraeum_analyse.json","aufraeum_analyse.html"):
            self.assertEqual(0o600,(self.reports/name).stat().st_mode&0o777)
        report=json.loads((self.reports/"aufraeum_analyse.json").read_text())
        self.assertTrue(report["actions_not_authorized"])
        self.assertTrue(report["analysis"]["no_delete"])

    def test_invalid_budget_rejected(self):
        for kwargs in ({"seconds":9},{"full_mib":4097},
                       {"max_samples":50001},{"max_file_mib":257}):
            with self.assertRaises(ValueError):
                s.evaluate(self.db,[],**kwargs)


if __name__=="__main__":
    unittest.main()
