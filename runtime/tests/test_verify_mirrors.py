import tempfile
import unittest
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from verify_mirrors import compare

class MirrorVerificationTests(unittest.TestCase):
    def test_equal_and_different_content(self):
        with tempfile.TemporaryDirectory() as d:
            left,right=Path(d)/"left",Path(d)/"right"
            left.mkdir();right.mkdir()
            (left/"same.txt").write_text("12345")
            (right/"same.txt").write_text("12345")
            (left/"different.txt").write_text("abcde")
            (right/"different.txt").write_text("xxxxx")
            a={x.name:x.read_bytes() for x in left.iterdir()}
            b={x.name:x.read_bytes() for x in right.iterdir()}
            c=compare(left,right,hash_max=1000,pairs=10)
            self.assertEqual(2,c["possible_duplicate_pairs_by_name_and_size"])
            self.assertEqual(1,c["fresh_hashes"]["matching_pairs"])
            self.assertEqual(1,c["fresh_hashes"]["mismatch_pairs"])
            self.assertEqual(a,{x.name:x.read_bytes() for x in left.iterdir()})
            self.assertEqual(b,{x.name:x.read_bytes() for x in right.iterdir()})
    def test_different_size_not_candidate(self):
        with tempfile.TemporaryDirectory() as d:
            l,r=Path(d)/"l",Path(d)/"r";l.mkdir();r.mkdir()
            (l/"name.bin").write_bytes(b"abc")
            (r/"name.bin").write_bytes(b"abcd")
            out=compare(l,r,100,10)
            self.assertEqual(0,out["possible_duplicate_pairs_by_name_and_size"])
    def test_symlink_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            l,r=Path(d)/"l",Path(d)/"r";l.mkdir();r.mkdir()
            (l/"file.txt").symlink_to("/etc/passwd")
            (r/"file.txt").write_bytes(b"dummy")
            out=compare(l,r,100,10)
            self.assertEqual(0,out["left"]["file_count"])
