import tempfile
import unittest
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from triple_proof import fingerprint,inventory

class TripleProofTests(unittest.TestCase):
    def test_sha256_identical_local_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            a=root/"a.bin";b=root/"b.bin";c=root/"c.bin"
            for p in (a,b,c):p.write_bytes(b"content\x00"+bytes(range(40)))
            hashes=[fingerprint(x)[0] for x in (a,b,c)]
            self.assertEqual(1,len(set(hashes)))
    def test_reject_symlink_and_ignore_inventory_link(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"real.txt").write_text("immutable",encoding="utf8")
            (root/"alias.txt").symlink_to(root/"real.txt")
            with self.assertRaises(RuntimeError):
                fingerprint(root/"alias.txt")
            found,stats=inventory([root])
            self.assertEqual(1,stats["file_count"])
            self.assertEqual(0,stats["access_errors"])
