import tempfile
import unittest
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from jodata import analyze, paths, suggestion

class JoDataSafetyTests(unittest.TestCase):
    def test_same_content_is_duplicate_suggestion_not_move(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            (root/"a.txt").write_text("this is a duplicate", encoding="utf8")
            (root/"b.txt").write_text("this is a duplicate", encoding="utf8")
            before={p.name:p.read_bytes() for p in root.iterdir()}
            rows=analyze(root,20,True,2)
            self.assertEqual(2,len(rows))
            self.assertEqual(1,len(rows[0]["duplicate_candidates"]))
            self.assertEqual(1,len(rows[1]["duplicate_candidates"]))
            self.assertEqual(before,{p.name:p.read_bytes() for p in root.iterdir()})
    def test_symlinks_are_not_scanned(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            (root/"real.txt").write_text("ok")
            (root/"outside").symlink_to("/etc",target_is_directory=True)
            (root/"link").symlink_to("/etc/passwd")
            self.assertEqual(["real.txt"],[p.name for p in paths(root,30)])
    def test_conflict_requires_review(self):
        label,st=suggestion("PDF","rechnung solar.pdf",
                            "Rechnung für Photovoltaik")
        self.assertEqual("Mehrdeutig",label)
        self.assertEqual("Manuelle Prüfung",st)
    def test_limit(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for i in range(10): (root/f"{i}.txt").write_text("x")
            self.assertEqual(3,len(list(paths(root,3))))
if __name__=="__main__":
    unittest.main()
