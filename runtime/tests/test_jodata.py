import tempfile
import unittest
from unittest.mock import patch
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
    def scan_synthetic(self, files, hash_limit=2):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        for name, data in files.items():
            (root/name).write_bytes(data)
        with patch('jodata.EXISTING_CATALOG', root/'missing.sqlite'):
            rows = analyze(root, len(files), False, hash_limit)
        self.assertEqual(len(rows), len(files))
        return {Path(row['path']).name: row for row in rows}

    def test_equal_size_different_content_is_not_duplicate(self):
        rows = self.scan_synthetic({'a.bin': b'abc', 'b.bin': b'abd'})
        self.assertNotEqual(rows['a.bin']['sha256'], rows['b.bin']['sha256'])
        for row in rows.values():
            self.assertEqual(row['duplicate_candidates'], [])

    def test_three_copies_list_each_other_once_without_self(self):
        files = {'a.txt': b'same', 'b.bin': b'same', 'c.pdf': b'same', 'd.txt': b'else'}
        rows = self.scan_synthetic(files)
        for name, row in rows.items():
            with self.subTest(name=name):
                expected = [rows[other]['path'] for other in files
                            if other != name and files[other] == files[name]]
                self.assertCountEqual([c['path'] for c in row['duplicate_candidates']], expected)

    def test_zero_hash_limit_only_groups_empty_files(self):
        rows = self.scan_synthetic({'a': b'', 'b': b'', 'c': b'x', 'd': b'x'}, hash_limit=0)
        for name, other in [('a', 'b'), ('b', 'a')]:
            self.assertIsNotNone(rows[name]['sha256'])
            self.assertEqual([c['path'] for c in rows[name]['duplicate_candidates']],
                             [rows[other]['path']])
        for name in ('c', 'd'):
            self.assertIsNone(rows[name]['sha256'])
            self.assertEqual(rows[name]['duplicate_candidates'], [])

    def test_hash_limit_inclusive_and_one_byte_over(self):
        block = b'x' * (1024 * 1024)
        rows = self.scan_synthetic({'a': block, 'b': block,
                                    'c': block + b'y', 'd': block + b'y'}, hash_limit=1)
        for name, other in [('a', 'b'), ('b', 'a')]:
            self.assertIsNotNone(rows[name]['sha256'])
            self.assertEqual([c['path'] for c in rows[name]['duplicate_candidates']],
                             [rows[other]['path']])
        for name in ('c', 'd'):
            self.assertIsNone(rows[name]['sha256'])
            self.assertEqual(rows[name]['duplicate_candidates'], [])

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
