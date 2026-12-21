import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from reconstruct import reconstruct, TARGET_PARENTS


class ReconstructionTest(unittest.TestCase):
    def test_preserves_provenance_versions_and_incomplete_attempts(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            target = sorted(TARGET_PARENTS)[0]+"/_Seagate_Kontrolliert_fixture"
            first = folder / "seagate-usb-controlled-fixture.jsonl"
            rows = [{"event": "START", "target": target}]
            for relative, result in (
                ("Folder/a.txt", "a"),
                ("Folder/a.txt", "b"),
                ("Folder/b.txt", None),
                ("Folder/c.txt", "c"),
                ("Folder/C.txt", "c"),
                ("Folder", "f"),
                ("../escape.txt", None),
            ):
                rows.append({"event": "BEGIN", "source": relative, "target": relative + ".partial", "size": 7})
                if result:
                    path = target + "/" + relative
                    rows.append({"event": "VERIFIED", "path": path, "sha256": result * 64, "bytes": 7})
            first.write_text("\n".join(map(json.dumps, rows)) + "\n")
            (folder / "seagate-usb-controlled-link.jsonl").symlink_to(first)
            database, counts = reconstruct(folder, temp_dir=folder)
            self.assertEqual(database.stat().st_mode & 0o777, 0o600)
            self.assertEqual(database.parent.stat().st_mode & 0o777, 0o700)
            self.assertEqual(counts["verified_observations"], 5)
            self.assertEqual(counts["verified_unique_paths"], 4)
            self.assertEqual(counts["incomplete_begins"], 2)
            self.assertEqual(counts["invalid_begins"], 1)
            self.assertEqual(counts["symlink_or_special_manifests"], 1)
            self.assertEqual(counts["version_conflicts"], 1)
            self.assertEqual(counts["path_spelling_collision_groups"], 1)
            self.assertEqual(counts["file_directory_conflicts"], 1)
            with sqlite3.connect(database) as connection:
                self.assertEqual(connection.execute("select parent from tree where path = ?", ("Folder/a.txt",)).fetchone(), ("Folder",))
                self.assertEqual(connection.execute("select begin_line, verified_line from attempts where path = ? order by begin_line", ("Folder/a.txt",)).fetchall(), [(2, 3), (4, 5)])


if __name__ == "__main__":
    unittest.main()
