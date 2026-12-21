import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
import zipfile

from topic_catalog import inspect_file, write_new_report, catalog_candidates


class TopicCatalogTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def row(self, path):
        st = path.stat()
        return str(path), str(self.root), st.st_dev, st.st_size, st.st_mtime_ns

    def test_technical_content_preserves_multiple_topics(self):
        path = self.root / "neutral.json"
        path.write_text('{"private": "Unlisted phrase; Rechnung DMX Solar FreeCAD"}')
        item = inspect_file("Technik", self.row(path))
        self.assertEqual(item["topics"], ["Rechnungen", "Haus_Energie", "JoStage_JoLight", "3D_Druck"])
        self.assertEqual(item["method"], "Textprobe")
        self.assertNotIn("Unlisted phrase", json.dumps(item))

    def test_zip_uses_member_names_without_extracting(self):
        path = self.root / "neutral.zip"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("private Rechnung Solar.txt", "FreeCAD")
        item = inspect_file("Archiv", self.row(path))
        self.assertEqual(item["topics"], ["Rechnungen", "Haus_Energie"])
        self.assertNotIn("private Rechnung", json.dumps(item))

    def test_link_is_rejected_by_checked_open(self):
        target = self.root / "target.json"
        target.write_text("DMX")
        link = self.root / "link.json"
        link.symlink_to(target)
        with self.assertRaises(OSError):
            inspect_file("Technik", self.row(link))

    def test_candidate_query_uses_only_current_generation_and_selected_root(self):
        with sqlite3.connect(":memory:") as db:
            db.executescript("""
                CREATE TABLE files(path, root, generation, size, mtime_ns, name_fold);
                CREATE TABLE scopes(root, device, generation);
                INSERT INTO scopes VALUES ('/safe', 2, 3), ('/elsewhere', 2, 3);
                INSERT INTO files VALUES
                    ('/safe/current.json', '/safe', 3, 10, 4, 'current.json'),
                    ('/safe/old.json', '/safe', 2, 10, 4, 'old.json'),
                    ('/elsewhere/out.json', '/elsewhere', 3, 10, 4, 'out.json');
            """)
            selected = list(catalog_candidates(db, "Technik", ("/safe",)))
        self.assertEqual([row[0] for row in selected], ["/safe/current.json"])

    def test_report_is_private_and_refuses_overwrite(self):
        output = self.root / "result.json"
        write_new_report(output, {"files": 2})
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            write_new_report(output, {})
        self.assertEqual(json.loads(output.read_text()), {"files": 2})
