import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import autopilot
import enrich


class EnrichTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name)
        self.root=self.base/"daten"
        self.root.mkdir()
        self.db=autopilot.database(self.base/"index.db")
        self.addCleanup(self.db.close)

    def inventory(self):
        autopilot.scan(self.db,[str(self.root)],max_files=100,max_seconds=10)

    def test_only_real_sha256_matches_not_names(self):
        for dir_name in ("a","b","c"):
            (self.root/dir_name).mkdir()
        (self.root/"a"/"x.txt").write_text("heizung abc")
        (self.root/"b"/"x.txt").write_text("heizung abc")
        (self.root/"c"/"x.txt").write_text("hausbau xyz") # equal bytes, different content
        self.inventory()
        before={str(p):p.read_bytes() for p in self.root.rglob("*.txt")}
        result=enrich.run(self.db,max_files=12,max_seconds=10,max_mib=2)
        self.assertGreaterEqual(result["files_hashed"],2)
        self.assertTrue(result["policy"].startswith("READ_ONLY"))
        summary=enrich.summary(self.db)
        self.assertEqual(1,summary["historically_sha256_matching_groups_not_backup_proof"])
        self.assertFalse(summary["deletion_approved"])
        self.assertEqual(before,{str(p):p.read_bytes() for p in self.root.rglob("*.txt")})

    def test_classification_only_saves_category_not_text(self):
        secret="VERTRAULICH-PASSWORT-1234"
        (self.root/"x.txt").write_text("Heizung und Wärmepumpe "+secret)
        self.inventory()
        enrich.run(self.db,max_files=8,max_seconds=10,max_mib=2)
        value=self.db.execute(
            "SELECT content_category,content_proof FROM file_evidence"
        ).fetchone()
        self.assertEqual("Haus_Energie",value[0])
        self.assertIn("TEXT_FIRST_",value[1])
        binary=(self.base/"index.db").read_bytes()
        self.assertNotIn(secret.encode(),binary)

    def test_content_scheduler_honors_scope_before_choosing_candidates(self):
        other=self.base/'external'
        other.mkdir()
        (other/'note.md').write_text('Extern')
        (self.root/'project.md').write_text('JoStage Heizung')
        autopilot.scan(self.db,[str(self.root),str(other)])
        result=enrich.run(self.db,max_files=8,max_seconds=10,max_mib=2,roots=(str(self.root),))
        self.assertEqual(1,result['files_content_categorized'])
        self.assertEqual([(str(self.root),)],self.db.execute('SELECT root FROM file_evidence').fetchall())

    def test_symlink_replacement_is_rejected(self):
        x=self.root/"copy.txt"
        x.write_text("abc")
        (self.root/"another").mkdir()
        (self.root/"another"/"copy.txt").write_text("abc")
        self.inventory()
        x.unlink()
        x.symlink_to("/etc/passwd")
        result=enrich.run(self.db,max_files=10,max_seconds=10,max_mib=2)
        hashes=self.db.execute(
            "SELECT COUNT(*) FROM file_evidence WHERE path=?",(str(x),)
        ).fetchone()[0]
        self.assertEqual(0,hashes)
        self.assertGreaterEqual(len(result["errors"]),1)

    def test_device_change_is_blocked(self):
        path=self.root/"one.txt"
        path.write_text("Heizkurve")
        self.inventory()
        self.db.execute("UPDATE scopes SET device=device+3")
        self.db.commit()
        result=enrich.run(self.db,max_files=6,max_seconds=10,max_mib=2)
        self.assertEqual(0,result["files_content_categorized"])

    def test_budget_validation_and_large_file(self):
        (self.root/"a.txt").write_bytes(b"f"*(2*1024*1024+1))
        self.inventory()
        out=enrich.run(self.db,max_files=12,max_seconds=10,max_mib=3)
        self.assertEqual(0,out["files_content_categorized"])
        for kwargs in ({"max_files":41},{"max_seconds":41},{"max_mib":129}):
            with self.assertRaises(ValueError):
                enrich.run(self.db,**kwargs)

    def test_cached_evidence_does_not_rehash(self):
        (self.root/"a").mkdir();(self.root/"b").mkdir()
        for dir_name in ("a","b"):
            (self.root/dir_name/"dup.txt").write_text("derselbe Inhalt")
        self.inventory()
        first=enrich.run(self.db,max_files=12,max_seconds=10,max_mib=3)
        second=enrich.run(self.db,max_files=12,max_seconds=10,max_mib=3)
        self.assertGreaterEqual(first["files_hashed"],2)
        self.assertEqual(0,second["files_hashed"])

    def test_old_evidence_is_refreshed(self):
        (self.root/"a").mkdir(); (self.root/"b").mkdir()
        for sub in ("a", "b"):
            (self.root/sub/"dup.txt").write_text("gleich")
        self.inventory()
        enrich.run(self.db,max_files=12,max_seconds=10,max_mib=2)
        self.db.execute("UPDATE file_evidence SET verified_utc='2024-01-01T00:00:00+00:00'")
        self.db.commit()
        again=enrich.run(self.db,max_files=12,max_seconds=10,max_mib=2)
        self.assertGreaterEqual(again["files_hashed"],2)
        self.assertFalse(enrich.outdated(__import__('datetime').datetime.now(
            __import__('datetime').timezone.utc).isoformat()))

    def test_symlinked_parent_cannot_escape_scope(self):
        (self.base/"real").mkdir()
        (self.base/"real"/"sub").mkdir()
        target=self.base/"real"/"sub"/"safe.txt"
        target.write_text("safe")
        (self.base/"alias").symlink_to(self.base/"real",target_is_directory=True)
        fake_root=self.base/"alias"/"sub"
        with self.assertRaises(OSError):
            enrich.open_checked(str(fake_root),str(fake_root/"safe.txt"),
                target.stat().st_dev,target.stat().st_size,target.stat().st_mtime_ns)

    def test_no_raw_document_text_in_reports(self):
        (self.root/"heizkurve.md").write_text("Außentemperatur und Heizkurve")
        self.inventory()
        enrich.run(self.db,max_files=6,max_seconds=10,max_mib=2)
        result=enrich.summary(self.db)
        self.assertNotIn("Außentemperatur",str(result))


if __name__=="__main__":
    unittest.main()
