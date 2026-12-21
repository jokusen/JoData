"""JoData Schutzprioritäten: Tests nur mit synthetischen Quelldateien."""
from pathlib import Path
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import autopilot
import protection


class ProtectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name)
        self.root=self.base/"Eingang"
        self.root.mkdir()
        self.reports=self.base/"berichte"
        self.reports.mkdir()
        self.db=autopilot.database(self.base/"test.sqlite3")
        __import__("enrich").setup(self.db)
        self.addCleanup(self.db.close)

    def inventory(self):
        autopilot.scan(self.db,[str(self.root)],max_files=100,max_seconds=10)

    def test_critical_project_and_documents_are_prioritized(self):
        (self.root/"JoStage_Show.qxw").write_text("this is a show")
        (self.root/"Vertrag.pdf").write_text("contract")
        (self.root/"cache.tmp").write_text("temporary")
        self.inventory()
        report=protection.build(self.db,reports=self.reports)
        self.assertEqual(3,report["current_inventory_files"])
        self.assertEqual(2,report["priority_file_counts"]["P0"])
        self.assertEqual(1,report["priority_file_counts"]["P3"])
        self.assertEqual(0,report["current_verified_backup_files_by_this_module"])
        self.assertFalse(report["deletion_approved"])

    def test_hash_of_one_source_never_means_backed_up(self):
        (self.root/"rechnung.pdf").write_text("beleg")
        self.inventory()
        st=(self.root/"rechnung.pdf").stat()
        self.db.execute("""INSERT INTO file_evidence
            (path,root,device,inode,size,mtime_ns,ctime_ns,hash_sha256,
             content_category,content_proof,verified_utc)
             VALUES (?,?,?,?,?,?,?,?,?,?,?)""",(
            str(self.root/"rechnung.pdf"),str(self.root),st.st_dev,
            st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns,
            "deadbeef","Rechnungen","PDF_TEXT_3_PAGES",
            "2026-11-15T00:00:00+00:00"))
        self.db.commit()
        report=protection.build(self.db,reports=self.reports)
        item=report["top_examples"][0]
        self.assertTrue(item["sha256_in_local_catalog"])
        self.assertEqual("BACKUP_NACHWEIS_FEHLT",item["evidence_status"])
        self.assertFalse(item["can_delete"])

    def test_folder_batches_are_bounded_and_do_not_authorize_moves(self):
        for sub in ("Familie/2020", "Familie/2021", "Haus/Rechnungen"):
            folder=self.root/sub
            folder.mkdir(parents=True)
            (folder/"bild.jpg").write_text("Foto")
        self.inventory()
        report=protection.build(self.db,reports=self.reports)
        folders=report["top_folder_batches"]
        self.assertGreater(len(folders),0)
        self.assertLessEqual(len(folders),20)
        self.assertTrue(all(g["status"]=="BACKUP_NACHWEIS_FEHLT" for g in folders))
        self.assertFalse(report["backup_approved"])
        self.assertFalse(report["migration_approved"])

    def test_old_manifest_is_separate_historical_not_current(self):
        sample={"state":"TWO_INDEPENDENT_MANIFEST_PACKAGES_HASH_VERIFIED",
                "all_verified_file_copies_from_existing_storage":True,
                "summary":{"files":172,"unique_sha256_content_objects":83}}
        (self.reports/protection.PREVIOUS_AUDIT).write_text(json.dumps(sample))
        history=protection.historical_context(self.reports)
        self.assertEqual(172,history["historical_file_entries"])
        self.assertFalse(history["full_wd30_backup_verified_now"])
        self.assertFalse(history["included_in_current_inventory_count"])

    def test_unrecognized_audit_is_not_trusted(self):
        sample={"state":"NOT_VERIFIED",
                "all_verified_file_copies_from_existing_storage":True,
                "summary":{"files":17}}
        (self.reports/protection.PREVIOUS_AUDIT).write_text(json.dumps(sample))
        self.assertEqual("HISTORISCHE_BELEGE_NICHT_PRUEFBAR",
                         protection.historical_context(self.reports)["state"])

    def test_offline_scope_is_not_checkable(self):
        (self.root/"wichtig.pdf").write_text("pdf")
        self.inventory()
        self.root.rename(self.base/"renamed")
        report=protection.build(self.db,reports=self.reports)
        self.assertEqual("NICHT_PRUEFBAR",
            report["backup_evidence_status_counts"].get("NICHT_PRUEFBAR") and
            report["top_examples"][0]["evidence_status"])

    def test_symlinked_scope_is_not_trusted(self):
        (self.root/"wichtig.pdf").write_text("pdf")
        self.inventory()
        self.root.rename(self.base/"different")
        self.root.symlink_to(self.base/"different",target_is_directory=True)
        report=protection.build(self.db,reports=self.reports)
        self.assertEqual("GERAETEIDENTITAET_UNKLAR",
                         report["scopes"][str(self.root)]["mount_status"])

    def test_private_report_does_not_modify_sources(self):
        target=self.root/"foto.jpg"
        target.write_bytes(b"raw image bytes")
        before=target.read_bytes()
        self.inventory()
        report=protection.build(self.db,reports=self.reports)
        protection.write(report,reports=self.reports)
        self.assertEqual(before,target.read_bytes())
        for name in ("schutzprioritaeten.json","schutzprioritaeten.html"):
            file=self.reports/name
            self.assertTrue(file.is_file())
            self.assertEqual(0o600,file.stat().st_mode & 0o777)
        self.assertIn("keine", (self.reports/"schutzprioritaeten.html").read_text().lower())

    def test_limit_and_incomplete_inventory(self):
        (self.root/"a.jpg").write_bytes(b"a")
        (self.root/"b.jpg").write_bytes(b"b")
        autopilot.scan(self.db,[str(self.root)],max_files=1,max_seconds=10)
        report=protection.build(self.db,reports=self.reports,max_examples=1)
        self.assertTrue(report["current_inventory_only_partial_if_any_scan_incomplete"])
        self.assertLessEqual(len(report["top_examples"]),1)
        with self.assertRaises(ValueError):
            protection.build(self.db,max_examples=101)


if __name__=="__main__":
    unittest.main()
