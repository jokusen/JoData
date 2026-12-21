"""JoData v0.9: ausschließlich synthetische Sicherheitstests."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import autopilot
import nvme_protection as n


class NvmeProtectionTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.primary=self.root/"Downloads"
        self.private=self.root/"Privat"
        self.primary.mkdir();self.private.mkdir()
        self.reports=self.root/"berichte"
        self.reports.mkdir(mode=0o700)
        self.db=autopilot.database(self.root/"catalog.sqlite3")
        self.addCleanup(self.db.close)
        self.patcher=patch.object(n,"ALLOWED_ROOTS",(str(self.primary),str(self.private)))
        self.patcher.start()
        self.addCleanup(self.patcher.stop)
        self.media={
            "NVMe_OS":{"root":str(self.root),"uuid":"test-nvme",
                       "device":self.root.stat().st_dev,"role":"active"},
            "WD30_RO":{"root":str(self.root/"wd"),"uuid":"test-wd30",
                       "device":self.root.stat().st_dev+11,"role":"source"},
            "Toshiba_SATA":{"root":str(self.root/"toshiba"),"uuid":"test-toshiba",
                            "device":self.root.stat().st_dev+22,"role":"internal"},
            "WD20EARX_USB":{"root":str(self.root/"usb"),"uuid":"test-usb",
                            "device":self.root.stat().st_dev+33,
                            "role":"supplemental_unqualified"},
        }
        for name in ("wd","toshiba","usb"):
            (self.root/name).mkdir()

    def make_source(self,data=b"important file",name="photo.jpg",root=None):
        directory=root or self.private
        file=directory/name
        file.write_bytes(data)
        return file

    def manifest(self, contents, *, same_size=True):
        from backup_verify import MANIFESTS
        filename="wd30_fotos_bilder_verifizierter_rsync_2026-11-14.json"
        report={
            "state":MANIFESTS[filename],
            "source":str(self.root/"wd"/"archive"),
            "destinations":{
                "Toshiba_SATA":str(self.root/"toshiba"/"copies"),
                "WD20EARX_USB":str(self.root/"usb"/"copies")},
            "manifest":[{
                "relative_path":"some-photo.jpg",
                "bytes":len(contents) if same_size else len(contents)+1,
                "sha256":hashlib.sha256(contents).hexdigest()
            }]
        }
        (self.reports/filename).write_text(json.dumps(report))
        return filename

    def prepare(self):
        autopilot.scan(self.db,[str(self.primary),str(self.private)],
                       max_files=60,max_seconds=10)
        n.setup(self.db)

    def checked(self,*,max_files=12,media=None):
        return n.analyze(self.db,reports=self.reports,
            media=self.media if media is None else media,
            max_files=max_files,budget_mib=4,max_seconds=15,
            max_restores=1)

    def test_same_size_not_same_content_has_no_backup_proof(self):
        self.make_source(b"same-size-A")
        self.manifest(b"same-size-B")
        self.prepare()
        with patch.object(n.backup,"proof_existing") as proof:
            result=self.checked()
            proof.assert_not_called()
        self.assertEqual(1,result["new_source_hashes_this_run"])
        self.assertEqual(1,result["run_result_counts"][
            "SOURCE_HASH_NOT_FOUND_IN_SELECTED_HISTORICAL_MANIFESTS"])
        self.assertFalse(result["global_backup_approved"])

    def test_matching_manifest_requires_fresh_copy_evidence(self):
        contents=b"photo original"
        self.make_source(contents)
        self.manifest(contents)
        self.prepare()
        with patch.object(n.backup,"proof_existing",return_value={
                "status":"CONTENT_MISMATCH_NO_BACKUP_APPROVAL","bytes_read":len(contents)*3
            }),patch.object(n.backup,"temp_restore_from_toshiba") as restore:
            report=self.checked()
            restore.assert_not_called()
        self.assertEqual(1,report["run_result_counts"][
            "MATCHED_MANIFEST_BUT_ARCHIVE_COPIES_NOT_VERIFIED"])
        self.assertFalse(report["global_deletion_approved"])

    def test_four_media_fresh_match_can_test_temporary_restore(self):
        contents=b"photo original"
        self.make_source(contents)
        self.manifest(contents)
        self.prepare()
        with patch.object(n.backup,"proof_existing",return_value={
            "status":"FRESH_THREE_MEDIA_SHA256_MATCH_USB_UNQUALIFIED",
            "bytes_read":len(contents)*3}),patch.object(
                n.backup,"temp_restore_from_toshiba",return_value={
                "status":"TEMPORARY_FILE_RESTORED_AND_REHASHED","bytes":len(contents)
            }) as restored:
            report=self.checked()
            restored.assert_called_once()
        self.assertEqual(1,report["run_result_counts"][n.GOOD])
        self.assertEqual(n.RESTORED,report["newly_checked_files_this_run"][0]
                         ["restore_status"])
        self.assertFalse(report["global_migration_approved"])

    def test_caches_one_week_but_not_as_new_evidence(self):
        contents=b"just original"
        self.make_source(contents)
        self.manifest(contents)
        self.prepare()
        with patch.object(n.backup,"proof_existing",return_value={
                "status":"FRESH_THREE_MEDIA_SHA256_MATCH_USB_UNQUALIFIED",
                "bytes_read":len(contents)*3}):
            first=self.checked()
        self.assertEqual(1,first["new_source_hashes_this_run"])
        with patch.object(n.backup,"checked_digest",
                          side_effect=AssertionError("Hash should not rerun")):
            later=self.checked()
        self.assertEqual(0,later["new_source_hashes_this_run"])
        self.assertEqual(1,later["cached_entries_not_rechecked"])
        self.assertEqual(1,n.history_summary(self.db)["ever_checked_paths"])

    def test_change_with_new_inventory_metadata_rechecks_source(self):
        path=self.make_source(b"test contents A")
        self.manifest(b"test contents A")
        self.prepare()
        with patch.object(n.backup,"proof_existing",return_value={
                "status":"FRESH_THREE_MEDIA_SHA256_MATCH_USB_UNQUALIFIED",
                "bytes_read":42}):
            first=self.checked()
        path.write_bytes(b"test contents B")
        self.db.execute("UPDATE files SET mtime_ns=? WHERE path=?",
                        (path.stat().st_mtime_ns,str(path)))
        self.db.commit()
        with patch.object(n.backup,"proof_existing") as proof:
            second=self.checked()
            proof.assert_not_called()
        self.assertEqual(1,second["new_source_hashes_this_run"])
        self.assertNotEqual(first["newly_checked_files_this_run"][0]["source_sha256"],
                           second["newly_checked_files_this_run"][0]["source_sha256"])

    def test_symlink_replacing_indexed_source_is_never_read(self):
        path=self.make_source(b"important")
        self.manifest(b"important")
        self.prepare()
        path.unlink()
        path.symlink_to("/etc/passwd")
        report=self.checked()
        self.assertEqual(0,report["new_source_hashes_this_run"])
        self.assertGreater(report["run_result_counts"].get("SOURCE_UNAVAILABLE_OR_CHANGED",0),0)

    def test_wrong_media_uuid_or_same_device_fails_closed(self):
        self.make_source()
        self.manifest(b"important file")
        self.prepare()
        media={k:dict(v) for k,v in self.media.items()}
        media["WD20EARX_USB"]["device"]=media["Toshiba_SATA"]["device"]
        report=self.checked(media=media)
        self.assertEqual(0,report["new_source_hashes_this_run"])
        self.assertEqual("MEDIA_NOT_PHYSICALLY_DISTINCT",report["size_prefilter_counts"]["status"])
        self.assertFalse(report["global_backup_approved"])

    def test_private_outputs_and_no_modification(self):
        contents=b"private data"
        path=self.make_source(contents)
        self.manifest(contents)
        self.prepare()
        with patch.object(n.backup,"proof_existing",return_value={
                "status":"CONTENT_MISMATCH_NO_BACKUP_APPROVAL","bytes_read":0}):
            result=self.checked()
        n.write_reports(result,self.db,self.reports)
        for name in ("nvme_schutzabgleich.json","nvme_schutzabgleich.html"):
            p=self.reports/name
            self.assertEqual(0o600,p.stat().st_mode&0o777)
        self.assertEqual(contents,path.read_bytes())

    def test_invalid_budgets_fail_without_io(self):
        for options in ({"max_files":41},{"budget_mib":97},
                        {"max_seconds":101},{"max_restores":4}):
            with self.assertRaises(ValueError):
                n.analyze(self.db,media={},reports=self.reports,**options)

    def test_metadata_prefilter_counts_not_backup_guarantee(self):
        self.make_source(b"no known size")
        self.prepare()
        result=self.checked()
        self.assertEqual(0,result["new_source_hashes_this_run"])
        self.assertFalse(result["global_backup_approved"])
        self.assertEqual(0,result["size_prefilter_counts"]["eligible_files"])


if __name__=="__main__":
    unittest.main()
