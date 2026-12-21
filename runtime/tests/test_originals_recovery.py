import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import originals_recovery as r


class OriginalsRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.reports=self.root/"berichte"
        self.reports.mkdir(mode=0o700)
        self.media={
            "WD30_RO":{"root":str(self.root/"source"),"device":1,"uuid":"WD30","role":"source"},
            "Toshiba_SATA":{"root":str(self.root/"toshiba"),"device":2,
                            "uuid":"TOSHIBA","role":"internal"},
            "WD20EARX_USB":{"root":str(self.root/"usb"),"device":3,
                            "uuid":"WD20","role":"supplemental_unqualified"},
        }

    def manifest(self, label, rel="photo.jpg", state=None, sha=None, size=100):
        filename=next(x[1] for x in r.SOURCES if x[0]==label)
        expected=next(x[2] for x in r.SOURCES if x[0]==label)
        data={
            "state":expected if state is None else state,
            "source":str(self.root/"source"/"archiv"),
            "destinations":{
                "Toshiba_SATA":str(self.root/"toshiba"/"copies"),
                "WD20EARX_USB":str(self.root/"usb"/"copies")},
            "manifest":[{"relative_path":rel,"bytes":size,
                         "sha256":sha or "a"*64}],
        }
        (self.reports/filename).write_text(json.dumps(data))
        return data,filename

    def test_invalid_manifest_never_becomes_backup_proof(self):
        data,name=self.manifest("Fotos_Bilder",state="CLAIMED_ONLY")
        pool=r.candidate_pools(self.media,self.reports)
        self.assertEqual(0,pool["Fotos_Bilder"]["eligible_small_entries"])
        self.assertFalse(pool["Fotos_Bilder"]["files"])

    def test_traversal_outside_roots_rejected(self):
        data,name=self.manifest("Fotos_Bilder",rel="../outside.jpg")
        pool=r.candidate_pools(self.media,self.reports)
        self.assertEqual(0,pool["Fotos_Bilder"]["eligible_small_entries"])
        self.assertFalse(pool["Fotos_Bilder"]["files"])

    def test_writable_source_is_outside_verification_scope(self):
        self.manifest("Fotos_Bilder")
        pool=r.candidate_pools({},self.reports)
        self.assertFalse(pool["Fotos_Bilder"]["files"])

    def test_same_device_media_not_independent(self):
        self.manifest("Fotos_Bilder")
        media={k:dict(v) for k,v in self.media.items()}
        media["WD20EARX_USB"]["device"]=media["Toshiba_SATA"]["device"]
        pool=r.candidate_pools(media,self.reports)
        self.assertEqual([],pool["Fotos_Bilder"]["files"])

    def test_no_restore_on_failed_three_media_hash(self):
        self.manifest("Fotos_Bilder")
        with patch.object(r.bv,"proof_existing",return_value={
            "status":"CONTENT_MISMATCH_NO_BACKUP_APPROVAL","bytes_read":300
        }),patch.object(r.bv,"temp_restore_from_toshiba") as restore:
            result=r.audit(reports=self.reports,media=self.media,
                           max_samples=2,read_budget=1024*1024,
                           seconds=10,week=202646)
            restore.assert_not_called()
        self.assertFalse(result["global_backup_approved"])
        self.assertEqual(0,result["temp_restore_passed"])

    def test_full_fresh_hash_required_before_restore(self):
        self.manifest("Fotos_Bilder")
        with patch.object(r.bv,"proof_existing",return_value={
            "status":"FRESH_THREE_MEDIA_SHA256_MATCH_USB_UNQUALIFIED","bytes_read":300
        }),patch.object(r.bv,"temp_restore_from_toshiba",return_value={
            "status":"TEMPORARY_FILE_RESTORED_AND_REHASHED","bytes":100}) as restore:
            result=r.audit(reports=self.reports,media=self.media,
                           max_samples=2,read_budget=1024*1024,
                           seconds=10,week=202646)
            self.assertEqual(1,restore.call_count)
        self.assertEqual(1,result["temp_restore_passed"])
        self.assertFalse(result["global_deletion_approved"])

    def test_limits_and_private_report(self):
        for kwargs in ({"max_samples":6},{"read_budget":33*1024*1024},
                       {"seconds":71}):
            with self.assertRaises(ValueError):
                r.audit(media={},reports=self.reports,**kwargs)
        x=r.audit(media={},reports=self.reports,max_samples=1)
        r.write(x,self.reports)
        for name in ("originale_schutzprüfung.json","originale_schutzprüfung.html"):
            p=self.reports/name
            self.assertTrue(p.exists())
            self.assertEqual(0o600,p.stat().st_mode&0o777)

    def test_never_say_manifest_count_equals_verified_file_count(self):
        self.manifest("Fotos_Bilder")
        result=r.audit(media=self.media,reports=self.reports,max_samples=1,
                       read_budget=1024*1024,seconds=5,week=202646)
        self.assertTrue(result["manifest_coverage"]["Fotos_Bilder"]
                        ["matching_manifest_entries"]>=1)
        self.assertEqual(0,result["temp_restore_passed"])
        self.assertFalse(result["global_migration_approved"])


if __name__=="__main__":
    unittest.main()
