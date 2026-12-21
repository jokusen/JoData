"""JoData v1.0 – zusammengeführte, bewusst eingeschränkte Evidenz."""
from datetime import datetime,timezone,timedelta
import csv
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import autopilot
import data_central as c


class CentralTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name)
        self.root=self.base/"Privat/dings-Originalstruktur"
        self.root.mkdir(parents=True)
        self.reports=self.base/"berichte"
        self.reports.mkdir(mode=0o700)
        self.db=autopilot.database(self.base/"autopilot.sqlite3")
        self.addCleanup(self.db.close)
        self.photo=self.root/"foto.jpg"
        self.important=self.root/"JoStage_Show.qxw"
        self.photo.write_bytes(b"abc")
        self.important.write_bytes(b"show contents")
        autopilot.scan(self.db,[str(self.root)],max_files=20,max_seconds=5)

    def central(self,media=None):
        return c.build(self.db,reports=self.reports,media={} if media is None else media)

    def test_unknown_backup_is_not_claimed_missing(self):
        r=self.central()
        self.assertEqual(2,r["inventory"]["files"])
        self.assertEqual(0,r["evidence"]["current_source_and_2_copy_sha256_confirmed"])
        self.assertEqual(2,r["evidence"]["status_counts"][c.STATUS_UNKNOWN])
        self.assertFalse(r["global_backup_approved"])
        self.assertFalse(r["global_delete_approved"])

    def test_high_priority_is_brutto_only(self):
        r=self.central()
        self.assertEqual(1,r["priority"]["file_counts"]["P0"])
        self.assertEqual(1,r["priority"]["file_counts"]["P1"])
        total=self.photo.stat().st_size+self.important.stat().st_size
        self.assertEqual(total,r["capacity"]["high_priority_logical_bytes_unadjusted"])
        self.assertEqual(2*total,r["capacity"]["two_independent_additional_copies_scenario_bytes"])
        self.assertTrue(r["capacity"]["scenario_assumes_no_existing_backups_or_deduplication"])

    def test_fresh_classification_only_exact_source_path(self):
        with patch.object(c,"fresh_proofs_with_live_metadata",
                          return_value=({str(self.photo):{"verified_utc":c.now()}},{})):
            r=self.central()
        self.assertEqual(1,r["evidence"]["current_source_and_2_copy_sha256_confirmed"])
        self.assertEqual(1,r["evidence"]["status_counts"][c.STATUS_FRESH])
        self.assertEqual(1,r["evidence"]["status_counts"][c.STATUS_UNKNOWN])
        self.assertFalse(r["global_move_approved"])

    def test_old_three_copy_never_current_without_new_sha(self):
        with patch.object(c,"fresh_proofs_with_live_metadata",
                          return_value=({}, {str(self.photo):{"bytes":3}})):
            r=self.central()
        self.assertEqual(1,r["evidence"]["status_counts"][c.STATUS_OLD])
        self.assertEqual(0,r["evidence"]["current_source_and_2_copy_sha256_confirmed"])

    def test_historical_wd30_manifest_counts_separate(self):
        historical={"state":"TWO_INDEPENDENT_MANIFEST_PACKAGES_HASH_VERIFIED",
                    "summary":{"files":172,"unique_sha256_content_objects":83}}
        (self.reports/"joData_manifeste_ohne_neue_hardware_2026-11-14.json").write_text(
            json.dumps(historical))
        r=self.central()
        self.assertEqual(172,r["evidence"]["historical_WD30_manifest_entries_not_current_verification"])
        self.assertEqual(2,r["inventory"]["files"])
        self.assertEqual(0,r["evidence"]["current_source_and_2_copy_sha256_confirmed"])

    def test_volume_raw_free_is_not_backup_approval(self):
        media={"NVMe_OS":{"root":str(self.base),
                          "uuid":"test-nvme","read_only":False,"device":100},
               "SanDisk_RO":{"root":str(self.base),
                          "uuid":"test-ssd","read_only":True,"device":200}}
        r=self.central(media)
        self.assertGreater(r["capacity"]["volumes"][0]["raw_available_bytes"],0)
        self.assertEqual(0,r["capacity"]["confirmed_authorized_safe_new_backup_bytes"])
        self.assertTrue(all(not v["qualified_new_backup_target"]
                            for v in r["capacity"]["volumes"]))

    def test_bad_proof_or_stale_timestamp_fails(self):
        self.assertFalse(c.recent((datetime.now(timezone.utc)-timedelta(days=9)).isoformat()))
        self.assertFalse(c.recent("not-an-iso-time"))
        forged={"policy":"UNRECOGNIZED","results":[{"status":c.STATUS_FRESH}]}
        self.assertEqual({},c.valid_fresh_triple(forged,{}))
        same_device={
            key:{"root":str(self.base),"uuid":key,"device":1,
                 "read_only":key=="SanDisk_RO"}
            for key in ("NVMe_OS","SanDisk_RO","WD1003")}
        fresh,historic=c.fresh_proofs_with_live_metadata(
            reports=self.reports,media=same_device)
        self.assertEqual({},fresh)
        self.assertEqual({},historic)

    def test_reports_private_one_row_per_indexed_file(self):
        r=self.central()
        c.write(r,reports=self.reports)
        for filename in ("zentrale.html","zentrale_status.json","schutzstatus_dateien.csv"):
            f=self.reports/filename
            self.assertTrue(f.exists())
            self.assertEqual(0o600,f.stat().st_mode&0o777)
        with (self.reports/"schutzstatus_dateien.csv").open(newline="") as f:
            rows=list(csv.reader(f))
        self.assertEqual(3,len(rows))
        self.assertIn("Quelldatei",rows[0])
        self.assertFalse(json.loads((self.reports/"zentrale_status.json").read_text())
                         ["global_delete_approved"])
        self.assertIn("Keine automatischen Kopien",
                      (self.reports/"zentrale.html").read_text())

    def test_central_links_local_evidence_when_present(self):
        self.reports.joinpath('katalogsuche.html').touch(mode=0o600)
        self.reports.joinpath('Analysepilot_2026-11-27.json').touch(mode=0o600)
        result=self.central()
        c.write(result,reports=self.reports)
        page=self.reports.joinpath('zentrale.html').read_text()
        self.assertIn('href="katalogsuche.html"',page)
        self.assertIn('href="Analysepilot_2026-11-27.json"',page)

    def test_refresh_streams_legacy_csv_and_does_not_retain_rows(self):
        expected=self.central()
        c.write(expected,reports=self.reports)
        target=self.reports/"schutzstatus_dateien.csv"
        original=target.read_bytes()
        with patch.object(c,"build",wraps=c.build) as build:
            status=c.refresh(self.db,reports=self.reports,media={})
        self.assertEqual(2,status["file_count"])
        self.assertTrue(callable(build.call_args.kwargs["row_sink"]))
        self.assertEqual(original,target.read_bytes())
        self.assertEqual(0o600,target.stat().st_mode&0o777)
        payload=json.loads((self.reports/"zentrale_status.json").read_text())
        self.assertNotIn("file_level_rows",payload)
        self.assertEqual(expected["top_review"],payload["top_review"])

    def test_live_overview_reuses_only_finished_matching_generation(self):
        first = c.refresh_overview(self.db,reports=self.reports,media={})
        self.assertEqual(2,first["file_count"])
        with patch.object(c.protection,"classify",side_effect=AssertionError("unexpected full pass")):
            second = c.refresh_overview(self.db,reports=self.reports,media={})
        self.assertEqual(1,second["closed_scopes_reused"])
        self.assertFalse((self.reports/"schutzstatus_dateien.csv").exists())
        with self.db:
            self.db.execute("UPDATE scopes SET generation=generation+1,state='SCANNING',finished=NULL")
        third = c.refresh_overview(self.db,reports=self.reports,media={})
        self.assertEqual(0,third["file_count"])
        self.assertEqual(0,third["closed_scopes_reused"])

    def test_live_overview_failure_preserves_last_valid_report(self):
        c.refresh_overview(self.db,reports=self.reports,media={})
        target = self.reports/"zentrale_live.json"
        previous=target.read_bytes()
        import sqlite3
        with self.assertRaises(sqlite3.Error):
            c.refresh_overview(sqlite3.connect(":memory:"),reports=self.reports,media={})
        self.assertEqual(previous,target.read_bytes())
        failure=json.loads((self.reports/"zentrale_live_fehler.json").read_text())
        self.assertEqual("OperationalError",failure["error"])
        self.assertIn("utc",failure)

    def test_interrupted_refresh_keeps_complete_previous_csv(self):
        target=self.reports/"schutzstatus_dateien.csv"
        target.write_text("previous\n")

        def interrupted(*args, row_sink, **kwargs):
            row_sink(("partial",))
            raise OSError("fixture interruption")

        with patch.object(c,"build",side_effect=interrupted):
            with self.assertRaises(OSError):
                c.refresh(self.db,reports=self.reports,media={})
        self.assertEqual("previous\n",target.read_text())
        self.assertEqual([target],list(self.reports.iterdir()))


if __name__=="__main__":
    unittest.main()
