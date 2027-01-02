import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

import autopilot
import daueraufgaben as tasks
import retention_catalog as catalog


class RetentionCatalogTests(unittest.TestCase):
    def item(self, role, name="track.flac", **changes):
        return dict(role=role, path="/" + role + "/" + name,
                    allocated_bytes=100, standalone_link=True) | changes

    def group(self, *files, digest="a" * 64):
        return dict(files=list(files), sha256=digest, logical_bytes_each=100)

    def review(self, groups, **devices):
        live = {r: (Path("/" + r), "id-" + r, d) for r, d in devices.items()}
        return catalog.review_page(groups, live, source_roles=tasks.REVIEW_SOURCE_ROLES,
                                   keeper_roles=tasks.REVIEW_KEEPER_ROLES)

    def test_metadata_only_is_never_recovery_or_scope_proof(self):
        r = self.review([self.group(self.item("NVMe_OS"), self.item("WD1003"),
                                    self.item("Toshiba_SATA"))],
                        NVMe_OS=1, WD1003=2, Toshiba_SATA=3)
        row = r["rows"][0]
        self.assertEqual(row["category_hint"], "media")
        self.assertEqual(row["observed_other_devices"], 2)
        self.assertFalse(row["category_confirmed"])
        self.assertEqual(row["decision"], "NEEDS_PROOF")
        self.assertIn("FRESH_CONTENT", row["missing_proofs"])
        self.assertIn("REMAINING_RECOVERY_PROOF", row["missing_proofs"])
        self.assertIn("BEST_VERSION_AND_RECORDING_IDENTITY", row["missing_proofs"])
        self.assertEqual(r["summary"]["catalog_allocated_bytes_upper_bound"], 100)
        self.assertEqual(r["summary"]["verified_review_bytes"], 0)
        self.assertEqual(r["summary"]["approved_reclaim_bytes"], 0)
        self.assertFalse(r["authorizes_deletion"])

    def test_personal_and_unknown_class(self):
        r = self.review([self.group(self.item("NVMe_OS", "photo.jpg"),
                                    self.item("WD1003", "photo.jpg")),
                         self.group(self.item("NVMe_OS", "a.pdf"),
                                    self.item("WD1003", "a.mp4"), digest="b"*64),
                         self.group(self.item("NVMe_OS", "state.sqlite3"),
                                    self.item("WD1003", "state.sqlite3"), digest="c"*64)],
                        NVMe_OS=1, WD1003=2)
        self.assertEqual([x["category_hint"] for x in r["rows"]],
                         ["personal", "unclassified", "unclassified"])
        self.assertTrue(all(x["decision"] == "NEEDS_PROOF" for x in r["rows"]))

    def test_same_device_and_unqualified_keeper(self):
        for role, device in (("WD1003", 1), ("WD20EARX_USB", 2)):
            with self.subTest(role=role):
                r = self.review([self.group(self.item("NVMe_OS"), self.item(role))],
                                **{"NVMe_OS": 1, role: device})
                self.assertEqual(r["rows"], [])
                self.assertEqual(r["summary"]["catalog_allocated_bytes_upper_bound"], 0)

    def test_excluded_source_and_hardlink(self):
        for a,b in ((self.item("SanDisk_RO"), self.item("WD1003")),
                    (self.item("NVMe_OS", standalone_link=False), self.item("WD1003"))):
            self.assertEqual(self.review([self.group(a,b)], NVMe_OS=1, WD1003=2,
                                         SanDisk_RO=3)["rows"], [])

    def test_source_priority_one_row_per_group(self):
        r = self.review([self.group(self.item("Toshiba_SATA", allocated_bytes=900),
                                    self.item("NVMe_OS"), self.item("NVMe_OS","big.flac",allocated_bytes=200),
                                    self.item("WD1003"))],
                        NVMe_OS=1, Toshiba_SATA=2, WD1003=3)
        self.assertEqual(len(r["rows"]), 1)
        self.assertEqual(r["rows"][0]["source_role"], "NVMe_OS")
        self.assertEqual(r["rows"][0]["catalog_allocated_bytes"], 200)

    def test_conflicting_groups_not_counted(self):
        a = self.group(self.item("NVMe_OS"), self.item("WD1003"))
        b = self.group(self.item("NVMe_OS"), self.item("Toshiba_SATA"), digest="b"*64)
        for groups in ([a,a], [a,b]):
            r = self.review(groups,NVMe_OS=1,WD1003=2,Toshiba_SATA=3)
            self.assertEqual(r["rows"], [])
            self.assertEqual(r["summary"]["skipped_groups"]["PAGE_IDENTITY_CONFLICT"],2)

    def test_malformed_and_bounds(self):
        invalid = [None, self.group(self.item("NVMe_OS",allocated_bytes=True), self.item("WD1003")),
                   self.group(self.item("NVMe_OS",path="/bad/../a"), self.item("WD1003")),
                   self.group(*([self.item("NVMe_OS")] * 121))]
        r = self.review(invalid, NVMe_OS=1, WD1003=2)
        self.assertEqual(r["summary"]["skipped_groups"]["INVALID_GROUP"],4)
        with self.assertRaises(ValueError):
            self.review([None]*241)

    def test_report_contains_no_paths_or_permission(self):
        a = self.item("NVMe_OS", "private.flac")
        r = self.review([self.group(a, self.item("WD1003"))], NVMe_OS=1,WD1003=2)
        self.assertNotIn(a["path"], json.dumps(r))
        self.assertEqual(r["rows"][0]["candidate_key"],
                         hashlib.sha256(a["path"].encode()).hexdigest())
        self.assertEqual(r["summary"]["data_action"], "NONE")

    def test_existing_catalog_job_publishes_review_without_changing_old_batches(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            data = b"synthetic content"
            digest = hashlib.sha256(data).hexdigest()
            reports = directory / "reports"
            reports.mkdir(mode=0o700)
            live = {}
            rows = {}
            db = autopilot.database(directory / "catalog.sqlite3")
            try:
                tasks.space_optimizer.setup(db)
                db.execute("CREATE INDEX dauer_size ON files(size)")
                for role, device in (("NVMe_OS",1),("WD1003",2),("Toshiba_SATA",3)):
                    root = directory / role
                    root.mkdir()
                    path = root / "track.flac"
                    path.write_bytes(data)
                    s = path.stat()
                    rows[str(path)] = (path, s)
                    live[role] = (root, "id-"+role, device)
                    db.execute("INSERT INTO scopes VALUES(?,?,1,'now',NULL,'COMPLETE',0)",
                               (str(root), device))
                    db.execute("INSERT INTO files VALUES(?,?,1,?,?,?,?)",
                               (str(path),str(root),len(data),s.st_mtime_ns,"track.flac","Audio"))
                    db.execute("""INSERT INTO space_hash_evidence VALUES(?,?,?,?,?,?,?,?,?,?,?,strftime('%Y-%m-%dT%H:%M:%S+00:00','now'))""",
                               (str(path),str(root),device,s.st_ino,len(data),s.st_mtime_ns,
                                s.st_ctime_ns,s.st_blocks*512,s.st_nlink,None,digest))
                db.commit()

                def opened(root, path, device, size, mtime):
                    p, s = rows[path]
                    return os.open(p, os.O_RDONLY), SimpleNamespace(
                        st_dev=device, st_ino=s.st_ino, st_size=s.st_size,
                        st_mtime_ns=s.st_mtime_ns, st_ctime_ns=s.st_ctime_ns,
                        st_nlink=s.st_nlink, st_blocks=s.st_blocks)

                with patch.object(tasks, "confirmed_media", return_value=live), patch.object(
                    tasks, "NVME_DATA_ROOTS", (str(live["NVMe_OS"][0]),)), patch.object(
                    tasks.enrich, "open_checked", side_effect=opened), patch.object(
                    tasks.autopilot, "REPORTS", reports), patch.object(
                    tasks, "analysis_pressure_reason", return_value="TEST_DEFER"):
                    state, progress = tasks.duplicate_plan(db, {})
                    self.assertEqual(state, "DONE")
                    result = json.loads((reports/"dubletten_dauerbetrieb.json").read_text())
                    self.assertEqual(result["planning_version"], 8)
                    self.assertEqual(result["priority_review_batches"], [])
                    self.assertEqual(result["review_candidate_count"], 1)
                    self.assertEqual(result["review_batches"],
                                     tasks.duplicate_review_batches(result["groups"], live))
                    self.assertEqual(progress["retention_review"]["review_rows"],1)
                    self.assertEqual(progress["retention_review"]["reused_source_hash_observations"],1)
                    self.assertEqual(progress["retention_review"]["rows_with_observed_matching_copy"],1)
                    self.assertEqual(progress["retention_review"]["verified_review_bytes"],0)
                    self.assertEqual(progress["approved_reclaim_bytes"],0)
                    self.assertFalse(result["retention_review"]["authorizes_deletion"])
                    self.assertTrue(all(p.read_bytes()==data for p,s in rows.values()))
                    self.assertEqual(set(x.name for x in reports.iterdir()),
                                     {"dubletten_dauerbetrieb.json"})
            finally:
                db.close()
