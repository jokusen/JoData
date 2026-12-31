import hashlib
import json
from pathlib import Path
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import autopilot
import backup_verify as b


class BackupVerifyTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name)
        self.root=self.base/"scope"
        self.root.mkdir()
        self.reports=self.base/"reports"
        self.reports.mkdir(mode=0o700)
        self.reports.chmod(0o700)
        self.db=autopilot.database(self.base/"catalog.sqlite3")
        self.addCleanup(self.db.close)

    def media(self, src, internal, usb, *, distinct=True):
        realdev=src.stat().st_dev
        # Fake IDs are for unit-test logic only. Live uses findmnt UUIDs
        # and true fstat device numbers.
        return {
            "WD30_RO":{"root":str(src),"uuid":"fake-src","device":realdev,
                       "role":"source"},
            "Toshiba_SATA":{"root":str(internal),"uuid":"fake-int",
                            "device":realdev+11 if distinct else realdev,
                            "role":"internal"},
            "WD20EARX_USB":{"root":str(usb),"uuid":"fake-usb",
                            "device":realdev+22 if distinct else realdev,
                            "role":"supplemental_unqualified"},
        }

    def test_bounded_real_hash_three_media_with_simulated_identity(self):
        src=self.base/"wd";internal=self.base/"toshiba";usb=self.base/"usb"
        for p in (src,internal,usb):
            p.mkdir()
            (p/"critical.db").write_bytes(b"TEST-CRITICAL-CONTENT")
        payload=b"TEST-CRITICAL-CONTENT"
        entry={"source":str(src/"critical.db"),
               "destinations":{"Toshiba_SATA":str(internal/"critical.db"),
                               "WD20EARX_USB":str(usb/"critical.db")},
               "sha256":hashlib.sha256(payload).hexdigest(),
               "bytes":len(payload)}
        media=self.media(src,internal,usb)
        original=b.checked_digest
        def fake_device_digest(path, root, size, deadline, device):
            return original(path,root,size,deadline,os.stat(root).st_dev)
        with patch.object(b,"checked_digest",side_effect=fake_device_digest):
            result=b.proof_existing(entry,media,__import__('time').monotonic()+10,4096)
        self.assertEqual("FRESH_THREE_MEDIA_SHA256_MATCH_USB_UNQUALIFIED",result["status"])
        self.assertTrue(result["sha256_matches_manifest"])
        self.assertTrue(result["external_usb_not_qualified_as_only_long_term_backup"])
        self.assertEqual(payload,(src/"critical.db").read_bytes())

    def test_mismatched_usb_copy_fails_closed(self):
        src=self.base/"wd";internal=self.base/"toshiba";usb=self.base/"usb"
        for p in (src,internal,usb):p.mkdir()
        payload=b"AAA"
        for p in (src,internal): (p/"one.db").write_bytes(payload)
        (usb/"one.db").write_bytes(b"BBB")
        entry={"source":str(src/"one.db"),"destinations":{
            "Toshiba_SATA":str(internal/"one.db"),"WD20EARX_USB":str(usb/"one.db")},
            "sha256":hashlib.sha256(payload).hexdigest(),"bytes":3}
        original=b.checked_digest
        with patch.object(b,"checked_digest",side_effect=lambda path,root,size,deadline,dev:
                          original(path,root,size,deadline,os.stat(root).st_dev)):
            result=b.proof_existing(entry,self.media(src,internal,usb),
                                   __import__('time').monotonic()+10,4096)
        self.assertEqual("CONTENT_MISMATCH_NO_BACKUP_APPROVAL",result["status"])

    def test_same_physical_device_never_counts_as_independent(self):
        src=self.base/"wd";internal=self.base/"toshiba";usb=self.base/"usb"
        for p in (src,internal,usb):p.mkdir()
        entry={"source":str(src/"x"),"destinations":{"Toshiba_SATA":str(internal/"x"),
            "WD20EARX_USB":str(usb/"x")},"sha256":"0"*64,"bytes":1}
        result=b.proof_existing(entry,self.media(src,internal,usb,distinct=False),
                               __import__('time').monotonic()+10,4096)
        self.assertEqual("NOT_PHYSICALLY_DISTINCT",result["status"])

    def test_symlink_target_rejected_even_if_correct_bytes(self):
        outside=self.base/"secret"
        outside.write_bytes(b"important")
        self.root.joinpath("file").symlink_to(outside)
        with self.assertRaises((OSError,ValueError)):
            b.checked_digest(str(self.root/"file"),str(self.root),len(b"important"),
                             __import__('time').monotonic()+10,self.root.stat().st_dev)

    def test_no_parent_traversal_and_report_scoping(self):
        for value in ("../outside","/etc/passwd","folder/../else",""):
            self.assertFalse(b.rel_safe(value))
        self.assertTrue(b.rel_safe("sub/important.pdf"))
        self.assertFalse(b.within("/etc/passwd",str(self.root)))

    def test_audit_never_approves_deletion_without_matching_manifests(self):
        (self.root/"JoStage.qxw").write_text("active original")
        autopilot.scan(self.db,[str(self.root)],max_files=30,max_seconds=10)
        with patch.object(b,"manifest_records",return_value=[]):
            report=b.audit(self.db,reports=self.reports,media={},
                           max_current=4,max_archives=1,seconds=5)
        self.assertEqual([],report["archived_p0_samples"])
        self.assertFalse(report["backup_approved"])
        self.assertFalse(report["deletion_approved"])

    def test_manifest_requires_known_status_and_expected_roots(self):
        src=self.base/"wd";internal=self.base/"to";usb=self.base/"us"
        for x in (src,internal,usb):x.mkdir()
        m=b.MANIFESTS
        filename=next(iter(m))
        payload={"state":"UNVERIFIED","source":str(src),"destinations":{
            "Toshiba_SATA":str(internal),"WD20EARX_USB":str(usb)},
            "manifest":[{"relative_path":"important.db","bytes":10,
                         "sha256":"c"*64}]}
        (self.reports/filename).write_text(json.dumps(payload))
        valid={"WD30_RO":{"root":str(src)},
               "Toshiba_SATA":{"root":str(internal)},
               "WD20EARX_USB":{"root":str(usb)}}
        self.assertEqual([],b.manifest_records(reports=self.reports,verified=valid))
        payload["state"]=m[filename]
        (self.reports/filename).write_text(json.dumps(payload))
        self.assertEqual(1,len(b.manifest_records(reports=self.reports,verified=valid)))

    def test_temporary_restore_round_trip_without_named_file(self):
        internal=self.base/"toshiba"
        internal.mkdir()
        payload=b"RESTORE PROBE"*256
        target=internal/"data.db"
        target.write_bytes(payload)
        entry={"source":str(self.root/"data.db"),
               "destinations":{"Toshiba_SATA":str(target)},
               "bytes":len(payload),"sha256":hashlib.sha256(payload).hexdigest()}
        # Synthetic different st_dev for unit tests only; live checks actual UUID
        # and three separate real filesystems.
        m={"Toshiba_SATA":{"root":str(internal),
            "device":internal.stat().st_dev+42,"uuid":"test"}}
        from enrich import open_checked as real_open
        def mocked_open(root,path,device,size,mtime):
            return real_open(root,path,internal.stat().st_dev,size,mtime)
        original_files=set(self.reports.iterdir())
        with patch.object(b.enrich,"open_checked",side_effect=mocked_open):
            result=b.temp_restore_from_toshiba(entry,m,
                 __import__('time').monotonic()+10,reports=self.reports)
        self.assertEqual("TEMPORARY_FILE_RESTORED_AND_REHASHED",result["status"])
        self.assertEqual(len(payload),result["bytes"])
        self.assertFalse(result["restored_persistently"])
        self.assertEqual(result["copy_path"],str(target))
        self.assertEqual(result["copy_sha256"],entry["sha256"])
        self.assertEqual(result["copy_uuid"],"test")
        self.assertEqual(result["copy_fingerprint"][1],target.stat().st_ino)
        self.assertEqual(original_files,set(self.reports.iterdir()))
        self.assertEqual(payload,target.read_bytes())

    def test_temporary_restore_rejects_bad_expected_digest(self):
        internal=self.base/"toshiba"
        internal.mkdir()
        target=internal/"x.db"
        target.write_bytes(b"test restored contents")
        entry={"source":str(self.root/"x.db"),
               "destinations":{"Toshiba_SATA":str(target)},
               "bytes":target.stat().st_size,"sha256":"0"*64}
        m={"Toshiba_SATA":{"root":str(internal),
            "device":internal.stat().st_dev+12,"uuid":"test"}}
        from enrich import open_checked as real_open
        def mocked_open(root,path,device,size,mtime):
            return real_open(root,path,internal.stat().st_dev,size,mtime)
        with patch.object(b.enrich,"open_checked",side_effect=mocked_open):
            result=b.temp_restore_from_toshiba(entry,m,
                 __import__('time').monotonic()+10,reports=self.reports)
        self.assertEqual("RESTORED_HASH_MISMATCH",result["status"])
        self.assertEqual([],list(self.reports.iterdir()))

    def test_restore_not_attempted_on_unapproved_source(self):
        media={"Toshiba_SATA":{"root":str(self.root),
               "device":self.root.stat().st_dev}}
        # Same device as reports; must not be regarded as a distinct restore test.
        entry={"bytes":4,"destinations":{"Toshiba_SATA":str(self.root/"x")},
               "sha256":"0"*64}
        result=b.temp_restore_from_toshiba(entry,media,
                __import__('time').monotonic()+10,reports=self.reports)
        self.assertEqual("RESTORE_MEDIA_SEPARATION_FAILED",result["status"])

    def test_report_private_and_contains_no_release(self):
        report={"generated_utc":"now","policy":b.GUARD,
                "current_p0_checked":[],"archived_p0_samples":[],
                "counts":{"current":{},"archive":{}},"backup_approved":False}
        b.write_report(report,self.reports)
        for name in ("schutzkopien_stichprobe.json","schutzkopien_stichprobe.html"):
            p=self.reports/name
            self.assertEqual(0o600,p.stat().st_mode&0o777)
        self.assertFalse(json.loads((self.reports/"schutzkopien_stichprobe.json").read_text())
                         ["backup_approved"])

    def test_proof_existing_budget_and_offline_media(self):
        src=self.base/"wd";internal=self.base/"toshiba";usb=self.base/"usb"
        for p in (src,internal,usb):p.mkdir()
        media=self.media(src,internal,usb)
        entry={"source":str(src/"a.db"),"destinations":{
            "Toshiba_SATA":str(internal/"a.db"),"WD20EARX_USB":str(usb/"a.db")},
            "sha256":"a"*64,"bytes":10}
        deadline=__import__('time').monotonic()+10
        res_budget=b.proof_existing(entry,media,deadline,29)
        self.assertEqual("BUDGET_SKIPPED",res_budget["status"])
        self.assertEqual(0,res_budget["bytes_read"])
        oversized=dict(entry,bytes=b.MAX_SINGLE+1)
        res_big=b.proof_existing(oversized,media,deadline,b.MAX_SINGLE*10)
        self.assertEqual("BUDGET_SKIPPED",res_big["status"])
        incomplete={k:v for k,v in media.items() if k!="WD20EARX_USB"}
        res_off=b.proof_existing(entry,incomplete,deadline,1024)
        self.assertEqual("MEDIA_OFFLINE_OR_UUID_CHANGED",res_off["status"])
        self.assertEqual(0,res_off["bytes_read"])

    def test_proof_existing_timeout_tracks_partial_bytes_read(self):
        src=self.base/"wd";internal=self.base/"toshiba";usb=self.base/"usb"
        for p in (src,internal,usb):p.mkdir()
        media=self.media(src,internal,usb)
        entry={"source":str(src/"a.db"),"destinations":{
            "Toshiba_SATA":str(internal/"a.db"),"WD20EARX_USB":str(usb/"a.db")},
            "sha256":"a"*64,"bytes":16}
        calls=0
        def flaky_digest(path,root,size,deadline,device):
            nonlocal calls
            calls+=1
            if calls==2:
                raise TimeoutError("deadline")
            return ("a"*64,(1,2,16,0,0))
        with patch.object(b,"checked_digest",side_effect=flaky_digest):
            res=b.proof_existing(entry,media,__import__('time').monotonic()+10,1024)
        self.assertEqual("NOT_VERIFIED_TimeoutError",res["status"])
        self.assertEqual(16,res["bytes_read"])

    def test_manifest_filters_invalid_entries_and_normalizes_sha256(self):
        src=self.base/"wd";internal=self.base/"to";usb=self.base/"us"
        for x in (src,internal,usb):x.mkdir()
        filename=next(iter(b.MANIFESTS))
        valid={"WD30_RO":{"root":str(src)},
               "Toshiba_SATA":{"root":str(internal)},
               "WD20EARX_USB":{"root":str(usb)}}
        payload={
            "state":b.MANIFESTS[filename],
            "source":str(src),
            "destinations":{"Toshiba_SATA":str(internal),"WD20EARX_USB":str(usb)},
            "sha256_manifest":[
                {"relative_path":"../escape","bytes":10,"sha256":"a"*64},
                {"relative_path":"zero.db","bytes":0,"sha256":"a"*64},
                {"relative_path":"huge.db","bytes":b.MAX_SINGLE+1,"sha256":"a"*64},
                {"relative_path":"badhex.db","bytes":10,"sha256":"g"*64},
                {"relative_path":"short.db","bytes":10,"sha256":"a"*63},
                {"relative_path":"sub/ok.db","bytes":10,"sha256":"A"*64},
            ],
        }
        (self.reports/filename).write_text(json.dumps(payload),encoding="utf-8")
        records=b.manifest_records(reports=self.reports,verified=valid)
        self.assertEqual(1,len(records))
        self.assertEqual("a"*64,records[0]["sha256"])
        self.assertEqual(str(src/"sub/ok.db"),records[0]["source"])
        (self.reports/filename).write_text("{invalid json",encoding="utf-8")
        self.assertEqual([],b.manifest_records(reports=self.reports,verified=valid))

    def test_temp_restore_eligibility_and_dir_guards(self):
        internal=self.base/"toshiba"
        internal.mkdir()
        target=internal/"x.db"
        target.write_bytes(b"DATA")
        entry={"source":str(self.root/"x.db"),
               "destinations":{"Toshiba_SATA":str(target),"SanDisk_RO":str(target)},
               "bytes":4,"sha256":hashlib.sha256(b"DATA").hexdigest()}
        deadline=__import__('time').monotonic()+10
        sandisk={"SanDisk_RO":{"root":str(internal),"device":internal.stat().st_dev+5,"read_only":False}}
        self.assertEqual("RESTORE_NOT_ELIGIBLE",
            b.temp_restore_from_toshiba(entry,sandisk,deadline,reports=self.reports,
                                        source_role="SanDisk_RO")["status"])
        media={"Toshiba_SATA":{"root":str(internal),"device":internal.stat().st_dev+5}}
        self.assertEqual("RESTORE_NOT_ELIGIBLE",
            b.temp_restore_from_toshiba(entry,media,deadline,reports=self.reports,
                                        source_role="WD20EARX_USB")["status"])
        self.assertEqual("RESTORE_NOT_ELIGIBLE",
            b.temp_restore_from_toshiba(dict(entry,bytes=0),media,deadline,
                                        reports=self.reports)["status"])
        self.assertEqual("RESTORE_NOT_ELIGIBLE",
            b.temp_restore_from_toshiba(entry,media,deadline,reports=self.reports,
                                        max_size_bytes=8*1024*1024+1)["status"])
        open_dir=self.base/"open_reports"
        open_dir.mkdir(mode=0o755)
        open_dir.chmod(0o755)
        self.assertEqual("RESTORE_MEDIA_SEPARATION_FAILED",
            b.temp_restore_from_toshiba(entry,media,deadline,reports=open_dir)["status"])
        link_dir=self.base/"link_reports"
        link_dir.symlink_to(self.reports)
        self.assertEqual("RESTORE_PRIVATE_DIR_UNAVAILABLE",
            b.temp_restore_from_toshiba(entry,media,deadline,reports=link_dir)["status"])
        outside_entry=dict(entry,destinations={"Toshiba_SATA":str(self.base/"outside.db")})
        self.assertEqual("RESTORE_SOURCE_REJECTED",
            b.temp_restore_from_toshiba(outside_entry,media,deadline,
                                        reports=self.reports)["status"])

    def test_temp_restore_rejects_expired_deadline_and_size_change(self):
        internal=self.base/"toshiba"
        internal.mkdir()
        target=internal/"x.db"
        target.write_bytes(b"ABCD")
        media={"Toshiba_SATA":{"root":str(internal),
               "device":internal.stat().st_dev+15,"uuid":"test"}}
        entry={"source":str(self.root/"x.db"),
               "destinations":{"Toshiba_SATA":str(target)},
               "bytes":4,"sha256":hashlib.sha256(b"ABCD").hexdigest()}
        from enrich import open_checked as real_open
        def mocked_open(root,path,device,size,mtime):
            return real_open(root,path,internal.stat().st_dev,size,mtime)
        with patch.object(b.enrich,"open_checked",side_effect=mocked_open):
            res_timeout=b.temp_restore_from_toshiba(
                entry,media,__import__('time').monotonic()-1,reports=self.reports)
            self.assertEqual("RESTORE_NOT_VERIFIED_TimeoutError",res_timeout["status"])
            self.assertEqual(0,res_timeout["bytes"])
            res_size=b.temp_restore_from_toshiba(
                dict(entry,bytes=5),media,__import__('time').monotonic()+10,
                reports=self.reports)
            self.assertEqual("RESTORE_NOT_VERIFIED_ValueError",res_size["status"])

    def test_audit_rejects_invalid_bounds(self):
        for kwargs in (
            {"max_current":-1},
            {"max_current":13},
            {"max_archives":5},
            {"seconds":0},
            {"seconds":61},
            {"budget_bytes":0},
            {"budget_bytes":96*1024*1024+1},
        ):
            with self.assertRaises(ValueError):
                b.audit(self.db,reports=self.reports,media={},**kwargs)

    def test_no_link_dir_rejects_relative_and_symlink_paths(self):
        self.assertFalse(b.no_link_dir("relative/path"))
        real_dir=self.base/"real_dir"
        real_dir.mkdir()
        self.assertTrue(b.no_link_dir(str(real_dir)))
        link_dir=self.base/"sym_dir"
        link_dir.symlink_to(real_dir)
        self.assertFalse(b.no_link_dir(str(link_dir)))

    def test_report_escapes_html_in_filenames_and_statuses(self):
        report={
            "generated_utc":"2026-01-01T00:00:00+00:00",
            "policy":b.GUARD,
            "current_p0_checked":[{"source":"/x/<script>.db","status":"<bad>"}],
            "archived_p0_samples":[],
            "counts":{"current":{},"archive":{}},
            "backup_approved":False,
        }
        b.write_report(report,self.reports)
        page=(self.reports/"schutzkopien_stichprobe.html").read_text(encoding="utf-8")
        self.assertNotIn("<script>",page)
        self.assertIn("&lt;script&gt;.db",page)
        self.assertIn("&lt;bad&gt;",page)


if __name__=="__main__":
    unittest.main()
