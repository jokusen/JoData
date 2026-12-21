import copy,json,os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from jodata.site_config import load,validate,local

def fixture():
    return {"schema":"jodata-site-v1","default_roots":["/fixture/input"],
            "organize_tool":"/fixture/bin/tool","forbidden_scan_roots":["/","/fixture"],
            "volume_targets":{"A":"/fixture"},
            "media":{"source":["/fixture","synthetic-a","active"],"keeper":["/keeper","synthetic-b","protected"]},
            "source_roots":{"source":["/fixture/input"]},"audit_roots":["/fixture/input"],
            "nvme_serial":"synthetic-serial","legacy":{"project":"/fixture/code",
              "root":"/fixture/input","host":"synthetic-host","uid":1234,"pin":"a"*64}}

class SiteConfigTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name);self.path=self.root/"site.json"
        self.path.write_text(json.dumps(fixture()));self.path.chmod(0o600)
    def test_exact_values(self):self.assertEqual(load(self.path),fixture())
    def test_missing_no_defaults(self):
        with self.assertRaises(FileNotFoundError):load(self.root/"missing")
    def test_public_file_rejected(self):
        self.path.chmod(0o644)
        with self.assertRaisesRegex(ValueError,"SITE_PRIVATE_FILE"):load(self.path)
    def test_link_rejected(self):
        link=self.root/"alias";link.symlink_to(self.path)
        with self.assertRaises(OSError):load(link)
    def test_hardlink_rejected(self):
        os.link(self.path,self.root/"alias")
        with self.assertRaisesRegex(ValueError,"SITE_PRIVATE_FILE"):load(self.path)
    def test_invalid_source_role(self):
        c=fixture();c["source_roots"]={"unknown":["/fixture/input"]}
        with self.assertRaisesRegex(ValueError,"SITE_SOURCE"):validate(c)
    def test_outside_media(self):
        c=fixture();c["source_roots"]={"source":["/other"]}
        with self.assertRaisesRegex(ValueError,"SITE_SOURCE"):validate(c)
    def test_traversal(self):
        c=fixture();c["default_roots"]=["/fixture/../other"]
        with self.assertRaisesRegex(ValueError,"SITE_PATHS"):validate(c)
    def test_missing_root_protection(self):
        c=fixture();c["forbidden_scan_roots"]=["/fixture"]
        with self.assertRaisesRegex(ValueError,"SITE_SCAN_POLICY"):validate(c)
    def test_duplicate_keys(self):
        self.path.write_text('{"schema":"x","schema":"y"}')
        with self.assertRaisesRegex(ValueError,"SITE_DUPLICATE_KEY"):load(self.path)
    def test_no_unknown_keys(self):
        c=fixture();c["extra"]=True
        with self.assertRaisesRegex(ValueError,"SITE_SCHEMA"):validate(c)
    def test_writable_parent_rejected(self):
        self.root.chmod(0o770)
        with self.assertRaisesRegex(ValueError,"SITE_DIRECTORY"):load(self.path)
    def test_one_process_snapshot(self):
        local.cache_clear()
        self.addCleanup(local.cache_clear)
        with patch("jodata.site_config.load",side_effect=[fixture(),RuntimeError("unexpected second load")]) as reader:
            self.assertEqual(local(),fixture())
            self.assertEqual(local(),fixture())
            reader.assert_called_once()
            self.assertEqual(reader.call_args.args[0].parts[-2:],("berichte","site-config.local.json"))

    def worker_fixture(self):
        c=fixture()
        c["schema"]="jodata-site-v2"
        c["worker"]={k:"/fixture/"+k for k in (
            "home","reports","historical_manifests","private_origin",
            "control_owner_source","pack_rclone","oauth_config","oauth_rclone","reconstruct_source","cache_root")}
        c["worker"].update({k:["/fixture/"+k] for k in (
            "reconstruct_targets","music_roots","du_roots","du_detail")})
        c["worker"].update(intake="/fixture/input",compare_volumes={"source":["/fixture","synthetic-a"]},
            indexed_roots={"/fixture/input":"source"},drive_root_id="synthetic-folder",seagate_approval="synthetic-policy",
            device_serials={"source":"synthetic-source","keeper":"synthetic-keeper"},
            health_files={"system":"attrlog.test.nvme.csv","usb":"attrlog.test-usb.nvme.csv","sata":"attrlog.test.ata.csv"},
            passive_health_files={"source":"attrlog.source.ata.csv","keeper":"attrlog.keeper.ata.csv"},
            cycle7_frozen_pin="b"*64,large_reference_pin="c"*64)
        return c
    def test_worker_schema(self):
        c=self.worker_fixture()
        self.assertEqual(validate(c),c)
    def test_worker_missing_policy_fails(self):
        c=self.worker_fixture()
        del c["worker"]["seagate_approval"]
        with self.assertRaisesRegex(ValueError,"SITE_WORKER_SCHEMA"):validate(c)
    def test_worker_index_outside_source(self):
        c=self.worker_fixture()
        c["worker"]["indexed_roots"]={"/fixture/outside":"source"}
        with self.assertRaisesRegex(ValueError,"SITE_WORKER_INDEX_SCOPE"):validate(c)
    def test_worker_intake_outside_source(self):
        c=self.worker_fixture()
        c["worker"]["intake"]="/other"
        with self.assertRaisesRegex(ValueError,"SITE_WORKER_INTAKE_SCOPE"):validate(c)
    def test_worker_version_no_silent_fallback(self):
        c=self.worker_fixture();c["schema"]="jodata-site-v1"
        with self.assertRaisesRegex(ValueError,"SITE_SCHEMA"):validate(c)

    def test_worker_missing_device_identity(self):
        c=self.worker_fixture();del c["worker"]["device_serials"]["keeper"]
        with self.assertRaisesRegex(ValueError,"SITE_WORKER_SERIAL_SCOPE"):validate(c)
    def test_worker_health_traversal(self):
        c=self.worker_fixture();c["worker"]["health_files"]["system"]="../unsafe.csv"
        with self.assertRaisesRegex(ValueError,"SITE_WORKER_HEALTH"):validate(c)
    def test_worker_invalid_manifest_pin(self):
        c=self.worker_fixture();c["worker"]["cycle7_frozen_pin"]="not-a-digest"
        with self.assertRaisesRegex(ValueError,"SITE_WORKER_PIN"):validate(c)

    def test_worker_health_scope(self):
        c=self.worker_fixture();del c["worker"]["passive_health_files"]["keeper"]
        with self.assertRaisesRegex(ValueError,"SITE_WORKER_HEALTH_SCOPE"):validate(c)
