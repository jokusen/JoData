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
