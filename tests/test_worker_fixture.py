import json
import tempfile
import unittest
from pathlib import Path
from jodata.site_config import load, validate
from worker_fixture import fixture


class WorkerFixtureTests(unittest.TestCase):
    def test_complete_site_config(self):
        with tempfile.TemporaryDirectory() as temp:
            config=fixture(Path(temp))
            self.assertEqual(validate(config),config)
            self.assertEqual(len(config["media"]),7)
            self.assertEqual(len(config["worker"]["device_serials"]),6)
            self.assertEqual(len(config["worker"]["passive_health_files"]),7)
    def test_all_paths_confined_to_fixture(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            config=fixture(root)
            def visit(value):
                if isinstance(value,dict):
                    for key,item in value.items():
                        visit(key);visit(item)
                elif isinstance(value,list):
                    for item in value:visit(item)
                elif isinstance(value,str) and value.startswith("/") and value!="/":
                    self.assertTrue(Path(value).is_relative_to(root))
            visit(config)
    def test_private_roundtrip_without_real_media(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            config=fixture(root)
            policy=root/"site.json"
            policy.write_text(json.dumps(config));policy.chmod(0o600)
            self.assertEqual(load(policy),config)
            self.assertFalse(any(Path(v[0]).exists() for v in config["media"].values()))
