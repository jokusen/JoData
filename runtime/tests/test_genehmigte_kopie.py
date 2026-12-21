import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from genehmigte_kopie import exact_plan, publish


class ApprovedTransferTests(unittest.TestCase):
    def test_pin_binds_exact_source_and_relative_target(self):
        plan = {"source_role":"NVMe_OS", "source_uuid":"a", "source":"/scope/a",
                "target_role":"Toshiba_SATA", "target_uuid":"b", "relative_target":"test/file",
                "bytes":0, "sha256":hashlib.sha256(b"").hexdigest()}
        data = json.dumps(plan).encode()
        self.assertEqual(exact_plan(data, hashlib.sha256(data).hexdigest()), plan)
        modified = json.dumps({**plan, "relative_target": "path/../escape"}).encode()
        with self.assertRaises(ValueError):
            exact_plan(modified, hashlib.sha256(data).hexdigest())
        with self.assertRaises(ValueError):
            exact_plan(modified, hashlib.sha256(modified).hexdigest())

    def test_publish_readback_and_replay_never_overwrites(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target"
            target.mkdir()
            source = root / "file"
            source.write_bytes(b"JoData fixture")
            st = source.stat()
            digest = hashlib.sha256(source.read_bytes()).hexdigest()

            def action(*, valid=True):
                return publish(root, source, st.st_dev, st.st_mtime_ns, target,
                               target.stat().st_dev, ("isolated", "copy"), st.st_size,
                               digest, lambda: valid)

            self.assertEqual(action(valid=False)[0], "WAIT_MEDIA")
            self.assertFalse((target / "isolated").exists())
            self.assertEqual(action()[0], "DONE")
            self.assertEqual((target / "isolated/copy").read_bytes(), source.read_bytes())
            self.assertTrue(action()[1]["existing_verified_destination"])
            (target / "isolated/copy").write_bytes(b"a different file")
            self.assertEqual(action()[0], "WAIT_PROOF")
            self.assertEqual((target / "isolated/copy").read_bytes(), b"a different file")

    def test_restarts_with_verified_partial_and_rejects_incomplete_partial(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            source.write_bytes(b"abcdef")
            st = source.stat()
            digest = hashlib.sha256(source.read_bytes()).hexdigest()
            target = root / "other"
            target.mkdir()
            final = target / "name"
            partial = target / "name.jodata-partial"
            partial.write_bytes(b"abc")
            args = (root, source, st.st_dev, st.st_mtime_ns, target, target.stat().st_dev,
                    ("name",), st.st_size, digest, lambda: True)
            self.assertEqual(publish(*args)[0], "WAIT_PROOF")
            self.assertFalse(final.exists())
            self.assertEqual(partial.read_bytes(), b"abc")
            partial.write_bytes(source.read_bytes())
            self.assertEqual(publish(*args)[0], "DONE")
            self.assertEqual(final.read_bytes(), b"abcdef")
            self.assertFalse(partial.exists())


if __name__ == "__main__":
    unittest.main()
