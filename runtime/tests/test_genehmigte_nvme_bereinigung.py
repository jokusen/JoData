import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import genehmigte_nvme_bereinigung as cleanup


class CleanupGateTests(unittest.TestCase):
    def test_low_reserve_does_not_execute_without_local_approval(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(
                cleanup.previous, "assert_identity") as identity:
            state, data = cleanup.run(Path(tmp), lambda: ("DONE", {"missing_bytes": 1234}))
            self.assertEqual(state, "WAIT_APPROVAL")
            self.assertEqual(data["missing_bytes"], 1234)
            identity.assert_not_called()

    def test_manifest_pins_protected_scope_and_two_distinct_keeper_paths(self):
        plan = {"source": str(Path(cleanup.previous._SITE["worker"]["home"])/"unrelated"), "copy_paths": {
                    "SanDisk_RO": str(Path(cleanup.backup_verify.MEDIA["SanDisk_RO"][0])/"keep"),
                    "WD1003": str(Path(cleanup.backup_verify.MEDIA["WD1003"][0])/"keep")},
                "bytes": 2, "sha256": "a"*64, "source_fingerprint":[1,2,3,4,5]}
        raw = json.dumps(plan).encode()
        with self.assertRaises(ValueError):
            cleanup.exact_plan(raw, hashlib.sha256(raw).hexdigest())
        raw = json.dumps({**plan, "source":str(cleanup.previous.ROOT / "candidate")}).encode()
        self.assertEqual(cleanup.exact_plan(raw, hashlib.sha256(raw).hexdigest())["bytes"], 2)


if __name__ == "__main__":
    unittest.main()
