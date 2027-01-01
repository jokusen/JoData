"""Synthetic regressions for combining V7 source validation and digest reuse."""
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import project_backup_jobs as jobs
import project_backup_store as engine


class LayoutReconciliationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.store = Path(temporary.name).resolve()
        (self.store / "objects").mkdir()
        self.data = b"abcdefghij"
        self.digest = hashlib.sha256(self.data).hexdigest()
        self.original = self.store / "objects" / self.digest
        self.original.write_bytes(self.data)
        self.manifest = {"files": [
            {"path": "one.bin", "size": len(self.data), "sha256": self.digest},
            {"path": "two.bin", "size": len(self.data), "sha256": self.digest},
        ]}

    def test_same_content_keeps_both_recipes_and_one_chunk_set(self):
        with patch.object(jobs, "STORE", self.store):
            result = jobs.cloud_layout(self.manifest, limit=4)
        self.assertEqual(len(result["files"]), 3)
        recipes = result["original_file_recipes"]
        self.assertEqual([recipe["path"] for recipe in recipes], ["one.bin", "two.bin"])
        for recipe in recipes:
            self.assertEqual(b"".join((self.store / "objects" / chunk["sha256"]).read_bytes()
                                      for chunk in recipe["chunks"]), self.data)
        self.assertEqual(self.original.read_bytes(), self.data)

    def test_identical_replacement_of_source_is_not_accepted(self):
        write = engine._write
        replaced = False

        def replace_then_write(path, data, **kwargs):
            nonlocal replaced
            if not replaced:
                replacement = self.original.with_name("test-replacement")
                replacement.write_bytes(self.data)
                replacement.replace(self.original)
                replaced = True
            return write(path, data, **kwargs)

        with patch.object(jobs, "STORE", self.store), patch.object(engine, "_write", side_effect=replace_then_write):
            with self.assertRaisesRegex(ValueError, "original object changed"):
                jobs.cloud_layout(self.manifest, limit=4)
        self.assertTrue(replaced)
        self.assertEqual(self.original.read_bytes(), self.data)


if __name__ == "__main__":
    unittest.main()
