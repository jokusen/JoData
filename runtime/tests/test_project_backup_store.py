import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import project_backup_store as backup


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.source = self.base / "source"
        self.source.mkdir()
        self.store = self.base / "store"

    def write(self, name, data=b"first"):
        path = self.source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def finish(self, **kw):
        for _ in range(50):
            state, progress = backup.run_slice(self.source, self.store, "test", {}, **kw)
            if state == "DONE":
                return progress
            self.assertEqual("CONTINUE", state, progress)
        self.fail("backup never completed")

    def test_restore_compares_all_files_and_second_generation_deduplicates(self):
        self.write("a.txt", b"one")
        self.write("nested/b.txt", b"two")
        first = self.finish(max_files=1)
        manifest_path = self.store / first["manifest"]
        original = manifest_path.read_bytes()
        result = backup.restore_verify(self.store, manifest_path)
        self.assertEqual(2, result["files"])
        self.assertEqual(6, result["bytes"])
        again = self.finish(max_files=1)
        self.assertEqual(first["manifest"], again["manifest"])
        self.write("a.txt", b"new")
        (self.source / "nested/b.txt").unlink()
        second = self.finish(max_files=1)
        self.assertNotEqual(first["manifest"], second["manifest"])
        self.assertEqual(original, manifest_path.read_bytes())
        self.assertEqual(3, len(list((self.store / "objects").iterdir())))
        self.assertEqual(2, len(backup.list_manifests(self.store, "test")))
        self.assertEqual(1, backup.restore_verify(self.store, self.store / second["manifest"])["files"])

    def test_checkpoint_survives_without_caller_progress(self):
        for number in range(3):
            self.write(f"{number}.txt", str(number).encode())
        state, progress = backup.run_slice(self.source, self.store, "test", {}, max_files=1)
        self.assertEqual("CONTINUE", state)
        self.assertEqual(1, progress["captured"])
        self.assertEqual(3, self.finish(max_files=1)["files"])

    def test_same_size_corruption_never_passes_restore_or_new_capture(self):
        self.write("a.txt", b"12345")
        result = self.finish()
        manifest = self.store / result["manifest"]
        obj = next((self.store / "objects").iterdir())
        obj.write_bytes(b"xxxxx")
        with self.assertRaises((ValueError, OSError)):
            backup.restore_verify(self.store, manifest)
        state, result = backup.run_slice(self.source, self.store, "test", {})
        self.assertEqual("RETRY", state)
        self.assertEqual(1, len(backup.list_manifests(self.store, "test")))

    def test_source_change_resets_listing_then_retry_can_finish(self):
        self.write("a", b"old")
        self.write("b", b"safe")
        state, _ = backup.run_slice(self.source, self.store, "test", {}, max_files=1)
        self.assertEqual("CONTINUE", state)
        self.write("a", b"new")
        for _ in range(6):
            state, progress = backup.run_slice(self.source, self.store, "test", {}, max_files=1)
            if state == "RETRY":
                break
        self.assertEqual("RETRY", state)
        self.assertEqual([], backup.list_manifests(self.store, "test"))
        self.assertEqual(2, self.finish(max_files=1)["files"])

    def test_symlink_is_explicit_partial_coverage_and_never_followed(self):
        self.write("a", b"safe")
        outside = self.base / "outside"
        outside.write_bytes(b"secret")
        try:
            os.symlink(outside, self.source / "link")
        except OSError:
            self.skipTest("symlink creation unavailable")
        result = self.finish()
        self.assertEqual("PARTIAL", result["coverage"])
        self.assertEqual(1, result["skipped_symlinks"])
        self.assertEqual(1, result["files"])

    def test_excluded_basename_and_relative_prefix_are_reported(self):
        self.write("keep/a.txt")
        self.write("nested/.venv/file")
        self.write("runtime/private/file")
        self.write("runtime/public/file")
        result = self.finish(exclusions=(".venv", "runtime/private"))
        self.assertEqual(2, result["files"])
        self.assertEqual(2, result["excluded_entries"])
        self.assertEqual("PARTIAL", result["coverage"])

    def test_oversize_file_waits_until_caller_increases_budget(self):
        self.write("a", b"12345")
        state, result = backup.run_slice(self.source, self.store, "test", {}, max_bytes=4)
        self.assertEqual("WAIT_RESOURCES", state)
        self.assertEqual(5, result["required_bytes"])
        self.assertEqual(1, self.finish(max_bytes=8)["files"])

    def test_unsafe_manifest_paths_cannot_escape_restore(self):
        self.write("a")
        result = self.finish()
        data = json.loads((self.store / result["manifest"]).read_text())
        data["files"][0]["path"] = "../escape"
        bad = self.store / "bad.json"
        bad.write_text(json.dumps(data))
        with self.assertRaises((ValueError, OSError)):
            backup.restore_verify(self.store, bad)
        self.assertFalse((self.base / "escape").exists())

    def test_nested_or_symlink_store_and_unsafe_project_are_rejected(self):
        self.write("a")
        with self.assertRaises(ValueError):
            backup.run_slice(self.source, self.source / "store", "test", {})
        with self.assertRaises(ValueError):
            backup.run_slice(self.source, self.store, "../escape", {})
        target = self.base / "target"
        target.mkdir()
        try:
            os.symlink(target, self.store, target_is_directory=True)
        except OSError:
            self.skipTest("symlink creation unavailable")
        with self.assertRaises(ValueError):
            backup.run_slice(self.source, self.store, "test", {})

    def test_unreadable_subdirectory_cannot_publish_incomplete_snapshot(self):
        self.write("readable", b"public")
        self.write("private/hidden", b"private")
        original = os.scandir

        def guarded(path):
            if Path(path) == self.source / "private":
                raise PermissionError("test directory denied")
            return original(path)

        with mock.patch.object(backup.os, "scandir", guarded):
            state, progress = backup.run_slice(self.source, self.store, "test", {})
        self.assertEqual("RETRY", state)
        self.assertEqual("PermissionError", progress["error"])
        self.assertEqual([], backup.list_manifests(self.store, "test"))


if __name__ == "__main__":
    unittest.main()
