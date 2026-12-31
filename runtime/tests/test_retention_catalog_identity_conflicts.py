"""Synthetic page identity conflicts, without filesystem access."""
import unittest
from unittest.mock import patch

import retention_catalog as catalog


def _row(path, role):
    return {"path": path, "role": role, "standalone_link": True,
            "allocated_bytes": 64}


def _group():
    return {"sha256": "a" * 64, "logical_bytes_each": 64,
            "files": [_row("/source.mp3", "source"),
                      _row("/keeper.mp3", "keeper")]}


def _review(groups, **kwargs):
    return catalog.review_page(
        groups, {"source": (None, None, 1), "keeper": (None, None, 2)},
        source_roles=("source",), keeper_roles=("keeper",), **kwargs)


class CatalogIdentityConflicts(unittest.TestCase):
    def assert_conflict(self, invalid):
        for groups in ([_group(), invalid], [invalid, _group()]):
            with self.subTest(invalid_first=groups[0] is invalid):
                with patch.object(catalog.retention_evidence, "matches",
                                  side_effect=AssertionError("unexpected evidence check")):
                    result = _review(groups, reference_probe=self.fail,
                                     history_lookup=self.fail, restore_lookup=self.fail)
                self.assertEqual(result["rows"], [])
                self.assertEqual(result["summary"]["skipped_groups"],
                                 {"INVALID_GROUP": 1, "PAGE_IDENTITY_CONFLICT": 1})
                self.assertEqual(result["summary"]["approved_reclaim_bytes"], 0)
                self.assertEqual(result["summary"]["data_action"], "NONE")
                self.assertIs(result["authorizes_deletion"], False)

    def test_content_identity_survives_invalid_files(self):
        for files in (None, [], [None, {}], [None] * (catalog.MAX_FILES + 1)):
            with self.subTest(files=files):
                self.assert_conflict(dict(_group(), files=files))

    def test_source_path_survives_invalid_content_identity(self):
        self.assert_conflict({"sha256": [], "logical_bytes_each": True,
                              "files": [_row("/source.mp3", "source"), None]})

    def test_keeper_path_survives_invalid_row_metadata(self):
        self.assert_conflict({"sha256": "b" * 64, "logical_bytes_each": 64,
                              "files": [{"path": "/keeper.mp3"}, {"path": []}]})

    def test_singleton_path_still_conflicts(self):
        self.assert_conflict({"files": [_row("/keeper.mp3", "keeper")]})

    def test_unrelated_invalid_groups_leave_review_intact(self):
        result = _review([_group(), {"sha256": "a" * 64, "logical_bytes_each": 65,
                                    "files": [{"path": "/other.mp3"}, None]},
                          {"sha256": "a" * 64, "logical_bytes_each": 64.0,
                           "files": [{"path": "/./source.mp3"}, {"path": []}]}])
        self.assertEqual(result["summary"]["skipped_groups"], {"INVALID_GROUP": 2})
        self.assertEqual(len(result["rows"]), 1)
        self.assertEqual(result["summary"]["approved_reclaim_bytes"], 0)
        self.assertIs(result["authorizes_deletion"], False)
