"""Oversized catalog groups must not hide possible path conflicts."""
import unittest
from unittest.mock import patch

import retention_catalog as catalog
from test_retention_catalog_identity_conflicts import _group, _review, _row


class UnboundedCatalogIdentities(unittest.TestCase):
    def assert_uncertain_page(self, invalid):
        for groups in ([_group(), invalid], [invalid, _group()]):
            with self.subTest(invalid_first=groups[0] is invalid):
                with patch.object(catalog.retention_evidence, 'matches',
                                  side_effect=AssertionError('unexpected evidence check')):
                    result = _review(groups, reference_probe=self.fail,
                                     history_lookup=self.fail, restore_lookup=self.fail)
                self.assertEqual(result['rows'], [])
                self.assertEqual(result['summary']['skipped_groups'],
                                 {'INVALID_GROUP': 1, 'PAGE_IDENTITY_UNBOUNDED': 1})
                self.assertEqual(result['summary']['catalog_allocated_bytes_upper_bound'], 0)
                self.assertEqual(result['summary']['approved_reclaim_bytes'], 0)
                self.assertEqual(result['summary']['data_action'], 'NONE')
                self.assertIs(result['authorizes_deletion'], False)

    def test_overlap_beyond_the_file_limit_is_not_ignored(self):
        self.assert_uncertain_page({'sha256': 'b'*64, 'logical_bytes_each': 64,
            'files': [None]*catalog.MAX_FILES + [_row('/keeper.mp3', 'keeper')]})

    def test_unbounded_invalid_identity_holds_other_candidates(self):
        self.assert_uncertain_page({'sha256': None, 'logical_bytes_each': True,
            'files': [None]*(catalog.MAX_FILES+1)})

    def test_oversize_group_is_not_traversed(self):
        marker = {'path': '/unbounded-entry'}
        original = catalog._valid_path
        def checked(row):
            if row is marker:
                raise AssertionError('unbounded group traversed')
            return original(row)
        with patch.object(catalog, '_valid_path', side_effect=checked):
            self.assert_uncertain_page({'files': [marker]*(catalog.MAX_FILES+1)})
