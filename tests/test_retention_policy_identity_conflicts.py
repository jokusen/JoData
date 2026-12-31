"""Synthetic regression tests for retention page identity conflicts."""
import unittest
from dataclasses import replace

from jodata.retention_policy import Candidate, Decision, Keeper, Kind, assess, review_batch


def _candidate(key):
    keepers = tuple(
        Keeper(key=f"{key}-{role}", domain=role, role=role,
               identity_current=True, recovery_verified=True, equivalent=True,
               best_version=True, permanent_target_verified=True)
        for role in ("primary", "backup")
    )
    return Candidate(
        key=key, domain="source", kind=Kind.MEDIA, allocated_bytes=100,
        source_identity_current=True, source_content_verified=True,
        independent_domains_verified=True, dependencies_checked=True,
        referenced=False, protected=False, policy_scope_confirmed=True,
        quality_comparison_verified=True, keepers=keepers, active_use=False)


class RetentionPageIdentityTests(unittest.TestCase):
    def assert_conflict(self, result):
        self.assertEqual(result.decision, Decision.NEEDS_PROOF)
        self.assertEqual(result.reason, "PAGE_IDENTITY_CONFLICT")
        self.assertEqual(result.potential_bytes, 0)

    def test_duplicate_source_with_invalid_evidence(self):
        item = _candidate("one")
        invalid = replace(_candidate("two"), key=item.key, allocated_bytes=0)
        for page in ((item, invalid), (invalid, item)):
            with self.subTest(first_valid=page[0] is item):
                results = review_batch(page)
                self.assert_conflict(results[page.index(item)])
                self.assertEqual(results[page.index(invalid)], assess(invalid))

    def test_invalid_keeper_evidence_still_reserves_identity(self):
        item = _candidate("one")
        other = _candidate("two")
        keeper = replace(other.keepers[0], key=item.key, domain="")
        invalid = replace(other, keepers=(keeper,))
        first, second = review_batch((item, invalid))
        self.assert_conflict(first)
        self.assertEqual(second, assess(invalid))
        self.assertEqual(second.reason, "INVALID_EVIDENCE")

    def test_source_keeper_overlap_holds_both_items(self):
        first = _candidate("one")
        second = _candidate(first.keepers[0].key)
        for page in ((first, second), (second, first)):
            for result in review_batch(page):
                self.assert_conflict(result)

    def test_shared_keeper_holds_only_affected_items(self):
        first = _candidate("one")
        second = _candidate("two")
        second = replace(second, keepers=(first.keepers[0], second.keepers[1]))
        independent = _candidate("three")
        for item in (first, second, independent):
            self.assertEqual(assess(item).decision, Decision.REVIEW_CANDIDATE)
        results = review_batch((first, independent, second))
        self.assert_conflict(results[0])
        self.assertEqual(results[1], assess(independent))
        self.assertEqual(results[1].potential_bytes, 100)
        self.assert_conflict(results[2])

    def test_conflicts_preserve_existing_hold_decisions(self):
        item = _candidate("one")
        for held in (replace(item, protected=True), replace(item, referenced=True),
                     replace(item, active_use=True), replace(item, active_use=None)):
            with self.subTest(reason=assess(held).reason):
                first, second = review_batch((item, held))
                self.assert_conflict(first)
                self.assertEqual(second, assess(held))

    def test_malformed_identity_does_not_create_placeholder_collision(self):
        item = _candidate("invalid")
        malformed = replace(_candidate("two"), key=[], keepers=None)
        self.assertEqual(review_batch((item, malformed, None)),
                         (assess(item), assess(malformed), assess(None)))

    def test_page_limits_remain_enforced(self):
        self.assertEqual(review_batch(()), ())
        for page in ([], (None,) * 257):
            with self.assertRaisesRegex(ValueError, "PAGE_LIMIT"):
                review_batch(page)
