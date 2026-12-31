"""Preserve consistent keeper dependencies and hold ambiguous identities."""
import unittest
from dataclasses import replace
from jodata.retention_policy import Decision, assess, review_batch
from test_retention_policy_identity_conflicts import _candidate


class RetentionIdentityConsistencyTests(unittest.TestCase):
    def test_matching_source_keeper_domain_protects_keeper_only(self):
        dependent = _candidate('one')
        keeper = replace(_candidate(dependent.keepers[0].key), domain=dependent.keepers[0].domain)
        for page in ((dependent, keeper), (keeper, dependent)):
            result = review_batch(page)
            self.assertEqual(result[page.index(dependent)], assess(dependent))
            self.assertEqual(result[page.index(keeper)].reason, 'PAGE_IDENTITY_CONFLICT')
            self.assertEqual(sum(r.potential_bytes for r in result), 100)

    def test_invalid_source_evidence_with_matching_domain_holds_dependent(self):
        dependent = _candidate('one')
        keeper = replace(_candidate(dependent.keepers[0].key), domain=dependent.keepers[0].domain, allocated_bytes=0)
        first, second = review_batch((dependent, keeper))
        self.assertEqual(first.reason, 'PAGE_IDENTITY_CONFLICT')
        self.assertEqual(first.potential_bytes, 0)
        self.assertEqual(second, assess(keeper))

    def test_malformed_keeper_list_still_reserves_known_identity(self):
        item = _candidate('one')
        other = _candidate('two')
        invalid = replace(other, keepers=[replace(other.keepers[0], key=item.key)])
        first, second = review_batch((item, invalid))
        self.assertEqual(first.reason, 'PAGE_IDENTITY_CONFLICT')
        self.assertEqual(first.potential_bytes, 0)
        self.assertEqual(second, assess(invalid))

    def test_unbounded_keeper_evidence_holds_page_without_truncating(self):
        item = _candidate('one')
        other = _candidate('two')
        invalid = replace(other, keepers=other.keepers * 17)
        first, second = review_batch((item, invalid))
        self.assertEqual(first.decision, Decision.NEEDS_PROOF)
        self.assertEqual(first.potential_bytes, 0)
        self.assertEqual(second, assess(invalid))

if __name__ == '__main__':
    unittest.main()
