"""Synthetic regression tests for missing and stale keeper evidence."""
import unittest
from dataclasses import replace

from jodata.retention_policy import Decision, Kind, assess, review_batch
from test_retention_policy import candidate, keeper


class RetentionBackupEvidenceTests(unittest.TestCase):
    def test_missing_or_stale_required_copy(self):
        media = candidate()
        personal = candidate(Kind.PERSONAL, keepers=media.keepers + (
            keeper("second", "disk3", "backup"),))
        database = candidate(Kind.OLD_DATABASE_EXPORT, keepers=(
            keeper("current", "disk0", "current_database", equivalent=False),
            keeper("history", "disk4", "historical_archive")))
        for item in (media, personal, database):
            self.assertEqual(assess(item).decision, Decision.REVIEW_CANDIDATE)
            for index, copy in enumerate(item.keepers):
                for field in ("identity_current", "recovery_verified",
                              "permanent_target_verified"):
                    with self.subTest(kind=item.kind, key=copy.key, field=field):
                        copies = list(item.keepers)
                        copies[index] = replace(copy, **{field: False})
                        held = replace(item, keepers=tuple(copies))
                        result = assess(held)
                        self.assertEqual(result.decision, Decision.NEEDS_PROOF)
                        self.assertEqual(result.potential_bytes, 0)
                        self.assertEqual(review_batch((held,)), (result,))

    def test_matching_domain_cannot_override_missing_source_proof(self):
        dependent = candidate()
        independent = candidate(key="unrelated", keepers=(
            keeper("independent-primary", "disk5", "primary"),
            keeper("independent-backup", "disk6", "backup")))
        for copy in dependent.keepers:
            source = candidate(key=copy.key, domain=copy.domain, keepers=())
            for field in ("source_identity_current", "source_content_verified"):
                uncertain = replace(source, **{field: False})
                for page in ((dependent, uncertain, independent),
                             (uncertain, independent, dependent)):
                    with self.subTest(role=copy.role, field=field, first=page[0].key):
                        results = review_batch(page)
                        held = results[page.index(dependent)]
                        self.assertEqual(held.decision, Decision.NEEDS_PROOF)
                        self.assertEqual(held.reason, "PAGE_IDENTITY_CONFLICT")
                        self.assertEqual(held.potential_bytes, 0)
                        self.assertEqual(results[page.index(uncertain)], assess(uncertain))
                        self.assertEqual(results[page.index(independent)], assess(independent))
                        self.assertEqual(sum(r.potential_bytes for r in results), 100)

    def test_verified_keeper_need_not_be_a_review_candidate(self):
        dependent = candidate()
        backup = dependent.keepers[1]
        source = candidate(key=backup.key, domain=backup.domain, keepers=())
        self.assertEqual(assess(source).decision, Decision.NEEDS_PROOF)
        self.assertEqual(review_batch((dependent, source)),
                         (assess(dependent), assess(source)))

    def test_stale_protected_keeper_preserves_keep_decision(self):
        dependent = candidate()
        backup = dependent.keepers[1]
        source = candidate(key=backup.key, domain=backup.domain, keepers=(),
                           protected=True, source_identity_current=False)
        first, second = review_batch((dependent, source))
        self.assertEqual(first.decision, Decision.NEEDS_PROOF)
        self.assertEqual(second.decision, Decision.KEEP)
        self.assertEqual(first.potential_bytes + second.potential_bytes, 0)


if __name__ == "__main__":
    unittest.main()
