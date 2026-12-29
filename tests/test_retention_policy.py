import unittest
from dataclasses import replace
from jodata.retention_policy import Candidate, Keeper, Kind, Decision, assess, review_batch


def keeper(key, domain, role, **kw):
    return Keeper(key, domain, role, **{
        "identity_current": True, "recovery_verified": True,
        "permanent_target_verified": True, "equivalent": True, "best_version": True, **kw})


def candidate(kind=Kind.MEDIA, **kw):
    return Candidate(**{
        "key": "extra", "domain": "disk0", "kind": kind, "allocated_bytes": 100,
        "source_identity_current": True, "source_content_verified": True,
        "independent_domains_verified": True, "dependencies_checked": True,
        "active_use": False, "referenced": False, "protected": False, "policy_scope_confirmed": True,
        "quality_comparison_verified": True, "superseded_export": True,
        "archive_key_access_confirmed": True, "keepers": (
            keeper("best", "disk1", "primary"), keeper("backup", "disk2", "backup")),
        **kw})


class RetentionPolicyTests(unittest.TestCase):
    def assert_hold(self, c):
        result = assess(c)
        self.assertNotEqual(result.decision, Decision.REVIEW_CANDIDATE)
        self.assertEqual(result.potential_bytes, 0)

    def test_active_or_unobservable_source(self):
        for active in (True, None, 0, "no"):
            self.assert_hold(candidate(active_use=active))
        self.assertEqual(assess(candidate(active_use=True)).decision, Decision.KEEP)

    def test_temporary_or_unknown_keeper_cannot_count(self):
        c = candidate()
        for i in range(2):
            for flag in (False, None, 1):
                copies = list(c.keepers)
                copies[i] = replace(copies[i], permanent_target_verified=flag)
                self.assert_hold(replace(c, keepers=tuple(copies)))

    def test_media_review(self):
        r = assess(candidate())
        self.assertEqual(r.decision, Decision.REVIEW_CANDIDATE)
        self.assertEqual(r.potential_bytes, 100)
        self.assertFalse(hasattr(r, "authorized"))

    def test_personal_requires_two_backups(self):
        c = candidate(Kind.PERSONAL)
        self.assert_hold(c)
        self.assertEqual(assess(replace(c, keepers=c.keepers + (
            keeper("backup2", "disk3", "backup"),))).decision, Decision.REVIEW_CANDIDATE)

    def test_two_mounts_same_domain_are_one_backup(self):
        c = candidate(Kind.PERSONAL)
        self.assert_hold(replace(c, keepers=c.keepers + (keeper("backup2", "disk2", "backup"),)))

    def test_backup_cannot_share_primary_domain(self):
        c = candidate()
        self.assert_hold(replace(c, keepers=(c.keepers[0], replace(c.keepers[1], domain="disk1"))))

    def test_missing_source_and_dependency_proofs(self):
        for name in ("source_identity_current", "source_content_verified",
                     "independent_domains_verified", "dependencies_checked",
                     "policy_scope_confirmed", "quality_comparison_verified"):
            with self.subTest(name=name):
                self.assert_hold(replace(candidate(), **{name: False}))

    def test_protected_and_referenced(self):
        for name in ("protected", "referenced"):
            self.assertEqual(assess(replace(candidate(), **{name: True})).decision, Decision.KEEP)

    def test_unproven_remaining_copy(self):
        c = candidate()
        for name in ("identity_current", "recovery_verified", "equivalent", "best_version"):
            with self.subTest(name=name):
                self.assert_hold(replace(c, keepers=(c.keepers[0], replace(c.keepers[1], **{name: False}))))

    def test_unknown_protection_or_class(self):
        for c in (candidate(protected=None), candidate(referenced=None),
                  candidate(Kind.UNCLASSIFIED), candidate(protected=0)):
            self.assert_hold(c)
        self.assertEqual(assess(candidate(protected=None)).reason, "PROTECTION_OR_REFERENCE_UNKNOWN")
        self.assertEqual(assess(candidate(Kind.UNCLASSIFIED)).reason, "DATA_CLASS_UNKNOWN")

    def test_only_copy(self):
        self.assert_hold(candidate(keepers=()))

    def test_database_current_and_history(self):
        c = candidate(Kind.OLD_DATABASE_EXPORT, keepers=(
            keeper("current", "disk0", "current_database", equivalent=False),
            keeper("archive", "remote1", "historical_archive")))
        self.assertEqual(assess(c).decision, Decision.REVIEW_CANDIDATE)
        for name in ("superseded_export", "archive_key_access_confirmed"):
            self.assert_hold(replace(c, **{name: False}))
        self.assert_hold(replace(c, keepers=c.keepers[:1]))
        self.assert_hold(replace(c, keepers=c.keepers[1:]))
        self.assert_hold(replace(c, keepers=(c.keepers[0], replace(c.keepers[1], domain="disk0"))))
        self.assert_hold(replace(c, keepers=(c.keepers[0], replace(c.keepers[1], equivalent=False))))

    def test_no_alias_or_duplicate_keeper(self):
        c = candidate()
        self.assert_hold(replace(c, keepers=(c.keepers[0], replace(c.keepers[1], key="extra"))))
        self.assert_hold(replace(c, keepers=(c.keepers[0], replace(c.keepers[1], key="best"))))

    def test_unknown_and_malformed_evidence(self):
        for c in (None, {}, candidate(kind="media"), candidate(allocated_bytes=True),
                  candidate(allocated_bytes=-1), candidate(key="/real/path"),
                  candidate(source_content_verified=1), candidate(keepers=[1]),
                  candidate(keepers=(keeper("best", "disk1", "unknown"),))):
            self.assert_hold(c)

    def test_overlap_protects_keeper(self):
        a = candidate()
        b = candidate(key="best", domain="disk1", keepers=(
            keeper("other", "disk3", "primary"), keeper("otherbackup", "disk4", "backup")))
        result = review_batch((a, b))
        self.assertEqual(result[0].decision, Decision.REVIEW_CANDIDATE)
        self.assertEqual(result[1].reason, "PAGE_IDENTITY_CONFLICT")
        self.assertEqual(sum(r.potential_bytes for r in result), 100)

    def test_duplicate_candidate_and_page_bound(self):
        c = candidate()
        self.assertEqual(sum(r.potential_bytes for r in review_batch((c, c))), 0)
        self.assertEqual(review_batch(()), ())
        for invalid in ([c], (c,) * 257):
            with self.assertRaises(ValueError):
                review_batch(invalid)


if __name__ == "__main__":
    unittest.main()
