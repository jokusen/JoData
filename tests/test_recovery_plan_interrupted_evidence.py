import hashlib
import json
import unittest

from jodata.recovery_plan import recovery_plan


class InterruptedEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.original = 'a' * 64
        self.event = {'event': 'INTENT', 'manifest_sha256': self.original, 'index': 0}
        self.journal = self.encode(self.event)
        self.events = [self.event.copy()]
        self.plan = {'schema': 'jodata-duplicate-recovery-v1',
                     'original_manifest_sha256': self.original,
                     'entries': [{'index': 0, 'intent_sha256': self.digest(self.journal)}]}

    @staticmethod
    def encode(record):
        return (json.dumps(record) + '\n').encode()

    @staticmethod
    def digest(raw):
        return hashlib.sha256(raw).hexdigest()

    def validate(self, raw=None):
        if raw is None:
            raw = json.dumps(self.plan).encode()
        return recovery_plan(raw, self.digest(raw), self.original, [{}, {}],
                             lambda pin, index: (self.journal, self.events))

    def reject_pinned_journal(self, journal):
        self.journal = journal
        self.plan['entries'][0]['intent_sha256'] = self.digest(journal)
        with self.assertRaisesRegex(ValueError, 'RECOVERY_INTENT_CHANGED'):
            self.validate()

    def test_stale_manifest_even_with_matching_digest_and_events(self):
        stale = dict(self.event, manifest_sha256='b' * 64)
        self.events = [stale]
        self.reject_pinned_journal(self.encode(stale))

    def test_wrong_or_missing_identity_in_both_sources(self):
        for record in (dict(self.event, index=1), dict(self.event, index=False),
                       dict(self.event, index=0.0), {'event': 'INTENT', 'index': 0},
                       {'event': 'INTENT', 'manifest_sha256': self.original}):
            with self.subTest(record=record):
                self.events = [record]
                self.reject_pinned_journal(self.encode(record))

    def test_loader_contradicts_pinned_bytes(self):
        for changes in ({'index': 1}, {'index': False}, {'manifest_sha256': 'b' * 64},
                        {'attempt': 2}):
            with self.subTest(changes=changes):
                self.events = [dict(self.event, **changes)]
                self.reject_pinned_journal(self.encode(self.event))

    def test_loader_hides_completed_or_repeated_attempt(self):
        for extra in ({'event': 'REMOVED'}, self.event):
            with self.subTest(extra=extra):
                self.reject_pinned_journal(self.encode(self.event) + self.encode(extra))

    def test_completed_bytes_reported_as_intent(self):
        self.reject_pinned_journal(self.encode(dict(self.event, event='REMOVED')))

    def test_duplicate_journal_keys(self):
        for prefix in (b'"event":"REMOVED",', b'"index":1,',
                       b'"manifest_sha256":"stale",'):
            with self.subTest(prefix=prefix):
                self.reject_pinned_journal(b'{' + prefix + self.encode(self.event)[1:])

    def test_duplicate_manifest_and_row_keys(self):
        raw = json.dumps(self.plan).encode()
        for ambiguous in (b'{"entries":[],' + raw[1:],
                          raw.replace(b'"index": 0', b'"index": 1, "index": 0'),
                          raw.replace(b'"intent_sha256":',
                                      b'"intent_sha256":"stale", "intent_sha256":')):
            with self.subTest(raw=ambiguous):
                with self.assertRaisesRegex(ValueError, 'RECOVERY_DUPLICATE_KEY'):
                    self.validate(ambiguous)

    def test_malformed_pinned_evidence(self):
        for journal in (b'', b'\xff', b'{', b'null', b'[]', self.encode(self.event) + b'\n'):
            with self.subTest(journal=journal):
                self.reject_pinned_journal(journal)

    def test_missing_bytes_or_malformed_loader_events(self):
        for prior, events in ((None, [self.event]), (self.journal, [{}]),
                              (self.journal, [None]), (self.journal, [self.event] * 2)):
            with self.subTest(prior=prior, events=events):
                self.journal, self.events = prior, events
                with self.assertRaisesRegex(ValueError, 'RECOVERY_INTENT_CHANGED'):
                    self.validate()

    def test_matching_extended_event_preserves_exact_grant(self):
        record = dict(self.event, attempt=1)
        self.events = [dict(reversed(list(record.items())))]
        self.journal = self.encode(record)
        self.plan['entries'][0]['intent_sha256'] = self.digest(self.journal)
        raw = json.dumps(self.plan).encode()
        self.assertEqual(self.validate(raw), {0: self.digest(raw)})
