import hashlib
import json
import unittest
from jodata.recovery_plan import recovery_plan


class RecoveryPlanTests(unittest.TestCase):
    def setUp(self):
        self.original = 'a' * 64
        self.entries = [{}, {}]
        self.event = {'event': 'INTENT', 'manifest_sha256': self.original, 'index': 0}
        self.journal = (json.dumps(self.event)+'\n').encode()
        self.plan = {'schema': 'jodata-duplicate-recovery-v1',
                     'original_manifest_sha256': self.original,
                     'entries': [{'index': 0, 'intent_sha256': hashlib.sha256(self.journal).hexdigest()}]}
        self.events = [self.event]
    def loader(self, pin, index):
        self.assertEqual(pin, self.original)
        return (self.journal, self.events) if index == 0 else (None, None)
    def validate(self):
        raw = json.dumps(self.plan).encode()
        return recovery_plan(raw, hashlib.sha256(raw).hexdigest(), self.original, self.entries, self.loader)
    def test_exact_intent(self):
        raw=json.dumps(self.plan).encode()
        self.assertEqual(self.validate(), {0: hashlib.sha256(raw).hexdigest()})
    def test_wrong_hash(self):
        with self.assertRaisesRegex(ValueError, 'RECOVERY_PIN'):
            recovery_plan(b'{}', 'b'*64, self.original, self.entries, self.loader)
    def test_changed_original(self):
        self.plan['original_manifest_sha256'] = 'b'*64
        with self.assertRaisesRegex(ValueError, 'RECOVERY_SCOPE'):
            self.validate()
    def test_missing_intent(self):
        self.plan['entries'][0]['index'] = 1
        with self.assertRaisesRegex(ValueError, 'RECOVERY_INTENT_CHANGED'):
            self.validate()
    def test_duplicate_index(self):
        self.plan['entries'] *= 2
        with self.assertRaisesRegex(ValueError, 'RECOVERY_INDEX'):
            self.validate()
    def test_completed_attempt(self):
        self.events.append({'event':'REMOVED'})
        with self.assertRaisesRegex(ValueError, 'RECOVERY_INTENT_CHANGED'):
            self.validate()
    def test_journal_bytes_changed(self):
        self.journal += b'\n'
        with self.assertRaisesRegex(ValueError, 'RECOVERY_INTENT_CHANGED'):
            self.validate()
    def test_boolean_index_is_invalid(self):
        self.plan['entries'][0]['index'] = True
        with self.assertRaisesRegex(ValueError, 'RECOVERY_INDEX'):
            self.validate()
