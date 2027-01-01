"""Synthetic, byte-bound recovery chains without filesystem authority."""
import hashlib
import json
import unittest

from jodata.recovery_plan import recovery_plan


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class RepeatedRecoveryPlanTests(unittest.TestCase):
    def setUp(self):
        self.original=digest(b'original')
        self.entries=[{},{}]
        self.journals={}
        self.attempts={}
        self.previous=None

    def intent(self,attempt,index):
        event={'event':'INTENT','manifest_sha256':attempt,'index':index}
        raw=(json.dumps(event,sort_keys=True)+'\n').encode()
        self.journals[attempt,index]=(raw,[event])
        return digest(raw)

    def manifest(self,indices):
        chained=self.previous is not None
        obj={'schema':'jodata-duplicate-recovery-v2' if chained else 'jodata-duplicate-recovery-v1',
             'original_manifest_sha256':self.original,'entries':[]}
        if chained:
            obj['previous_recovery_sha256']=self.previous
        for i in indices:
            attempt=self.attempts.get(i,self.original)
            row={'index':i,'intent_sha256':self.intent(attempt,i)}
            if chained:
                row['attempt_sha256']=attempt
            obj['entries'].append(row)
        return obj

    def validate(self,obj):
        raw=json.dumps(obj,sort_keys=True).encode()
        return recovery_plan(raw,digest(raw),self.original,self.entries,
                             lambda p,i:self.journals[p,i],previous_pin=self.previous,
                             attempts=self.attempts)

    def grant(self,indices):
        selected=self.validate(self.manifest(indices))
        self.attempts.update(selected)
        self.previous=selected[indices[0]]
        return self.previous

    def test_three_interruptions_preserve_independent_attempts(self):
        first=self.grant([0,1])
        second=self.grant([0])
        self.assertEqual(self.attempts,{0:second,1:first})
        third=self.grant([1])
        self.assertEqual(self.attempts,{0:second,1:third})
        fourth=self.grant([0,1])
        self.assertEqual(self.attempts,{0:fourth,1:fourth})
        self.assertEqual(len({first,second,third,fourth}),4)

    def test_replaying_original_intent_after_recovery_is_rejected(self):
        self.grant([0])
        obj=self.manifest([0])
        obj['entries'][0].update(attempt_sha256=self.original,
                                 intent_sha256=self.intent(self.original,0))
        with self.assertRaisesRegex(ValueError,'RECOVERY_ATTEMPT'):
            self.validate(obj)

    def test_wrong_predecessor_and_v1_downgrade_are_rejected(self):
        self.grant([0])
        obj=self.manifest([0])
        obj['previous_recovery_sha256']=self.original
        with self.assertRaises(ValueError):
            self.validate(obj)
        obj.pop('previous_recovery_sha256')
        obj['schema']='jodata-duplicate-recovery-v1'
        obj['entries'][0].pop('attempt_sha256')
        with self.assertRaises(ValueError):
            self.validate(obj)

    def test_changed_bytes_and_completed_attempt_are_rejected(self):
        first=self.grant([0])
        obj=self.manifest([0])
        raw,events=self.journals[first,0]
        self.journals[first,0]=(b' '+raw,events)
        with self.assertRaisesRegex(ValueError,'RECOVERY_INTENT_CHANGED'):
            self.validate(obj)
        removed=dict(events[0],event='REMOVED',allocated_bytes=8)
        raw+=(json.dumps(removed)+'\n').encode()
        self.journals[first,0]=(raw,events+[removed])
        obj['entries'][0]['intent_sha256']=digest(raw)
        with self.assertRaisesRegex(ValueError,'RECOVERY_INTENT_CHANGED'):
            self.validate(obj)

    def test_duplicate_indices_and_boolean_event_index_fail_closed(self):
        first=self.grant([0])
        obj=self.manifest([0,0])
        with self.assertRaisesRegex(ValueError,'RECOVERY_INDEX'):
            self.validate(obj)
        obj=self.manifest([0])
        raw,events=self.journals[first,0]
        self.journals[first,0]=(raw,[dict(events[0],index=False)])
        with self.assertRaisesRegex(ValueError,'RECOVERY_INTENT_CHANGED'):
            self.validate(obj)

    def test_later_grant_can_bind_an_untouched_original_index(self):
        first=self.grant([0])
        second=self.grant([1])
        self.assertEqual(self.attempts,{0:first,1:second})
