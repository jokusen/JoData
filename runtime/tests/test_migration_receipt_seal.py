import sqlite3,tempfile,unittest
from pathlib import Path
from unittest.mock import patch,Mock
import migration_hash as m
import migration_receipt_export as e
import migration_receipt_seal as s

P="A"*40
K="B"*40
PUBLIC=b"-----BEGIN PGP PUBLIC KEY BLOCK-----\nfixture\n-----END PGP PUBLIC KEY BLOCK-----\n"
def listing():
    return ("pub:u:255:22:111:1:0:::::scESC:\nfpr:::::::::"+P+":\nsub:u:255:18:222:1:0:::::e:\nfpr:::::::::"+K+":\n").encode()
class SealTests(unittest.TestCase):
    def setUp(self):
        db=sqlite3.connect(":memory:");self.addCleanup(db.close);m.setup(db)
        self.raw=e.capture(db,"a"*40)
        self.policy=dict(primary_fingerprint=P,encryption_fingerprint=K,public_key_sha256=s.digest(PUBLIC),offline_restore_verified=True)
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name)
    def run_seal(self,outputs):
        with patch.object(s.subprocess,"run",side_effect=[Mock(returncode=0,stdout=x) for x in outputs]) as runner:
            result=s.seal(self.raw,PUBLIC,self.policy,scratch=self.root)
            self.assertIn(K+"!",runner.call_args.args[0])
            self.assertEqual(list(self.root.iterdir()),[])
            return result
    def test_pinned_key_only_and_cipher_readback(self):
        cipher,r=self.run_seal([listing(),b"",listing(),b"",b"cipher"])
        self.assertFalse(r["external_verified"])
        verified=s.verify_download(cipher,r)
        self.assertTrue(verified["external_verified"])
        self.assertFalse(verified["offline_restore_verified"])
        self.assertTrue(s.verify_offline_restore(self.raw,verified)["isolated_restore_verified"])
    def test_wrong_recipient(self):
        with self.assertRaisesRegex(ValueError,"ENCRYPTION_KEY"):s.inspect_keys(listing(),P,"C"*40)
    def test_wrong_primary(self):
        with self.assertRaisesRegex(ValueError,"PRIMARY_KEY"):s.inspect_keys(listing(),"C"*40,K)
    def test_revoked_subkey(self):
        with self.assertRaisesRegex(ValueError,"ENCRYPTION_KEY"):s.inspect_keys(listing().replace(b"sub:u:",b"sub:r:"),P,K)
    def test_secret_records(self):
        with self.assertRaisesRegex(ValueError,"SECRET_KEY_NOT_ALLOWED"):s.inspect_keys(listing().replace(b"pub:",b"sec:"),P,K)
    def test_extra_primary(self):
        with self.assertRaisesRegex(ValueError,"PRIMARY_KEY"):s.inspect_keys(listing()+listing(),P,K)
    def test_enrollment_required(self):
        with self.assertRaisesRegex(ValueError,"OFFLINE_KEY_CUSTODY_REQUIRED"):s.validate_policy(PUBLIC,{**self.policy,"offline_restore_verified":False})
    def test_changed_public_key(self):
        with self.assertRaisesRegex(ValueError,"PUBLIC_KEY_HASH"):s.validate_policy(PUBLIC.replace(b"fixture",b"changed"),self.policy)
    def test_secret_armor_rejected(self):
        with self.assertRaisesRegex(ValueError,"PUBLIC_KEY_ARMOR"):s.validate_policy(PUBLIC.replace(b"PUBLIC",b"PRIVATE"),self.policy)
    def test_readback_tamper(self):
        cipher,r=self.run_seal([listing(),b"",listing(),b"",b"cipher"])
        with self.assertRaisesRegex(ValueError,"CIPHER_READBACK"):s.verify_download(b"tamper",r)
    def test_restore_binding(self):
        _,r=self.run_seal([listing(),b"",listing(),b"",b"cipher"])
        with self.assertRaisesRegex(ValueError,"RESTORE_BINDING"):s.verify_offline_restore(self.raw,{**r,"snapshot_sha256":"0"*64})
    def test_gpg_error_no_result(self):
        with patch.object(s.subprocess,"run",return_value=Mock(returncode=2,stdout=b"bad")):
            with self.assertRaisesRegex(ValueError,"GPG_OPERATION_FAILED"):s.seal(self.raw,PUBLIC,self.policy,scratch=self.root)
        self.assertEqual(list(self.root.iterdir()),[])

    def test_generation_excludes_capture_time(self):
        import json
        doc=json.loads(self.raw)
        doc["captured_utc"]="2026-01-01T00:00:00+00:00"
        changed=m.canonical(doc).encode()
        self.assertEqual(s.snapshot_id(self.raw,PUBLIC,self.policy),s.snapshot_id(changed,PUBLIC,self.policy))
        doc["source_commit"]="b"*40
        self.assertNotEqual(s.snapshot_id(self.raw,PUBLIC,self.policy),s.snapshot_id(m.canonical(doc).encode(),PUBLIC,self.policy))

    def test_generation_changes_on_key_rotation(self):
        key=PUBLIC.replace(b"fixture",b"fixture-2")
        policy={**self.policy,"public_key_sha256":s.digest(key),"encryption_fingerprint":"C"*40}
        self.assertNotEqual(s.snapshot_id(self.raw,PUBLIC,self.policy),s.snapshot_id(self.raw,key,policy))

    def test_disabled_primary(self):
        with self.assertRaisesRegex(ValueError,"PRIMARY_KEY"):s.inspect_keys(listing().replace(b"scESC",b"scESCD"),P,K)
