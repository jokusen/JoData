import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch,Mock
import migration_hash as m
import migration_receipt_export as e
import migration_receipt_seal as s
import migration_receipt_pack as p

PUBLIC=b"-----BEGIN PGP PUBLIC KEY BLOCK-----\nfixture\n-----END PGP PUBLIC KEY BLOCK-----\n"
class ReceiptPackTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name)
        os.chmod(self.root,0o700)
        with sqlite3.connect(":memory:") as db:
            m.setup(db);self.raw=e.capture(db,"a"*40)
        self.policy=dict(primary_fingerprint="A"*40,encryption_fingerprint="B"*40,
                         public_key_sha256=s.digest(PUBLIC),offline_restore_verified=True)
        self.cipher=b"synthetic ciphertext"
        self.record=dict(schema="jodata-sealed-receipt-v1",generation=s.snapshot_id(self.raw,PUBLIC,self.policy),
            snapshot_sha256=s.digest(self.raw),cipher_sha256=s.digest(self.cipher),
            cipher_bytes=len(self.cipher),recipient_fingerprint="B"*40,external_verified=False,
            offline_restore_verified=False,authority="HISTORICAL_ONLY_NO_RESTORE_AUTHORITY")
        space=patch.object(p.cloud.shutil,"disk_usage",return_value=Mock(free=100*1024**3))
        space.start();self.addCleanup(space.stop)
    def prepare(self):
        with patch.object(s,"seal",return_value=(self.cipher,self.record)) as mock:
            path,proof=p.prepare(self.raw,PUBLIC,self.policy,self.root,admit=lambda n:n==p.PEAK_BYTES)
            return path,proof,mock.call_count
    def test_build_pack_and_reuse_exact_cipher(self):
        path,proof,calls=self.prepare()
        self.assertEqual(calls,1)
        self.assertEqual(self.prepare(),(path,proof,0))
        data,_=p.cloud.verify_pack(path)
        self.assertEqual(data["files"],p.manifest(self.record)["files"])
        self.assertEqual(set(x.name for x in self.root.iterdir()),{path.name})
    def test_capacity_denies_before_any_pack_or_seal(self):
        with patch.object(s,"seal") as fn:
            with self.assertRaisesRegex(ValueError,"SEALED_PACK_CAPACITY"):
                p.prepare(self.raw,PUBLIC,self.policy,self.root,admit=lambda n:False)
        fn.assert_not_called();self.assertEqual(list(self.root.iterdir()),[])
    def test_transfer_requires_exact_pinned_pack(self):
        path,proof,_=self.prepare()
        with self.assertRaisesRegex(ValueError,"SEALED_PACK_PIN"):
            p.transfer(path,{**proof,"pack_sha256":"0"*64},admit=lambda n:True,upload=Mock())
    def test_transport_restore_is_not_plaintext_restore(self):
        path,proof,_=self.prepare()
        upload=Mock(return_value=dict(project=p.PROJECT,generation=proof["generation"][:32],
                    sha256=proof["pack_sha256"],archive_bytes=proof["pack_bytes"],files=1,
                    external_verified=True,restore_verified=True,owner_only_checked=True))
        result=p.transfer(path,proof,admit=lambda n:True,upload=upload)
        self.assertTrue(result["ciphertext_restore_verified"])
        self.assertFalse(result["offline_restore_verified"])
        upload.assert_called_once_with(path,seconds=75)
    def test_incomplete_transport_proof_rejected(self):
        path,proof,_=self.prepare()
        with self.assertRaisesRegex(ValueError,"SEALED_TRANSFER_PROOF"):
            p.transfer(path,proof,admit=lambda n:True,upload=Mock(return_value={"external_verified":True}))
    def test_existing_cipher_pack_rejects_wrong_recipient(self):
        path,proof,_=self.prepare()
        with self.assertRaisesRegex(ValueError,"SEALED_PACK_BINDING"):
            p.inspect(path,proof["generation"],"C"*40)
    def test_no_claim_of_plaintext_restore_in_manifest(self):
        with self.assertRaisesRegex(ValueError,"SEAL_AUTHORITY"):
            p.manifest({**self.record,"offline_restore_verified":True})
