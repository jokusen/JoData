import json,sqlite3,unittest
import migration_hash as m
import migration_receipt_export as e

class ReceiptExportTests(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(":memory:");self.addCleanup(self.db.close)
        m.setup(self.db)
        info=dict(path="/fixture/a",root="/fixture",dev=1,inode=2,size=m.BLOCK+1,mtime=3,ctime=4,allocated=m.BLOCK+512,links=1)
        m.save(self.db,info,m.binding(info,"boot-a","fixture"),["a"*64,"b"*64])
        m.save(self.db,info,m.binding(info,"boot-b","fixture"),["a"*64])
    def capture(self):return e.capture(self.db,"a"*40)
    def test_roundtrip_preserves_history_separately(self):
        r=e.restore_probe(self.capture())
        self.assertEqual(r["tables"][e.TABLES[0]]["blocks"],1)
        self.assertEqual(r["tables"][e.TABLES[1]]["complete"],1)
        self.assertFalse(self.db.in_transaction)
    def test_corrupt_checkpoint_rejected(self):
        self.db.execute("UPDATE migration_previous_evidence SET checkpoint_sha256=?",("f"*64,));self.db.commit()
        with self.assertRaisesRegex(ValueError,"CHECKPOINT_DIGEST"):self.capture()
    def test_corrupt_path_rejected(self):
        self.db.execute("UPDATE migration_block_evidence SET path='/fixture/other'");self.db.commit()
        with self.assertRaisesRegex(ValueError,"RECEIPT_PATH"):self.capture()
    def test_no_authority(self):
        doc=json.loads(self.capture());doc["authority"]="DELETE"
        with self.assertRaisesRegex(ValueError,"EXPORT_SCHEMA"):e.verify(m.canonical(doc).encode())
    def test_duplicate_path_rejected(self):
        doc=json.loads(self.capture());doc["tables"][e.TABLES[0]]*=2
        with self.assertRaisesRegex(ValueError,"DUPLICATE_PATH"):e.verify(m.canonical(doc).encode())
    def test_existing_transaction_not_consumed(self):
        self.db.execute("BEGIN")
        with self.assertRaisesRegex(ValueError,"ALREADY_IN_TRANSACTION"):self.capture()
        self.assertTrue(self.db.in_transaction)
    def test_noncanonical_rejected(self):
        with self.assertRaisesRegex(ValueError,"NONCANONICAL_EXPORT"):e.verify(self.capture()+b"\n")
    def test_missing_table_not_accepted(self):
        self.db.execute("DROP TABLE migration_previous_evidence");self.db.commit()
        with self.assertRaises(sqlite3.Error):self.capture()
