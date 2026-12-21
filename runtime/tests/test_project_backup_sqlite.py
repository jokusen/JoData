import importlib.util
import sqlite3
from contextlib import closing
import tempfile
from pathlib import Path
import unittest

AVAILABLE=importlib.util.find_spec('project_backup_sqlite') is not None
if AVAILABLE:import project_backup_sqlite as phased

class PhasedSQLite(unittest.TestCase):
    def test_module_exists(self):self.assertTrue(AVAILABLE)

    @unittest.skipUnless(AVAILABLE,'pending')
    def test_independent_capture_check_restore_phases_pin_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);source=root/'live.sqlite3'
            with closing(sqlite3.connect(source)) as db:db.execute('create table evidence(value)');db.execute('insert into evidence values (42)');db.commit()
            state,p=phased.run(source,root/'copies',{})
            self.assertEqual((state,p['phase']),('CONTINUE','check'))
            with closing(sqlite3.connect(source)) as db:db.execute('insert into evidence values (43)');db.commit()
            state,p=phased.run(source,root/'copies',p)
            self.assertEqual((state,p['phase']),('CONTINUE','restore'))
            state,result=phased.run(source,root/'copies',p)
            self.assertEqual(state,'DONE');self.assertTrue(result['restore_verified'])
            with closing(sqlite3.connect(root/'copies'/result['file'])) as db:self.assertEqual(db.execute('select * from evidence').fetchall(),[(42,)])

    @unittest.skipUnless(AVAILABLE,'pending')
    def test_corrupt_pending_copy_cannot_complete(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);source=root/'live.sqlite3'
            with closing(sqlite3.connect(source)) as db:db.execute('create table evidence(value)')
            _,p=phased.run(source,root/'copies',{})
            (root/'copies'/p['file']).write_bytes(b'corrupt')
            with self.assertRaises((ValueError,sqlite3.Error)):phased.run(source,root/'copies',p)

if __name__=='__main__':unittest.main()
