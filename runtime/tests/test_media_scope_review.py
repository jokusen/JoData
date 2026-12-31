"""Synthetic JR-009 scope coverage, preserving historical owners and files."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import autopilot
import media_catalog

class MediaScopeReview(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.base=Path(temp.name);self.mount=self.base/'disk';self.parent=self.mount/'parent';self.old=self.parent/'legacy';self.other=self.parent/'other'
        self.old.mkdir(parents=True);self.other.mkdir()
        self.files=[self.mount/'top.txt',self.parent/'middle.txt',self.old/'old.txt',self.other/'other.txt']
        for i,p in enumerate(self.files):p.write_text(str(i))
        self.db=autopilot.database(self.base/'catalog.sqlite');self.addCleanup(self.db.close)
        self.device=self.mount.stat().st_dev
        self.enterContext(patch.object(autopilot,'DEFAULT_ROOTS',(str(self.old),)))
        self.enterContext(patch.object(media_catalog,'mounted_identity',return_value=(self.mount,'fixture',self.device)))
    def run_scan(self,limit=1):return media_catalog.scan_volume(self.db,'fixture',max_files=limit,max_seconds=3)
    def test_loose_files_exactly_once_and_bounded_completion(self):
        autopilot.scan(self.db,[str(self.old)])
        before=self.db.execute('SELECT * FROM files WHERE root=?',(str(self.old),)).fetchall()
        self.assertFalse(self.run_scan()['coverage_complete'])
        for _ in range(12):
            result=self.run_scan()
            if result['coverage_complete']:break
        self.assertTrue(result['coverage_complete']);self.assertEqual(result['direct_file_scopes'],2)
        self.assertEqual(self.db.execute('SELECT path,root FROM files ORDER BY path').fetchall(),sorted((str(p),str(p.parent)) for p in self.files))
        self.assertEqual(self.db.execute('SELECT * FROM files WHERE root=?',(str(self.old),)).fetchall(),before)
        self.assertEqual([p.read_text() for p in self.files],['0','1','2','3'])
        self.assertTrue(autopilot.scope_is_shallow(self.db,self.mount));self.assertTrue(autopilot.scope_is_shallow(self.db,self.parent))
        self.assertFalse(autopilot.scope_is_shallow(self.db,self.old))
        self.assertEqual(self.run_scan()['indexed'],0)
        self.assertTrue(self.run_scan()['coverage_complete'])
    def test_existing_recursive_scope_cannot_be_reinterpreted(self):
        autopilot.scan(self.db,[str(self.mount)])
        before=self.db.execute('SELECT * FROM files ORDER BY path').fetchall()
        self.assertEqual(self.run_scan()['state'],'SCOPE_OVERLAP')
        self.assertEqual(self.db.execute('SELECT * FROM files ORDER BY path').fetchall(),before)
        self.assertFalse(autopilot.scope_is_shallow(self.db,self.mount))
    def test_shallow_scope_cannot_be_recursively_rescanned(self):
        self.run_scan(100)
        self.assertEqual(autopilot.scan(self.db,[str(self.mount)])['warnings'],{str(self.mount):'SCOPE_MODE_MISMATCH'})
        self.assertTrue(autopilot.scope_is_shallow(self.db,self.mount))
    def test_new_unscanned_subtree_prevents_false_completion(self):
        for _ in range(10):
            if self.run_scan(100)['coverage_complete']:break
        self.assertTrue(self.run_scan(100)['coverage_complete'])
        extra=self.parent/'new';extra.mkdir();(extra/'new.txt').write_text('new')
        plan=media_catalog.scope_plan(self.mount,autopilot.DEFAULT_ROOTS,self.device)
        self.assertFalse(media_catalog.coverage_complete(self.db,plan,self.device))
        self.assertTrue(self.run_scan(100)['coverage_complete'])
        self.assertEqual(self.db.execute('SELECT root FROM files WHERE path=?',(str(extra/'new.txt'),)).fetchone(),(str(extra),))
    def test_read_error_and_overlapping_owner_cannot_report_complete(self):
        autopilot.scan(self.db,[str(self.old)])
        self.db.execute('INSERT INTO files VALUES(?,?,?,?,?,?,?)',(str(self.files[0]),str(self.old),1,1,1,'top.txt','Text'));self.db.commit()
        result=self.run_scan(100)
        self.assertFalse(result['coverage_complete']);self.assertEqual(result['scope_counts'].get('PARTIAL'),1)
        self.assertEqual(self.db.execute('SELECT root FROM files WHERE path=?',(str(self.files[0]),)).fetchone(),(str(self.old),))
