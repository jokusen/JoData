"""Exercise the real bounded planner on a synthetic, changing catalog."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import daueraufgaben as tasks


class DuplicateSweepConsistencyTests(unittest.TestCase):
    def setUp(self):
        temp=self.enterContext(tempfile.TemporaryDirectory())
        self.reports=Path(temp)
        self.db=sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.db.executescript('''
            CREATE TABLE scopes(root TEXT,generation INTEGER,state TEXT,device INTEGER);
            CREATE TABLE files(path TEXT,root TEXT,size INTEGER,mtime_ns INTEGER,generation INTEGER,category TEXT);
        ''')
        tasks.space_optimizer.setup(self.db)
        self.roots={'/fixture/a':1,'/fixture/b':2}
        for root,device in self.roots.items():
            self.db.execute("INSERT INTO scopes VALUES (?,1,'COMPLETE',?)",(root,device))
        now=datetime.now(timezone.utc)
        self.original_stamp=(now-timedelta(minutes=2)).isoformat()
        self.new_stamp=(now-timedelta(minutes=1)).isoformat()
        live={root:(Path(root),'fixture-'+str(device),device) for root,device in self.roots.items()}
        self.enterContext(patch.object(tasks,'confirmed_media',return_value=live))
        self.enterContext(patch.object(tasks,'roots_for',side_effect=lambda db,role,mount,device:[str(mount)]))
        self.enterContext(patch.object(tasks.autopilot,'REPORTS',self.reports))
        self.enterContext(patch.object(tasks.enrich,'open_checked',side_effect=OSError('synthetic unavailable file')))
        self.enterContext(patch.object(tasks.retention_evidence,'history_reader',return_value=None))
        self.enterContext(patch.object(tasks.retention_evidence,'restore_reader',return_value=None))
        self.enterContext(patch.object(tasks.retention_catalog,'review_page',return_value={'summary':{}}))
        self.seen=[]
        original=tasks.duplicate_group_page
        def observe(*args,**kwargs):
            phase,cursor,rows=original(*args,**kwargs)
            self.seen.append((phase,[int(row[0],16) for row in rows]))
            return phase,cursor,rows
        self.enterContext(patch.object(tasks,'duplicate_group_page',side_effect=observe))

    def add_group(self,i,stamp=None):
        for root,device in self.roots.items():
            path=f'{root}/{i}'
            self.db.execute("INSERT INTO files VALUES (?,?,100,1,1,'Audio')",(path,root))
            self.db.execute('INSERT INTO space_hash_evidence VALUES (?,?,?,?,100,1,1,512,1,NULL,?,?)',
                (path,root,device,i+1,f'{i:064x}',stamp or self.original_stamp))
        self.db.commit()

    def seed(self,count):
        for i in range(1,count+1):self.add_group(i)

    def plan(self,progress):
        state,result=tasks.duplicate_plan(self.db,progress)
        self.assertEqual(state,'DONE')
        self.assertEqual(result['approved_reclaim_bytes'],0)
        return result

    def test_insert_before_cursor_requires_another_complete_sweep(self):
        self.seed(241)
        p=self.plan({});p=self.plan(p)
        self.assertEqual(self.seen[-1],('sweep',list(range(1,241))))
        self.add_group(0,self.new_stamp)
        p=self.plan(p)
        self.assertEqual(self.seen[-1],('sweep',[241]))
        self.assertFalse(p['sweep_reached_end'])
        self.assertTrue(p['sweep_input_changed'])
        self.assertEqual(p['next_phase'],'priority')
        report=json.loads((self.reports/'dubletten_dauerbetrieb.json').read_text())
        self.assertFalse(report['sweep_reached_end'])
        p=self.plan(p)
        self.assertFalse(p['cache_reused'])
        p=self.plan(p)
        self.assertIn(0,self.seen[-1][1])
        p=self.plan(p)
        self.assertTrue(p['sweep_reached_end'])
        self.assertFalse(p['sweep_input_changed'])
        self.assertTrue(self.plan(p)['cache_reused'])

    def test_change_flag_sticks_even_if_signature_returns_to_original(self):
        self.seed(481)
        p=self.plan({});p=self.plan(p)
        original=p['input_signature']
        self.add_group(0,self.new_stamp)
        p=self.plan(p)
        self.assertEqual(self.seen[-1],('sweep',list(range(241,481))))
        self.assertTrue(p['sweep_input_changed'])
        for root in self.roots:
            self.db.execute('DELETE FROM files WHERE path=?',(root+'/0',))
            self.db.execute('DELETE FROM space_hash_evidence WHERE path=?',(root+'/0',))
        self.db.commit()
        p=self.plan(p)
        self.assertEqual(p['input_signature'],original)
        self.assertEqual(self.seen[-1],('sweep',[481]))
        self.assertFalse(p['sweep_reached_end'])
        self.assertTrue(p['sweep_input_changed'])

    def test_legacy_partial_cursor_cannot_claim_completion(self):
        self.seed(241)
        p=self.plan({'next_phase':'sweep','next_group_cursor':[f'{240:064x}',100]})
        self.assertEqual(self.seen[-1][0],'priority')
        self.assertFalse(p['sweep_reached_end'])
        p=self.plan(p)
        self.assertEqual(self.seen[-1],('sweep',list(range(1,241))))
        p=self.plan(p)
        self.assertTrue(p['sweep_reached_end'])
        self.assertTrue(self.plan(p)['cache_reused'])

    def test_legacy_completed_report_is_not_reused_without_sweep_provenance(self):
        self.seed(2)
        p=self.plan({});p=self.plan(p)
        self.assertTrue(p['sweep_reached_end'])
        p.pop('sweep_input_signature');p.pop('sweep_input_changed')
        result=self.plan(p)
        self.assertFalse(result['cache_reused'])
        self.assertEqual(self.seen[-1][0],'priority')
