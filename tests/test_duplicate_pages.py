import sqlite3,unittest
from jodata import duplicate_pages as d

class GlobalPageTests(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.db.execute('create table evidence(full_sha256 text,size integer,device integer,inode integer,link_count integer,allocated_bytes integer,root text)')
        # 5 groups, two independent files each; one hardlink alias only is not a group.
        for i in range(1,6):
            digest=f'{i:064x}'
            for device in (1,2):
                self.db.execute('insert into evidence values (?,?,?,?,?,?,?)',(digest,i*100,device,10+i,1,i*100,'allowed'))
        for _ in range(2):
            self.db.execute('insert into evidence values (?,?,?,?,?,?,?)',('f'*64,9999,1,1,2,9999,'allowed'))
        self.db.execute('insert into evidence values (?,?,?,?,?,?,?)',('e'*64,99999,2,2,1,99999,'excluded'))
        self.current='FROM evidence h WHERE h.root IN (?)'
    def page(self,progress,limit=2):
        return d.duplicate_group_page(self.db,self.current,['allowed'],progress,limit=limit)
    def test_priority_then_all_pages(self):
        phase,cursor,rows=self.page({})
        self.assertEqual(phase,'priority')
        self.assertEqual([x[1] for x in rows],[500,400])
        state=d.duplicate_next_page(phase,cursor,rows,len(rows),limit=2)
        seen=[]
        for i in range(4):
            phase,cursor,rows=self.page(state)
            self.assertEqual(phase,'sweep')
            seen.extend(x[1] for x in rows)
            state=d.duplicate_next_page(phase,cursor,rows,len(rows),limit=2)
            if state['sweep_reached_end']:break
        self.assertEqual(seen,[100,200,300,400,500])
        self.assertTrue(state['sweep_reached_end'])
    def test_interrupted_group_not_skipped(self):
        phase,cursor,rows=self.page({'next_phase':'sweep','next_group_cursor':None})
        state=d.duplicate_next_page(phase,cursor,rows,1,limit=2)
        self.assertEqual(self.page(state)[2][0],rows[1])
    def test_zero_progress_retains_cursor(self):
        phase,cursor,rows=self.page({'next_phase':'sweep','next_group_cursor':None})
        self.assertEqual(d.duplicate_next_page(phase,cursor,rows,0,limit=2)['next_group_cursor'],None)
    def test_invalid_cursor_resets(self):
        self.assertEqual(self.page({'next_phase':'sweep','next_group_cursor':['x',1]})[0],'priority')
    def test_no_alias_group_or_unregistered_scope(self):
        phase,cursor,rows=self.page({'next_phase':'sweep'},limit=240)
        self.assertEqual(len(rows),5)
    def test_limit_rejected(self):
        with self.assertRaises(ValueError):self.page({},241)
    def test_limit_bounds(self):
        for bad in (0,-1,241):
            with self.assertRaisesRegex(ValueError,'DUPLICATE_PAGE_LIMIT'):
                self.page({},bad)
        phase,cursor,rows=self.page({},1)
        self.assertEqual((phase,len(rows)),('priority',1))
    def test_invalid_phase_and_cursor_variants_reset(self):
        valid_hash='a'*64
        cases=[
            {'next_phase':'unknown','next_group_cursor':[valid_hash,1]},
            {'next_phase':'sweep','next_group_cursor':[valid_hash.upper(),1]},
            {'next_phase':'sweep','next_group_cursor':['0'*63,1]},
            {'next_phase':'sweep','next_group_cursor':[valid_hash,0]},
            {'next_phase':'sweep','next_group_cursor':[valid_hash,-5]},
            {'next_phase':'sweep','next_group_cursor':[valid_hash,True]},
            {'next_phase':'sweep','next_group_cursor':(valid_hash,1)},
            {'next_phase':'sweep','next_group_cursor':[valid_hash]},
        ]
        for progress in cases:
            with self.subTest(progress=progress):
                phase,cursor,_=self.page(progress)
                self.assertEqual((phase,cursor),('priority',None))
    def test_progress_bounds_and_sweep_boundaries(self):
        phase,cursor,rows=self.page({'next_phase':'sweep'},limit=2)
        for bad in (-1,len(rows)+1):
            with self.assertRaisesRegex(ValueError,'DUPLICATE_PAGE_PROGRESS'):
                d.duplicate_next_page(phase,cursor,rows,bad,limit=2)
        full=d.duplicate_next_page('sweep',None,rows,len(rows),limit=2)
        self.assertEqual(full,{'next_phase':'sweep','next_group_cursor':list(rows[-1][:2]),'sweep_reached_end':False})
        existing_cursor=['a'*64,10]
        held=d.duplicate_next_page('sweep',existing_cursor,rows,0,limit=2)
        self.assertEqual(held,{'next_phase':'sweep','next_group_cursor':existing_cursor,'sweep_reached_end':False})
        empty=d.duplicate_next_page('sweep',existing_cursor,[],0,limit=2)
        self.assertEqual(empty,{'next_phase':'priority','next_group_cursor':None,'sweep_reached_end':True})
    def test_same_hash_different_size_keyset_tiebreak(self):
        same='a'*64
        for size,inode in ((100,101),(200,102)):
            for device in (1,2):
                self.db.execute('insert into evidence values (?,?,?,?,?,?,?)',(same,size,device,inode,1,size,'allowed'))
        phase,cursor,rows=self.page({'next_phase':'sweep','next_group_cursor':[same,100]},limit=240)
        self.assertEqual(phase,'sweep')
        self.assertEqual(rows,[(same,200,2)])
    def test_priority_orders_three_devices_and_standalone_before_larger(self):
        triple='b'*64
        hardlinked='c'*64
        for device in (1,2,3):
            self.db.execute('insert into evidence values (?,?,?,?,?,?,?)',(triple,10,device,200+device,1,10,'allowed'))
        for device in (1,2):
            self.db.execute('insert into evidence values (?,?,?,?,?,?,?)',(hardlinked,9000,device,300+device,2,9000,'allowed'))
        _,_,rows=self.page({},limit=240)
        self.assertEqual(rows[0],(triple,10,3))
        self.assertEqual(rows[-1],(hardlinked,9000,2))
    def test_same_device_distinct_inodes_form_group(self):
        digest='d'*64
        for inode in (401,402):
            self.db.execute('insert into evidence values (?,?,?,?,?,?,?)',(digest,50,1,inode,1,50,'allowed'))
        _,_,rows=self.page({'next_phase':'sweep','next_group_cursor':[digest,1]},limit=240)
        self.assertEqual(rows,[(digest,50,2)])

if __name__=='__main__':unittest.main()
