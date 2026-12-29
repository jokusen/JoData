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
    def test_aliases_do_not_inflate_independent_file_count(self):
        digest = 'a' * 64
        self.db.executemany('insert into evidence values (?,?,?,?,?,?,?)', [
            (digest, 42, 1, 7, 2, 42, 'allowed'),
            (digest, 42, 1, 7, 2, 42, 'allowed'),
            (digest, 42, 1, 8, 1, 42, 'allowed'),
            (digest, 42, 2, 7, 1, 42, 'allowed'),
            (digest, 42, 3, 9, 1, 42, 'excluded'),
        ])
        rows = self.page({'next_phase': 'sweep'}, limit=240)[2]
        self.assertEqual([row for row in rows if row[0] == digest], [(digest, 42, 3)])

    def test_excluded_copy_cannot_complete_a_group(self):
        digest = 'e' * 64
        self.db.execute('insert into evidence values (?,?,?,?,?,?,?)',
                        (digest, 99999, 1, 3, 1, 99999, 'allowed'))
        rows = self.page({}, limit=240)[2]
        self.assertNotIn(digest, [row[0] for row in rows])

    def test_same_hash_different_sizes_across_page_boundary(self):
        digest = 'a' * 64
        self.db.executemany('insert into evidence values (?,?,?,?,?,?,?)', [
            (digest, size, device, size, 1, size, 'allowed')
            for size in (10, 20) for device in (1, 2)
        ])
        self.db.execute('insert into evidence values (?,?,?,?,?,?,?)',
                        (digest, 15, 1, 15, 1, 15, 'allowed'))
        state = {'next_phase': 'sweep', 'next_group_cursor': [f'{5:064x}', 500]}
        for size in (10, 20):
            phase, cursor, rows = self.page(state, limit=1)
            self.assertEqual(rows, [(digest, size, 2)])
            state = d.duplicate_next_page(phase, cursor, rows, 1, limit=1)
            self.assertEqual(state['next_group_cursor'], [digest, size])
            self.assertFalse(state['sweep_reached_end'])
        phase, cursor, rows = self.page(state, limit=1)
        self.assertEqual(rows, [])
        self.assertEqual(d.duplicate_next_page(phase, cursor, rows, 0, limit=1),
                         {'next_phase': 'priority', 'next_group_cursor': None,
                          'sweep_reached_end': True})

    def test_invalid_cursor_components_restart_priority(self):
        digest = 'a' * 64
        for cursor in ([digest, 0], [digest, -1], [digest, True], [digest, '1'],
                       ['A' * 64, 1], ['g' * 64, 1], [digest], [digest, 1, 2]):
            with self.subTest(cursor=cursor):
                self.assertEqual(self.page({'next_phase': 'sweep', 'next_group_cursor': cursor}),
                                 self.page({}))

    def test_invalid_processed_count_rejected(self):
        phase, cursor, rows = self.page({'next_phase': 'sweep'})
        for processed in (-1, len(rows) + 1):
            with self.subTest(processed=processed):
                with self.assertRaisesRegex(ValueError, 'DUPLICATE_PAGE_PROGRESS'):
                    d.duplicate_next_page(phase, cursor, rows, processed, limit=2)

    def test_limit_rejected(self):
        with self.assertRaises(ValueError):self.page({},241)

if __name__=='__main__':unittest.main()
