"""Strict page bounds are validated before the SQL query is executed."""
import sqlite3
import unittest
from jodata.duplicate_pages import duplicate_group_page


class DuplicateGroupPageLimitTests(unittest.TestCase):
    def test_rejects_non_integer_and_out_of_range_limit_before_query(self):
        # No table: an attempted SQL query would raise OperationalError.
        with sqlite3.connect(':memory:') as db:
            for limit in (True,False,1.0,1.5,0,-1,241,None,'2'):
                with self.subTest(limit=limit),self.assertRaisesRegex(ValueError,'DUPLICATE_PAGE_LIMIT'):
                    duplicate_group_page(db,'FROM nonexistent h',[],{},limit=limit)

    def test_integer_limits_preserve_query_behavior(self):
        with sqlite3.connect(':memory:') as db:
            db.execute('CREATE TABLE evidence(full_sha256 TEXT,size INTEGER,device INTEGER,inode INTEGER,link_count INTEGER,allocated_bytes INTEGER,root TEXT)')
            for n in range(2):
                for device in (1,2):
                    db.execute('INSERT INTO evidence VALUES (?,?,?,?,1,100,?)',(f'{n:064x}',100,device,n,'fixture'))
            for limit,expected in ((1,1),(2,2),(240,2)):
                with self.subTest(limit=limit):
                    phase,cursor,rows=duplicate_group_page(db,'FROM evidence h WHERE root IN (?)',['fixture'],{},limit=limit)
                    self.assertEqual((phase,cursor,len(rows)),('priority',None,expected))
