"""Synthetic regression tests for SQLite sweep cursor size bounds."""

import sqlite3
import unittest

from jodata.duplicate_pages import duplicate_group_page


class DuplicateGroupPageCursorOverflowTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("""CREATE TABLE hashes (
            full_sha256 TEXT, size INTEGER, device TEXT, inode INTEGER,
            link_count INTEGER, allocated_bytes INTEGER)""")
        self.db.executemany(
            "INSERT INTO hashes VALUES (?, ?, ?, ?, 1, ?)",
            [(digest, size, device, inode, size)
             for digest, size in (("a" * 64, 10), ("b" * 64, 20))
             for inode, device in enumerate(("one", "two"), 1)],
        )

    def page(self, size):
        return duplicate_group_page(
            self.db, "FROM hashes h WHERE 1", [],
            {"next_phase": "sweep", "next_group_cursor": ["a" * 64, size]},
            limit=1,
        )

    def test_oversized_cursor_restarts_priority(self):
        for size in (1 << 63, 1 << 100):
            with self.subTest(size=size):
                self.assertEqual(self.page(size),
                                 ("priority", None, [("b" * 64, 20, 2)]))

    def test_maximum_sqlite_integer_preserves_sweep(self):
        size = (1 << 63) - 1
        self.assertEqual(self.page(size),
                         ("sweep", ["a" * 64, size], [("b" * 64, 20, 2)]))
