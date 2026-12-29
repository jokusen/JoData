import unittest
from jodata.duplicate_pages import duplicate_next_page


class DuplicateNextPageEdgeTests(unittest.TestCase):
    def test_negative_progress_rejected(self):
        rows = [
            ("0000000000000000000000000000000000000000000000000000000000000001", 100, 2),
        ]
        with self.assertRaises(ValueError):
            duplicate_next_page("sweep", None, rows, -1, limit=2)

    def test_progress_above_row_count_rejected(self):
        rows = [
            ("0000000000000000000000000000000000000000000000000000000000000001", 100, 2),
            ("0000000000000000000000000000000000000000000000000000000000000002", 200, 2),
        ]
        with self.assertRaises(ValueError):
            duplicate_next_page("sweep", None, rows, 3, limit=2)

    def test_negative_progress_priority_rejected(self):
        rows = [
            ("0000000000000000000000000000000000000000000000000000000000000001", 100, 2),
        ]
        with self.assertRaises(ValueError):
            duplicate_next_page("priority", None, rows, -1, limit=2)

    def test_nonzero_progress_empty_page_rejected(self):
        with self.assertRaises(ValueError):
            duplicate_next_page("sweep", None, [], 1, limit=2)

    def test_priority_phase_advances_to_sweep(self):
        rows = [
            ("0000000000000000000000000000000000000000000000000000000000000001", 100, 2),
        ]
        cursor = ["0000000000000000000000000000000000000000000000000000000000000001", 100]
        result = duplicate_next_page("priority", cursor, rows, 1, limit=2)
        self.assertEqual(
            result,
            {
                "next_phase": "sweep",
                "next_group_cursor": None,
                "sweep_reached_end": False,
            },
        )

    def test_full_page_then_empty_page_finishes_sweep(self):
        rows = [
            ("0000000000000000000000000000000000000000000000000000000000000001", 100, 2),
            ("0000000000000000000000000000000000000000000000000000000000000002", 200, 3),
        ]
        first = duplicate_next_page("sweep", None, rows, 2, limit=2)
        self.assertEqual(
            first,
            {
                "next_phase": "sweep",
                "next_group_cursor": ["0000000000000000000000000000000000000000000000000000000000000002", 200],
                "sweep_reached_end": False,
            },
        )
        second = duplicate_next_page("sweep", first["next_group_cursor"], [], 0, limit=2)
        self.assertEqual(
            second,
            {
                "next_phase": "priority",
                "next_group_cursor": None,
                "sweep_reached_end": True,
            },
        )

    def test_zero_progress_on_full_page_retains_cursor(self):
        rows = [
            ("0000000000000000000000000000000000000000000000000000000000000001", 100, 2),
            ("0000000000000000000000000000000000000000000000000000000000000002", 200, 3),
        ]
        cursor = ["0000000000000000000000000000000000000000000000000000000000000001", 100]
        result = duplicate_next_page("sweep", cursor, rows, 0, limit=2)
        self.assertEqual(
            result,
            {
                "next_phase": "sweep",
                "next_group_cursor": cursor,
                "sweep_reached_end": False,
            },
        )

    def test_partial_progress_on_full_page_advances_cursor(self):
        rows = [
            ("0000000000000000000000000000000000000000000000000000000000000001", 100, 2),
            ("0000000000000000000000000000000000000000000000000000000000000002", 200, 3),
        ]
        result = duplicate_next_page("sweep", None, rows, 1, limit=2)
        self.assertEqual(
            result,
            {
                "next_phase": "sweep",
                "next_group_cursor": ["0000000000000000000000000000000000000000000000000000000000000001", 100],
                "sweep_reached_end": False,
            },
        )
