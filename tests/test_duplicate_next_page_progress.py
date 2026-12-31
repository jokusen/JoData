import unittest

from jodata.duplicate_pages import duplicate_next_page


class DuplicateNextPageProgressTests(unittest.TestCase):
    rows = [("a" * 64, 10, 2), ("b" * 64, 20, 3)]

    def test_rejects_boolean_and_float_progress(self):
        for phase in ("priority", "sweep"):
            for processed in (False, True, 0.0, 0.5, 1.0, 2.0):
                with self.subTest(phase=phase, processed=processed):
                    with self.assertRaisesRegex(ValueError, "^DUPLICATE_PAGE_PROGRESS$"):
                        duplicate_next_page(phase, None, self.rows, processed)

    def test_rejects_out_of_range_integer_progress(self):
        for processed in (-1, 3):
            with self.subTest(processed=processed):
                with self.assertRaisesRegex(ValueError, "^DUPLICATE_PAGE_PROGRESS$"):
                    duplicate_next_page("sweep", None, self.rows, processed)

    def test_integer_progress_preserves_sweep_cursor_behavior(self):
        cursor = ["0" * 64, 5]
        for processed, expected in ((0, cursor), (1, list(self.rows[0][:2])),
                                    (2, list(self.rows[1][:2]))):
            with self.subTest(processed=processed):
                self.assertEqual(
                    duplicate_next_page("sweep", cursor, self.rows, processed, limit=2),
                    {"next_phase": "sweep", "next_group_cursor": expected,
                     "sweep_reached_end": False},
                )

    def test_integer_progress_preserves_phase_transitions(self):
        self.assertEqual(
            duplicate_next_page("priority", None, self.rows, 1),
            {"next_phase": "sweep", "next_group_cursor": None,
             "sweep_reached_end": False},
        )
        self.assertEqual(
            duplicate_next_page("sweep", None, self.rows, 2),
            {"next_phase": "priority", "next_group_cursor": None,
             "sweep_reached_end": True},
        )
