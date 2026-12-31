import unittest
from jodata.duplicate_pages import duplicate_next_page


class DuplicateNextPageLimitTests(unittest.TestCase):
    def test_invalid_limits_rejected_in_both_phases(self):
        rows = [('a' * 64, 10, 2)]
        for phase in ('priority', 'sweep'):
            for limit in (-1, 0, 241, True, False, 1.0, 1.5, '1', None):
                with self.subTest(phase=phase, limit=limit):
                    with self.assertRaisesRegex(ValueError, '^DUPLICATE_PAGE_LIMIT$'):
                        duplicate_next_page(phase, None, rows, 1, limit=limit)

    def test_minimum_limit_keeps_full_sweep_open(self):
        digest = 'a' * 64
        rows = [(digest, 10, 2)]
        state = duplicate_next_page('sweep', None, rows, 1, limit=1)
        self.assertEqual(state, {'next_phase': 'sweep',
                                 'next_group_cursor': [digest, 10],
                                 'sweep_reached_end': False})

    def test_maximum_limit_completes_short_sweep(self):
        rows = [('a' * 64, 10, 2)]
        state = duplicate_next_page('sweep', None, rows, 1, limit=240)
        self.assertEqual(state, {'next_phase': 'priority',
                                 'next_group_cursor': None,
                                 'sweep_reached_end': True})

    def test_priority_accepts_both_limit_bounds(self):
        rows = [('a' * 64, 10, 2)]
        for limit in (1, 240):
            with self.subTest(limit=limit):
                state = duplicate_next_page('priority', None, rows, 1, limit=limit)
                self.assertEqual(state, {'next_phase': 'sweep',
                                         'next_group_cursor': None,
                                         'sweep_reached_end': False})
