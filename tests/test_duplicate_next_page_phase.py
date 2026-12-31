import unittest
from jodata.duplicate_pages import duplicate_next_page


class DuplicateNextPagePhaseTests(unittest.TestCase):
    def test_invalid_phases_rejected(self):
        rows = [('a' * 64, 10, 2)]
        for phase in ('unknown', '', 'Priority', 'SWEEP', 'sweep ', None, 0, False, [], {}):
            with self.subTest(phase=phase):
                with self.assertRaisesRegex(ValueError, '^DUPLICATE_PAGE_PHASE$'):
                    duplicate_next_page(phase, None, rows, 1, limit=1)

    def test_invalid_phase_rejected_on_empty_page(self):
        with self.assertRaisesRegex(ValueError, '^DUPLICATE_PAGE_PHASE$'):
            duplicate_next_page('unknown', None, [], 0)

    def test_priority_starts_sweep(self):
        rows = [('a' * 64, 10, 2)]
        state = duplicate_next_page('priority', None, rows, 1)
        self.assertEqual(state, {'next_phase': 'sweep', 'next_group_cursor': None,
                                 'sweep_reached_end': False})

    def test_sweep_advances_cursor(self):
        rows = [('a' * 64, 10, 2), ('b' * 64, 20, 2)]
        state = duplicate_next_page('sweep', None, rows, 1, limit=2)
        self.assertEqual(state, {'next_phase': 'sweep', 'next_group_cursor': ['a' * 64, 10],
                                 'sweep_reached_end': False})

    def test_completed_sweep_returns_to_priority(self):
        cursor = ['a' * 64, 10]
        state = duplicate_next_page('sweep', cursor, [], 0)
        self.assertEqual(state, {'next_phase': 'priority', 'next_group_cursor': None,
                                 'sweep_reached_end': True})
