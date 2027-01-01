"""Synthetic regression tests for incremental backup capacity planning."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import project_backup_budget as budget


class BackupBudgetRegressions(unittest.TestCase):
    def test_exact_capacity_and_one_byte_shortfalls(self):
        peak = 17 * budget.MIB
        used = budget.STORE_CEILING - peak
        free = budget.DISK_RESERVE + peak
        for extra, missing in ((0, 0), (1, 0), (0, 1), (1, 1)):
            with self.subTest(extra=extra, missing=missing):
                result = budget.plan(used + extra, free - missing, peak)
                self.assertEqual(result['allowed'], extra == missing == 0)
                self.assertEqual(result['additional_peak_bytes'], peak)
                self.assertEqual(result['store_shortfall_bytes'], extra)
                self.assertEqual(result['disk_shortfall_bytes'], missing)

    def test_capture_copy_count_at_single_tick_boundary(self):
        limit = 128 * budget.MIB
        for size, copies in ((0, 3), (limit - 1, 3), (limit, 3), (limit + 1, 2)):
            with self.subTest(size=size), patch.object(budget, 'logical_size', return_value=size):
                self.assertEqual(budget.capture_peak('source', 'target', {}),
                                 copies * size + budget.OVERHEAD)

    def test_pending_snapshot_is_counted_only_once(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory).resolve()
            digest = 'a' * 64
            snapshot = target / (digest + '.sqlite3')
            snapshot.write_bytes(b'x' * 4097)
            with patch.object(budget, 'logical_size', side_effect=AssertionError('source reread')):
                for phase, additional in (('check', 0), ('restore', 4097)):
                    with self.subTest(phase=phase):
                        progress = {'phase': phase, 'file': snapshot.name, 'sha256': digest}
                        peak = budget.capture_peak(target / 'absent', target, progress)
                        self.assertEqual(peak, additional + budget.OVERHEAD)
                        result = budget.plan(budget.STORE_CEILING - peak,
                                             budget.DISK_RESERVE + peak, peak)
                        self.assertTrue(result['allowed'])
            self.assertEqual(snapshot.read_bytes(), b'x' * 4097)

    def test_pending_snapshot_rejects_invalid_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory).resolve()
            digest = 'b' * 64
            name = digest + '.sqlite3'
            for phase in ('check', 'restore'):
                for filename, claimed in (('../' + name, digest), (name, 'c' * 64),
                                          (name.upper(), digest), (None, digest)):
                    with self.subTest(phase=phase, filename=filename, claimed=claimed):
                        progress = {'phase': phase, 'file': filename, 'sha256': claimed}
                        with self.assertRaises(ValueError):
                            budget.capture_peak('source', target, progress)
                progress = {'phase': phase, 'file': name, 'sha256': digest}
                with self.assertRaises(FileNotFoundError):
                    budget.capture_peak('source', target, progress)
            (target / name).mkdir()
            for phase in ('check', 'restore'):
                with self.subTest(phase=phase), self.assertRaises(ValueError):
                    budget.capture_peak('source', target,
                                        {'phase': phase, 'file': name, 'sha256': digest})

    def test_pending_snapshot_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory).resolve()
            digest = 'd' * 64
            snapshot = target / (digest + '.sqlite3')
            other = target / 'other.sqlite3'
            other.write_bytes(b'synthetic')
            try:
                snapshot.symlink_to(other)
            except (OSError, NotImplementedError) as error:
                self.skipTest(str(error))
            for phase in ('check', 'restore'):
                with self.subTest(phase=phase), self.assertRaises(ValueError):
                    budget.capture_peak('source', target,
                                        {'phase': phase, 'file': snapshot.name, 'sha256': digest})

    def test_archive_rounding_and_expansion_boundary(self):
        limit = 128 * budget.MIB
        last_single = (limit - budget.MIB) * 100 // 101
        for size, expansion in ((0, 0), (1, 1), (99, 1), (100, 1), (101, 2)):
            with self.subTest(size=size):
                self.assertEqual(budget.archive_peak(size),
                                 size + expansion + budget.MIB + budget.OVERHEAD)
        for size, copies in ((last_single, 1), (last_single + 1, 2)):
            with self.subTest(size=size):
                upper = size + (size + 99) // 100 + budget.MIB
                self.assertEqual(upper > limit, copies == 2)
                self.assertEqual(budget.archive_peak(size), copies * upper + budget.OVERHEAD)

    def test_invalid_capacity_quantities_fail_closed(self):
        for value in (-1, True, False, 1.0, '1', None):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    budget.archive_peak(value)
                for args in ((value, 0, 0), (0, value, 0), (0, 0, value)):
                    with self.assertRaises(ValueError):
                        budget.plan(*args)
