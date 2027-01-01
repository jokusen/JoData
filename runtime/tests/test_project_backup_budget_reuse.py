import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import project_backup_budget as budget
import project_backup_store as store


class BackupBudgetReuseTests(unittest.TestCase):
    def test_project_peak_respects_both_exact_boundaries(self):
        peak = budget.project_peak(512*budget.MIB)
        self.assertEqual(peak, 608*budget.MIB)
        used = budget.STORE_CEILING-peak
        free = budget.DISK_RESERVE+peak
        self.assertTrue(budget.plan(used, free, peak)['allowed'])
        self.assertFalse(budget.plan(used+1, free, peak)['allowed'])
        self.assertFalse(budget.plan(used, free-1, peak)['allowed'])
        for invalid in (-1, True, 1.5):
            with self.assertRaises(ValueError):
                budget.project_peak(invalid)

    def test_layout_charges_duplicate_original_once(self):
        row = dict(path='one', sha256='a'*64, size=33*budget.MIB)
        rows = [row, dict(row, path='two'), dict(path='small', sha256='b'*64, size=32*budget.MIB)]
        self.assertEqual(budget.layout_peak(rows), 129*budget.MIB)
        with self.assertRaises(ValueError):
            budget.layout_peak(rows+[dict(row, size=1)])

    def test_verified_object_reuse_never_opens_a_temporary_writer(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            source, target = root/'source', root/'store'
            source.mkdir()
            (target/'objects').mkdir(parents=True)
            (source/'item').write_bytes(b'local sample')
            entry = store._scan(source, ())['entries'][0]
            captured, fresh = store._capture(source, target, entry)
            self.assertTrue(fresh)
            actual_open = store.os.open
            def only_reads(path, flags, *args, **kwargs):
                self.assertFalse(flags & store.os.O_CREAT)
                return actual_open(path, flags, *args, **kwargs)
            with mock.patch.object(store.os, 'open', side_effect=only_reads):
                self.assertEqual(store._capture(source, target, entry), (captured, False))
            obj = target/'objects'/captured['sha256']
            obj.write_bytes(b'wrong sample')
            with self.assertRaises(ValueError):
                store._capture(source, target, entry)
            self.assertEqual(obj.read_bytes(), b'wrong sample')

    def test_reversion_keeps_history_and_publishes_current_contents(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            source, target = root/'source', root/'store'
            source.mkdir()
            results = []
            for raw in (b'a', b'a', b'b', b'a'):
                (source/'item').write_bytes(raw)
                state, receipt = store.run_slice(source, target, 'Example', {})
                self.assertEqual(state, 'DONE')
                results.append(receipt)
            self.assertTrue(results[1]['unchanged'])
            self.assertEqual(results[0]['generation'], results[1]['generation'])
            self.assertEqual(results[-1]['new_objects'], 0)
            manifests = store.list_manifests(target, 'Example')
            self.assertEqual(len(manifests), 3)
            self.assertEqual(len(list((target/'objects').iterdir())), 2)
            latest = json.loads(manifests[-1].read_text())
            self.assertEqual(latest['files'][0]['sha256'], hashlib.sha256(b'a').hexdigest())
            self.assertEqual(latest['generation'], results[-1]['generation'])
            for manifest in manifests:
                self.assertTrue(store.restore_verify(target, manifest)['verified'])
