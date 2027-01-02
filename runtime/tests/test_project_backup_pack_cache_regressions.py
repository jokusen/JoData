import hashlib
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import project_backup_pack_cache as cache


class PackCacheCursorTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        store = Path(temp.name).resolve()
        self.jobs = SimpleNamespace(STORE=store, REPORTS=store/'reports',
                                    PROJECTS={'Alpha', 'Beta'},
                                    media_ready=lambda **kw: None,
                                    own_client_ready=lambda: True)
        self.lock = object()
        for name in ('approved', 'lock_ok', 'journal_clear'):
            gate = patch.object(cache, name, return_value=True)
            gate.start()
            self.addCleanup(gate.stop)
        reclaim = patch.object(cache, 'reclaim_one', return_value=0)
        self.reclaim = reclaim.start()
        self.addCleanup(reclaim.stop)

    def pack(self, project, index=None):
        generation = '0' * 32
        if index is not None:
            parent = 'a' * 32
            layout = self.jobs.STORE/'manifests'/project/'parts'/parent/'layout-v2'
            layout.mkdir(parents=True, exist_ok=True)
            (layout/f'{index}.json').write_text('{}')
            generation = hashlib.sha256(f'{parent}:layout-v2:{index}'.encode()).hexdigest()[:32]
        path = self.jobs.STORE/'packs'/project/(generation+'.tar.gz')
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b'synthetic')
        return path

    def tick(self, progress):
        return cache.tick(self.jobs, progress, self.lock)

    def test_mixed_project_counts_misses_and_resumes_without_probing_miss(self):
        miss = self.pack('Alpha')
        match = self.pack('Alpha', 0)
        self.pack('Beta')
        state, result = self.tick({})
        self.assertEqual(state, 'DONE')
        self.assertEqual(result['cursor'], 'Alpha/'+match.name)
        self.assertEqual(result['reason'], 'PROTECTED_OR_NOT_READY')
        self.assertEqual(result['without_layout'], 2)
        self.assertEqual(result['matching_layout'], 1)
        self.assertTrue(result['proof_attempted'])
        self.reclaim.assert_called_once()
        self.assertEqual(self.reclaim.call_args.kwargs['pack'], match)
        self.reclaim.reset_mock()
        self.reclaim.return_value = 512
        state, result = self.tick(result)
        self.assertEqual(state, 'CONTINUE')
        self.assertEqual(result['cursor'], 'Alpha/'+match.name)
        self.assertEqual(result['reclaimed_bytes'], 512)
        self.reclaim.assert_called_once()
        self.assertEqual(self.reclaim.call_args.kwargs['pack'], match)

    def test_protected_candidates_advance_across_projects_and_wrap(self):
        first = self.pack('Alpha', 0)
        second = self.pack('Beta', 1)
        progress = {}
        for count, (project, pack, wrapped) in enumerate((
                ('Alpha', first, False), ('Beta', second, False),
                ('Alpha', first, True)), 1):
            state, progress = self.tick(progress)
            self.assertEqual(state, 'DONE')
            self.assertEqual(progress['reason'], 'PROTECTED_OR_NOT_READY')
            self.assertEqual(progress['cursor'], project+'/'+pack.name)
            self.assertEqual(progress['cursor_wrapped'], wrapped)
            self.assertEqual(progress['matching_layout'], 2)
            self.assertEqual(progress['without_layout'], 0)
            self.assertTrue(progress['proof_attempted'])
            self.assertEqual(progress['reclaimed_bytes'], 0)
            self.assertEqual(self.reclaim.call_count, count)
            self.assertEqual(self.reclaim.call_args.kwargs['pack'], pack)

    def test_removed_cursor_resumes_at_strict_successor(self):
        first, middle, last = sorted(self.pack('Alpha', i) for i in range(3))
        middle.unlink()
        _, result = self.tick({'cursor': 'Alpha/'+middle.name})
        self.assertEqual(result['cursor'], 'Alpha/'+last.name)
        self.assertFalse(result['cursor_wrapped'])
        for cursor in (None, 42, 'z'*257):
            with self.subTest(cursor=cursor):
                _, result = self.tick({'cursor': cursor})
                self.assertEqual(result['cursor'], 'Alpha/'+first.name)
                self.assertFalse(result['cursor_wrapped'])

    def test_empty_and_unmatched_inventories_are_distinct(self):
        for count, reason in enumerate(('NO_TRANSPORT_PACKS', 'NO_MATCHING_TRANSPORT_LAYOUT')):
            if count:
                self.pack('Beta')
            state, result = self.tick({'cursor': 'stale'})
            self.assertEqual(state, 'DONE')
            self.assertEqual(result['reason'], reason)
            self.assertEqual(result['cursor'], '')
            self.assertEqual(result['without_layout'], count)
            self.assertEqual(result['matching_layout'], 0)
            self.assertFalse(result['proof_attempted'])
        self.reclaim.assert_not_called()
