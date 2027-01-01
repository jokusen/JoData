import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest import mock

import project_backup_pack_cache as cache
import project_backup_store as cas


class TransportCacheReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.store, self.reports = root/'store', root/'reports'
        self.project = 'Example'
        self.grant = self.reports/'transport-cache-approval.json'
        cas._write(self.grant, cas._json_bytes(cache.GRANT))
        self.lock = (self.reports/'dauerbetrieb.lock').open('w')
        self.addCleanup(self.lock.close)
        parent = 'a'*32
        generation = hashlib.sha256(f'{parent}:layout-v2:0'.encode()).hexdigest()[:32]
        raw = b'synthetic content'
        sha = hashlib.sha256(raw).hexdigest()
        self.obj = self.store/'objects'/sha
        cas._write(self.obj, raw, immutable=True)
        folder = self.store/'manifests'/self.project
        self.parent = folder/f'1-{parent}.json'
        original = dict(schema='jodata-project-cas-v1', project=self.project,
                        generation=parent, restore_verified=True,
                        files=[dict(path='sample', size=len(raw), sha256=sha)])
        cas._write(self.parent, cas._json_bytes(original), immutable=True)
        self.part = folder/'parts'/parent/'layout-v2'/'0.json'
        part = dict(original, generation=generation, parent_generation=parent,
                    part_index=0, parts_total=1, layout_version=2,
                    coverage_scope='PART_OF_PROJECT_GENERATION',
                    parent_manifest_sha256=cas._digest(self.parent)[0])
        cas._write(self.part, cas._json_bytes(part), immutable=True)
        self.pack = self.store/'packs'/self.project/(generation+'.tar.gz')
        self.pack.parent.mkdir(parents=True, mode=0o700)
        with tarfile.open(self.pack, 'w:gz') as archive:
            for name, content in [('MANIFEST.json', self.part.read_bytes()), ('objects/'+sha, raw)]:
                member = tarfile.TarInfo(name)
                member.size = len(content)
                archive.addfile(member, io.BytesIO(content))
        self.pack.chmod(0o600)
        self.receipt = self.reports/'projektsicherung'/'cloud-parts'/self.project/parent/'layout-v2'/'0.json'
        receipt = dict(schema='jodata-cloud-receipt-v1', project=self.project,
                       generation=generation, external_verified=True, restore_verified=True,
                       owner_only_checked=True, files=1, archive_bytes=self.pack.stat().st_size,
                       sha256=cas._digest(self.pack)[0],
                       remote_path=f'JoData-Projektarchive/{self.project}/{self.pack.name}')
        cas._write(self.receipt, cas._json_bytes(receipt), immutable=True)

    def probe(self, receipt, timeout):
        permissions = [dict(type='user', role='owner', emailAddress='synthetic')]
        return [dict(Path=self.pack.name, IsDir=False, Size=receipt['archive_bytes'],
                     ID='synthetic', Hashes={'sha256': receipt['sha256']},
                     Metadata=dict(owner='synthetic', permissions=json.dumps(permissions)))]

    def reclaim(self, probe=None, unused=True):
        with mock.patch.object(cache, 'unused', return_value=unused):
            return cache.reclaim_one(self.store, self.reports, self.project, self.lock,
                                     probe=probe or self.probe, pack=self.pack)

    def test_only_disposable_pack_is_released(self):
        protected = [self.obj, self.parent, self.part, self.receipt, self.grant]
        before = {p: p.read_bytes() for p in protected}
        allocated = self.pack.stat().st_blocks*512
        self.assertEqual(self.reclaim(), allocated)
        self.assertFalse(self.pack.exists())
        self.assertEqual(before, {p: p.read_bytes() for p in protected})
        self.assertTrue(cache.journal_clear(self.reports))
        self.assertEqual(len(list((self.reports/'transport-cache-audit').glob('*.json'))), 2)

    def test_manifest_reencoding_during_probe_invalidates_proof(self):
        def changed(receipt, timeout):
            self.part.write_bytes(self.part.read_bytes()+b' ')
            return self.probe(receipt, timeout)
        self.assertEqual(self.reclaim(changed), 0)
        self.assertTrue(self.pack.exists())
        self.assertFalse((self.reports/'transport-cache-audit').exists())

    def test_active_pack_and_inexact_grant_are_preserved(self):
        self.assertEqual(self.reclaim(unused=False), 0)
        self.assertTrue(self.pack.exists())
        cas._write(self.grant, cas._json_bytes(dict(cache.GRANT, max_archive_bytes=float(cache.MAX_PACK))))
        self.assertFalse(cache.approved(self.reports))
        self.assertEqual(self.reclaim(), 0)
        self.assertTrue(self.pack.exists())

    def test_interruption_appearing_during_probe_blocks_release(self):
        def interrupted(receipt, timeout):
            journal = self.reports/'transport-cache-audit'
            cas._write(journal/('b'*32+'.intent.json'), cas._json_bytes({'state': 'INTENT'}))
            return self.probe(receipt, timeout)
        self.assertEqual(self.reclaim(interrupted), 0)
        self.assertFalse(cache.journal_clear(self.reports))
        self.assertEqual(self.reclaim(), 0)
        self.assertTrue(self.pack.exists())

    def test_missing_regeneration_source_prevents_release(self):
        self.obj.rename(self.obj.with_name('unavailable'))
        probe = mock.Mock(side_effect=self.probe)
        self.assertEqual(self.reclaim(probe), 0)
        probe.assert_not_called()
        self.assertTrue(self.pack.exists())
