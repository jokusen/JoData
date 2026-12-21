import configparser
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
from urllib.parse import parse_qs, urlsplit

HERE = Path(__file__).parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'backup_engine'), str(HERE.parent / 'oauth_setup')]
import project_backup_store as store
MODULE = HERE / 'project_backup_cloud.py'
if not MODULE.exists():
    MODULE = HERE.parent / 'project_backup_cloud.py'
spec = importlib.util.spec_from_file_location('cloud', MODULE)
cloud = importlib.util.module_from_spec(spec)
if Path(spec.origin).exists():
    spec.loader.exec_module(cloud)


class CloudTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        space = mock.patch.object(cloud.shutil, 'disk_usage', return_value=type('Disk', (), {'free': 100 * 1024 ** 3})())
        space.start()
        self.addCleanup(space.stop)
        self.root = Path(self.tmp.name)
        self.source = self.root / 'source'
        self.source.mkdir()
        (self.source / 'first.txt').write_bytes(b'safe-project-data')
        (self.source / 'same.txt').write_bytes(b'safe-project-data')
        self.cas = self.root / 'cas'
        for _ in range(10):
            state, progress = store.run_slice(self.source, self.cas, 'Demo', {})
            if state == 'DONE':
                break
        self.assertEqual(state, 'DONE', progress)
        self.manifest = self.cas / progress['manifest']
        self.pack = self.root / 'generation.tar.gz'
        self.config = self.root / 'config' / 'jodata.conf'
        self.config.parent.mkdir(mode=0o700)
        self.config.write_text('[jodata-drive]\ntype=drive\nscope=drive\nclient_id=123-test.apps.googleusercontent.com\nclient_secret=GOCSPX-test-only-secret\nroot_folder_id=abcdefghijklmnop\ntoken={"access_token":"access","refresh_token":"refresh"}\n')
        os.chmod(self.config, 0o600)
        self.remote = {}
        self.transfer_calls = 0
        self.now = 0.0

    def clock(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds

    def upload(self, *args, **kwargs):
        return cloud.upload(*args, clock=self.clock, sleep=self.sleep, **kwargs)

    def file_metadata(self):
        return {**self.folder('private-archive-file'), 'mimeType': 'application/gzip'}

    def folder(self, ident):
        return {'id': ident, 'mimeType': 'application/vnd.google-apps.folder', 'trashed': False,
                'shared': False, 'ownedByMe': True, 'permissions': [{'type': 'user', 'role': 'owner'}]}

    def api(self, method, url, *, headers=None, data=None, timeout=None):
        if url.endswith('/token'):
            self.assertNotIn('secret', url)
            return {'access_token': 'refreshed-access'}
        self.assertEqual(headers['Authorization'], 'Bearer refreshed-access')
        if '/files?' in url:
            query = parse_qs(urlsplit(url).query).get('q', [''])[0]
            if '.tar.gz' in query:
                return {'files': [self.file_metadata()] if self.remote else []}
            return {'files': [self.folder('safe-existing-folder')]}
        if '/files/private-archive-file?' in url:
            return self.file_metadata()
        return self.folder(url.split('/files/')[1].split('?')[0])

    def rclone(self, args, **kwargs):
        self.transfer_calls += 1
        self.assertIn('--immutable', args)
        self.assertIn('--checksum', args)
        self.assertIn('--drive-root-folder-id', args)
        self.assertEqual(kwargs['stdout'], subprocess.DEVNULL)
        self.assertEqual(kwargs['stderr'], subprocess.DEVNULL)
        src, dst = args[2], args[3]
        if src.startswith('jodata-drive:'):
            Path(dst).write_bytes(self.remote[src])
        else:
            self.remote[dst] = Path(src).read_bytes()
        return subprocess.CompletedProcess(args, 0)

    def test_self_contained_pack_restores_all_files_with_deduplicated_objects(self):
        cloud.build_pack(self.cas, self.manifest, self.pack)
        data, result = cloud.verify_pack(self.pack)
        self.assertEqual(result, {'files': 2, 'bytes': 34, 'verified': True})
        with tarfile.open(self.pack) as archive:
            self.assertEqual(len(archive.getnames()), 2)
            self.assertEqual(archive.getnames()[0], 'MANIFEST.json')
        second = self.root / 'second.tar.gz'
        cloud.build_pack(self.cas, self.manifest, second)
        self.assertEqual(self.pack.read_bytes(), second.read_bytes())
        with self.assertRaises(FileExistsError):
            cloud.build_pack(self.cas, self.manifest, self.pack)

    def test_corrupt_cas_is_rejected_before_publication(self):
        next((self.cas / 'objects').iterdir()).write_bytes(b'corrupt')
        with self.assertRaises(ValueError):
            cloud.build_pack(self.cas, self.manifest, self.pack)
        self.assertFalse(self.pack.exists())

    def test_tar_traversal_and_links_are_rejected_without_extracting(self):
        manifest = self.manifest.read_bytes()
        for name, kind in [('../escaped', tarfile.REGTYPE), ('objects/' + 'a' * 64, tarfile.SYMTYPE)]:
            with self.subTest(name=name):
                with tarfile.open(self.pack, 'w:gz') as archive:
                    member = tarfile.TarInfo('MANIFEST.json')
                    member.size = len(manifest)
                    archive.addfile(member, io.BytesIO(manifest))
                    member = tarfile.TarInfo(name)
                    member.type = kind
                    member.linkname = '../escaped'
                    archive.addfile(member, io.BytesIO(b''))
                with self.assertRaises(ValueError):
                    cloud.verify_pack(self.pack)
                self.assertFalse((self.root / 'escaped').exists())

    def test_full_upload_return_download_and_restore_are_required_for_receipt(self):
        cloud.build_pack(self.cas, self.manifest, self.pack)
        receipt = self.upload(self.pack, config=self.config, run=self.rclone, request=self.api)
        self.assertTrue(receipt['restore_verified'])
        self.assertEqual(receipt['sha256'], hashlib.sha256(self.pack.read_bytes()).hexdigest())
        self.assertEqual(receipt['files'], 2)
        self.assertEqual(self.transfer_calls, 2)

    def test_shared_non_owner_and_ambiguous_target_prevent_all_transfers(self):
        cloud.build_pack(self.cas, self.manifest, self.pack)
        for changes in [{'shared': True}, {'ownedByMe': False},
                        {'permissions': [{'type': 'anyone', 'role': 'reader'}]}]:
            def unsafe(method, url, **kw):
                result = self.api(method, url, **kw)
                return {**result, **changes} if '/files/' in url else result
            with self.assertRaises(ValueError):
                self.upload(self.pack, config=self.config, run=self.rclone, request=unsafe)
        def duplicate(method, url, **kw):
            result = self.api(method, url, **kw)
            return {'files': [self.folder('one'), self.folder('two')]} if '/files?' in url else result
        with self.assertRaises(ValueError):
            self.upload(self.pack, config=self.config, run=self.rclone, request=duplicate)
        def shared_child(method, url, **kw):
            result = self.api(method, url, **kw)
            return {'files': [{**self.folder('shared-child-folder'), 'shared': True}]} if '/files?' in url else result
        with self.assertRaises(ValueError):
            self.upload(self.pack, config=self.config, run=self.rclone, request=shared_child)
        self.assertEqual(self.transfer_calls, 0)

    def test_corrupt_return_download_never_produces_restore_receipt(self):
        cloud.build_pack(self.cas, self.manifest, self.pack)
        def corrupt(args, **kw):
            result = self.rclone(args, **kw)
            if args[2].startswith('jodata-drive:'):
                Path(args[3]).write_bytes(b'not-the-backup')
            return result
        with self.assertRaises(ValueError):
            self.upload(self.pack, config=self.config, run=corrupt, request=self.api)

    def test_absent_own_client_blocks_before_any_network_call(self):
        cloud.build_pack(self.cas, self.manifest, self.pack)
        self.config.unlink()
        def forbidden(*args, **kw):
            self.fail('unexpected network or transfer')
        with self.assertRaises(ValueError):
            self.upload(self.pack, config=self.config, run=forbidden, request=forbidden)

    def test_restore_budget_preserves_five_gib_system_reserve(self):
        cloud.build_pack(self.cas, self.manifest, self.pack)
        with mock.patch.object(cloud.shutil, 'disk_usage', return_value=type('Disk', (), {'free': 5 * 1024 ** 3})()):
            with self.assertRaises(ValueError):
                cloud.verify_pack(self.pack)

    def test_missing_target_folders_are_created_only_under_checked_private_parent(self):
        cloud.build_pack(self.cas, self.manifest, self.pack)
        parents = []
        def create(method, url, **kw):
            if '/files?' in url and method == 'GET':
                if '.tar.gz' in parse_qs(urlsplit(url).query).get('q', [''])[0]:
                    return self.api(method, url, **kw)
                return {'files': []}
            if method == 'POST' and url.startswith(cloud.API):
                value = json.loads(kw['data'])
                parents.append(value['parents'][0])
                return {'id': 'new-private-folder-' + str(len(parents))}
            return self.api(method, url, **kw)
        receipt = self.upload(self.pack, config=self.config, run=self.rclone, request=create)
        self.assertEqual(parents, ['abcdefghijklmnop', 'new-private-folder-1'])
        self.assertTrue(receipt['restore_verified'])

    def test_existing_shared_archive_blocks_before_any_transfer(self):
        cloud.build_pack(self.cas, self.manifest, self.pack)
        def shared_file(method, url, **kw):
            if '.tar.gz' in parse_qs(urlsplit(url).query).get('q', [''])[0]:
                return {'files': [{**self.file_metadata(), 'shared': True}]}
            return self.api(method, url, **kw)
        with self.assertRaises(ValueError):
            self.upload(self.pack, config=self.config, run=self.rclone, request=shared_file)
        self.assertEqual(self.transfer_calls, 0)

    def test_post_upload_shared_archive_has_no_external_receipt(self):
        cloud.build_pack(self.cas, self.manifest, self.pack)
        def shared_file(method, url, **kw):
            if '/files/private-archive-file?' in url:
                return {**self.file_metadata(), 'shared': True}
            return self.api(method, url, **kw)
        with self.assertRaises(ValueError):
            self.upload(self.pack, config=self.config, run=self.rclone, request=shared_file)
        self.assertEqual(self.transfer_calls, 1)

    def test_direct_api_calls_are_paced_at_one_per_second_including_token_refresh(self):
        called = []
        request = cloud.paced_request(lambda *a, **k: called.append(self.now), self.clock, self.sleep)
        for _ in range(3):
            request('GET', 'synthetic')
        self.assertEqual(called, [0.0, 1.0, 2.0])


if __name__ == '__main__':
    unittest.main()
