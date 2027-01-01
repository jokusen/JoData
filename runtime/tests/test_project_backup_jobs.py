import importlib.util
from contextlib import closing
import sqlite3
import tempfile
import unittest
from pathlib import Path

AVAILABLE = importlib.util.find_spec('project_backup_jobs') is not None
if AVAILABLE:
    import project_backup_jobs as jobs


class JobSafety(unittest.TestCase):
    def test_module_exists(self):
        self.assertTrue(AVAILABLE, 'backup adapter is missing')

    @unittest.skipUnless(AVAILABLE, 'adapter pending')
    def test_sqlite_snapshot_is_consistent_and_original_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            original = root/'live.sqlite3'
            with closing(sqlite3.connect(original)) as db:
                db.execute('create table evidence(value)')
                db.execute('insert into evidence values (42)')
                db.commit()
            before = original.read_bytes()
            receipt = jobs.sqlite_capture(original, root/'copies')
            self.assertEqual(original.read_bytes(), before)
            copy = root/'copies'/receipt['file']
            with closing(sqlite3.connect(copy)) as db:
                self.assertEqual(db.execute('select value from evidence').fetchall(), [(42,)])
            self.assertTrue(receipt['integrity_verified'])
            second = jobs.sqlite_capture(original, root/'copies')
            self.assertEqual(receipt['sha256'], second['sha256'])
            self.assertEqual(len(list((root/'copies').glob('*.sqlite3'))), 1)

    @unittest.skipUnless(AVAILABLE, 'adapter pending')
    def test_cloud_gate_requires_own_client_and_token(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp)/'rclone.conf'
            self.assertFalse(jobs.own_client_ready(config))
            config.write_text('[jodata-drive]\ntype=drive\nclient_id=client\nclient_secret=secret\n')
            self.assertFalse(jobs.own_client_ready(config))
            config.write_text(config.read_text()+'token={"access_token":"value","refresh_token":"value"}\n')
            self.assertTrue(jobs.own_client_ready(config))

    @unittest.skipUnless(AVAILABLE, 'adapter pending')
    def test_source_allowlist_and_cloud_never_marks_local_as_external(self):
        self.assertIn('JoMeasure', jobs.PROJECTS)
        self.assertIn('JoData', jobs.PROJECTS)
        self.assertEqual(jobs.cloud_wait()['external_verified'], False)
        self.assertEqual(jobs.cloud_wait()['state'], 'WAIT_PROOF')

    @unittest.skipUnless(AVAILABLE, 'adapter pending')
    def test_database_wrong_device_and_expired_budget_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root/'source.sqlite3'
            with closing(sqlite3.connect(source)) as db:
                db.execute('create table evidence(value)')
            with self.assertRaises(ValueError):
                jobs.sqlite_capture(source, root/'copies', expected_device=source.stat().st_dev+1)
            with self.assertRaises(TimeoutError):
                jobs.sqlite_capture(source, root/'copies', seconds=-1)

    @unittest.skipUnless(AVAILABLE, 'adapter pending')
    def test_cloud_job_without_oauth_never_starts_network(self):
        from unittest.mock import patch
        with patch.object(jobs, 'own_client_ready', return_value=False):
            state, receipt=jobs.cloud_run('JoMeasure',{})
        self.assertEqual(state,'WAIT_PROOF')
        self.assertFalse(receipt['external_verified'])

    @unittest.skipUnless(AVAILABLE, 'adapter pending')
    def test_cloud_parts_preserve_exact_file_set_with_bounded_size(self):
        rows=[{'path':str(i),'size':4,'sha256':str(i)} for i in range(7)]
        parts=jobs.partition_files(rows,limit=10)
        self.assertEqual([r for part in parts for r in part],rows)
        self.assertTrue(all(sum(r['size'] for r in p)<=10 for p in parts))
        with self.assertRaises(ValueError):
            jobs.partition_files([{'size':11}],limit=10)

    @unittest.skipUnless(AVAILABLE, 'adapter pending')
    def test_cloud_generation_requires_every_restored_part(self):
        import json, sys, types
        from unittest.mock import patch
        import project_backup_store as engine
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);source=root/'source';source.mkdir()
            for i in range(3):(source/f'{i}.txt').write_text(str(i))
            store=root/'store';reports=root/'reports'
            state,_=engine.run_slice(source,store,'JoMeasure',{},max_files=20)
            self.assertEqual(state,'DONE')
            def pack(st,m,out):out.write_bytes(b'pack')
            def upload(path,seconds):
                generation=path.name.removesuffix('.tar.gz')
                manifest=next((store/'manifests/JoMeasure/parts').glob('**/*.json'))
                for p in (store/'manifests/JoMeasure/parts').glob('**/*.json'):
                    d=json.loads(p.read_text())
                    if d['generation']==generation:break
                return {'project':'JoMeasure','generation':generation,'files':len(d['files']),
                        'external_verified':True,'restore_verified':True,'archive_bytes':4}
            fake=types.SimpleNamespace(build_pack=pack,upload=upload,ResourceLimit=type('ResourceLimit',(ValueError,),{}))
            partition=jobs.partition_files
            import project_backup_budget as budget
            # This fixture exercises the real admission calculation, not an
            # external du process or host free-space-dependent assertion.
            def fixture_du(argv, *, text, timeout):
                self.assertEqual(argv, ['du','-s','-B1',str(store)])
                self.assertIs(text, True)
                self.assertEqual(timeout, 10)
                allocated = sum(p.stat().st_blocks * 512
                                for p in (store, *store.rglob('*')))
                return f'{allocated}\t{store}\n'
            with patch.dict(sys.modules,{'project_backup_cloud':fake}),patch.object(jobs,'STORE',store),patch.object(jobs,'REPORTS',reports),patch.object(jobs,'own_client_ready',return_value=True),patch.object(jobs,'media_ready',return_value=None),patch.object(jobs,'partition_files',side_effect=lambda rows,**kw:partition(rows,limit=1)),patch.object(budget.subprocess,'check_output',side_effect=fixture_du) as measure,patch.object(budget.shutil,'disk_usage',return_value=types.SimpleNamespace(free=budget.DISK_RESERVE+budget.STORE_CEILING)):
                progress={}
                pinned_generation=None
                for i in range(6):
                    state,progress=jobs.cloud_run('JoMeasure',progress)
                    if i==0:
                        pinned_generation=progress['generation']
                        (source/'0.txt').write_text('x')
                        self.assertEqual(engine.run_slice(source,store,'JoMeasure',{},max_files=20)[0],'DONE')
                    self.assertEqual(state,'CONTINUE')
                    self.assertFalse((reports/'projektsicherung/cloud-JoMeasure.json').exists())
                state,result=jobs.cloud_run('JoMeasure',progress)
                self.assertEqual(state,'DONE')
                self.assertEqual((result['parts'],result['files']),(3,3))
                self.assertEqual(result['generation'],pinned_generation)
                self.assertTrue(result['external_verified'])
                self.assertGreater(measure.call_count,0)

    @unittest.skipUnless(AVAILABLE,'adapter pending')
    def test_status_distinguishes_verified_cloud_from_oauth_wait(self):
        import json
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            reports=Path(tmp);(reports/'projektsicherung').mkdir()
            (reports/'projektsicherung/cloud-one.json').write_text(json.dumps({'external_verified':True}))
            with patch.object(jobs,'REPORTS',reports),patch.object(jobs,'own_client_ready',return_value=True):
                state=jobs.status()['cloud']
            self.assertTrue(state['external_verified'])
            self.assertEqual(state['state'],'PARTIAL')
            self.assertNotIn('kein Uploadversuch',state['reason'])

    @unittest.skipUnless(AVAILABLE,'adapter pending')
    def test_cloud_layout_chunks_large_files_and_preserves_restore_recipe(self):
        import json,hashlib
        from unittest.mock import patch
        import project_backup_store as engine
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);source=root/'source';source.mkdir();(source/'large.bin').write_bytes(b'abcdefghij')
            store=root/'store';self.assertEqual(engine.run_slice(source,store,'JoMeasure',{},max_files=20)[0],'DONE')
            manifest=engine.list_manifests(store,'JoMeasure')[-1];data=json.loads(manifest.read_text())
            with patch.object(jobs,'STORE',store):layout=jobs.cloud_layout(data,limit=4)
            self.assertEqual([r['size'] for r in layout['files']],[4,4,2])
            recipe=layout['original_file_recipes'][0]
            restored=b''.join((store/'objects'/r['sha256']).read_bytes() for r in recipe['chunks'])
            self.assertEqual(hashlib.sha256(restored).hexdigest(),data['files'][0]['sha256'])


if __name__ == '__main__':
    unittest.main()
