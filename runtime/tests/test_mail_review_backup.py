"""Synthetic backup/restore and configured OAuth regression checks JR-007/010."""
import hashlib,importlib.util,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import project_backup_jobs as jobs
import project_backup_store as engine
import rclone_jodata_oauth as oauth
from jodata_core import site_config


class MailReviewBackupTests(unittest.TestCase):
    def test_equal_large_files_share_verified_transport_and_restore_both(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);source=root/'source';source.mkdir();store=root/'store'
            raw=b'A'*(32*1024**2)+b'tail'
            (source/'a.bin').write_bytes(raw);(source/'b.bin').write_bytes(raw)
            progress={}
            for _ in range(10):
                state,progress=engine.run_slice(source,store,'JoMeasure',progress,max_files=20)
                if state=='DONE':break
                self.assertEqual(state,'CONTINUE')
            self.assertEqual(state,'DONE')
            data=json.loads(engine.list_manifests(store,'JoMeasure')[-1].read_text())
            with patch.object(jobs,'STORE',store):layout=jobs.cloud_layout(data)
            self.assertEqual(len(layout['files']),2)
            self.assertEqual(len({x['path'] for x in layout['files']}),2)
            recipes=layout['original_file_recipes'];self.assertEqual({x['path'] for x in recipes},{'a.bin','b.bin'})
            self.assertEqual(recipes[0]['chunks'],recipes[1]['chunks'])
            for recipe in recipes:
                restored=b''.join((store/'objects'/r['sha256']).read_bytes() for r in recipe['chunks'])
                self.assertEqual(hashlib.sha256(restored).hexdigest(),recipe['sha256'])
                self.assertEqual(restored,raw)

    def test_default_gate_uses_configured_oauth_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            custom=Path(tmp)/'custom.conf'
            custom.write_text('[jodata-drive]\ntype=drive\nclient_id=synthetic\nclient_secret=synthetic\ntoken={"refresh_token":"synthetic"}\n')
            cfg=site_config.local();cfg={**cfg,'worker':{**cfg['worker'],'oauth_config':str(custom)}}
            with patch.object(site_config,'local',return_value=cfg):
                spec=importlib.util.spec_from_file_location('review_jobs',jobs.__file__)
                candidate=importlib.util.module_from_spec(spec);spec.loader.exec_module(candidate)
                self.assertEqual(candidate.OAUTH,custom);self.assertTrue(candidate.own_client_ready())
                spec=importlib.util.spec_from_file_location('review_oauth',oauth.__file__)
                reader=importlib.util.module_from_spec(spec);spec.loader.exec_module(reader)
                self.assertEqual(reader.CONFIG,custom)
