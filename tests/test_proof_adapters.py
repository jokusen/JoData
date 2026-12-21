import hashlib,json,os,sqlite3,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch,Mock
from jodata import manifest as m,file_proof as f,approval_io as a

class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.roots={r:Path('/fixture')/r for r in ('source','keeper_a','keeper_b')}
        self.sources={'source':(self.roots['source'],)}
        self.media={r:(str(p),'uuid-'+r,'synthetic') for r,p in self.roots.items()}
        self.keepers={'keeper_a','keeper_b'}
    def row(self,name='a.bin'):
        return dict(source_role='source',source=str(self.roots['source']/name),bytes=9,allocated_bytes=4096,sha256='a'*64,copy_paths={r:str(self.roots[r]/name) for r in self.keepers},fingerprints={r:[i,10+i,9,3,4] for i,r in enumerate(self.roots,1)})
    def candidate(self,e):
        return m.candidate(e,sources=self.sources,keepers=self.keepers,media=self.media,max_file=1024**3)
    def validate(self,rows,pin=None):
        raw=json.dumps({'schema':'jodata-duplicate-batch-v1','entries':rows}).encode()
        return m.exact_plan(raw,pin or hashlib.sha256(raw).hexdigest(),candidate=self.candidate,max_manifest=512*1024,max_count=256,max_bytes=8*1024**3)
    def test_exact(self):self.assertEqual(self.validate([self.row()])['entries'],[self.row()])
    def test_wrong_pin(self):
        with self.assertRaisesRegex(ValueError,'MANIFEST_PIN'):self.validate([self.row()],'b'*64)
    def test_duplicate_sources(self):
        with self.assertRaisesRegex(ValueError,'OVERLAPPING_SOURCE_KEEPER'):self.validate([self.row(),self.row()])
    def test_alias_devices(self):
        e=self.row();e['fingerprints']['keeper_b'][0]=e['fingerprints']['keeper_a'][0]
        with self.assertRaisesRegex(ValueError,'DEVICE_ALIAS'):self.validate([e])
    def test_source_scope(self):
        e=self.row();e['source']='/fixture/private/a.bin'
        with self.assertRaisesRegex(ValueError,'SOURCE_SCOPE'):self.validate([e])
    def test_noncanonical_path(self):
        e=self.row();e['source']='/fixture/source/./a.bin'
        with self.assertRaisesRegex(ValueError,'SOURCE_SCOPE'):self.validate([e])
    def test_keeper_scope(self):
        e=self.row();e['copy_paths']['keeper_a']='/fixture/private/a.bin'
        with self.assertRaisesRegex(ValueError,'KEEPER_SCOPE'):self.validate([e])
    def test_role_denied(self):
        e=self.row();e['copy_paths']['unapproved']=e['copy_paths'].pop('keeper_a')
        with self.assertRaisesRegex(ValueError,'KEEPER_ROLES'):self.validate([e])
    def test_boolean_size(self):
        e=self.row();e['bytes']=True
        with self.assertRaisesRegex(ValueError,'SIZE_OR_HASH'):self.validate([e])
    def test_bad_fingerprint_type(self):
        e=self.row();e['fingerprints']=None
        with self.assertRaisesRegex(ValueError,'FINGERPRINT_SCOPE'):self.validate([e])
    def test_duplicate_json_key(self):
        raw=b'{"schema":"jodata-duplicate-batch-v1","entries":[],"entries":[]}'
        with self.assertRaisesRegex(ValueError,'DUPLICATE_JSON_KEY'):m.exact_plan(raw,hashlib.sha256(raw).hexdigest(),candidate=self.candidate,max_manifest=512*1024,max_count=256,max_bytes=8*1024**3)
    def test_empty_batch(self):
        with self.assertRaisesRegex(ValueError,'BATCH_LIMIT'):self.validate([])

class FileProofTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.root=Path(t.name);self.p=self.root/'file.bin';self.p.write_bytes(b'fixture')
        self.device=self.root.stat().st_dev
    def digest(self,p=None,**kw):
        return f.checked_digest(str(p or self.p),str(self.root),7,time.monotonic()+3,kw.get('device',self.device),max_single_bytes=kw.get('limit',1024))
    def test_real_digest(self):
        digest,info=self.digest()
        self.assertEqual(digest,hashlib.sha256(b'fixture').hexdigest())
        self.assertEqual(info['inode'],self.p.stat().st_ino)
    def test_existing_checked_opener_adapter(self):
        opener=Mock(side_effect=f.open_checked)
        digest,info=f.checked_digest(str(self.p),str(self.root),7,time.monotonic()+3,self.device,max_single_bytes=1024,open_checked=opener)
        self.assertEqual(digest,hashlib.sha256(b'fixture').hexdigest())
        opener.assert_called_once()
    def test_size_cap(self):
        with self.assertRaisesRegex(ValueError,'SIZE_EXCEEDED'):self.digest(limit=1)
    def test_wrong_device(self):
        with self.assertRaisesRegex(ValueError,'MISSING_OR_CHANGED'):self.digest(device=self.device+1)
    def test_link_denied(self):
        p=self.root/'link';p.symlink_to(self.p)
        with self.assertRaises(ValueError):self.digest(p)
    def test_parent_link_denied(self):
        p=self.root/'linkdir';p.symlink_to(self.root)
        with self.assertRaises(OSError):self.digest(p/self.p.name)
    def test_traversal_denied(self):
        with self.assertRaisesRegex(ValueError,'OUTSIDE_ALLOWED_ROOT'):self.digest(self.root/'..'/self.root.name/self.p.name)
    def test_scoped_handle(self):
        with f.scoped_directory(self.root,self.root,self.device) as fd:
            self.assertEqual(os.fstat(fd).st_ino,self.root.stat().st_ino)
    def test_scoped_symlink_denied(self):
        p=self.root/'dir';p.symlink_to(self.root)
        with self.assertRaises(OSError):
            with f.scoped_directory(self.root,p,self.device):pass
    def test_mount_role_and_readonly(self):
        roles={'read_only':(str(self.root),'synthetic-id','test')}
        with patch('jodata.file_proof.subprocess.run',return_value=Mock(stdout='synthetic-id rw\n')):
            self.assertEqual(f.verify_media(roles,read_only_roles={'read_only'},worker_roles=None),{})
        with patch('jodata.file_proof.subprocess.run',return_value=Mock(stdout='synthetic-id ro\n')):
            self.assertTrue(f.verify_media(roles,read_only_roles={'read_only'},worker_roles=None)['read_only']['read_only'])
            self.assertEqual(f.verify_media(roles,read_only_roles={'read_only'},worker_roles=set()),{})
    def test_mount_uuid_mismatch(self):
        roles={'x':(str(self.root),'expected','test')}
        with patch('jodata.file_proof.subprocess.run',return_value=Mock(stdout='wrong rw\n')):
            self.assertEqual(f.verify_media(roles,read_only_roles=set(),worker_roles=None),{})
    def test_baseline_requires_independent_devices(self):
        e={'source_role':'source','copy_paths':{'a':'x','b':'y'}}
        with self.assertRaisesRegex(ValueError,'MEDIA_UNCONFIRMED'):f.baseline(e,lambda r:(self.root,'fixture',self.device),media_registry={},verify_media=lambda x:{})
    def test_baseline_rejects_readonly_source(self):
        e={'source_role':'source','copy_paths':{'a':'x','b':'y'}}
        roles={'source':1,'a':2,'b':3}
        registry={r:(self.root,r,'fixture') for r in roles}
        def verify(_):return {r:dict(device=d,uuid=r,read_only=r=='source') for r,d in roles.items()}
        with self.assertRaisesRegex(ValueError,'SOURCE_READ_ONLY'):f.baseline(e,lambda r:(self.root,r,roles[r]),media_registry=registry,verify_media=verify)

class ApprovalTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.root=Path(t.name);self.p=self.root/'manifest.json'
        self.raw=b'{"synthetic":true}';self.p.write_bytes(self.raw)
        self.pin=hashlib.sha256(self.raw).hexdigest()
        self.target=lambda r:r/'grants'/'approved.json'
    def register(self):
        def validate(raw,pin):
            if raw!=self.raw or pin!=self.pin:raise ValueError('PIN')
        a.register(self.root,self.p,self.pin,validate=validate,target_path=self.target)
    def test_register_and_read(self):
        self.register();p=self.target(self.root)
        self.assertEqual(a.read_envelope(p),(self.pin,self.raw))
        self.assertEqual(p.stat().st_mode&0o777,0o600)
        self.assertEqual(list(p.parent.iterdir()),[p])
    def test_no_overwrite(self):
        self.register();p=self.target(self.root);old=p.read_bytes()
        with self.assertRaises(FileExistsError):self.register()
        self.assertEqual(p.read_bytes(),old);self.assertEqual(list(p.parent.iterdir()),[p])
    def test_wrong_manifest(self):
        self.p.write_bytes(b'other')
        with self.assertRaisesRegex(ValueError,'PIN'):self.register()
        self.assertFalse(self.target(self.root).exists())
    def test_public_grant_denied(self):
        self.register();p=self.target(self.root);p.chmod(0o644)
        with self.assertRaises(ValueError):a.read_envelope(p)
    def test_symbolic_grant_denied(self):
        p=self.target(self.root);p.parent.mkdir();p.symlink_to(self.p)
        self.assertIsNone(a.read_envelope(p))
    def test_private_read_limit(self):
        self.p.chmod(0o600)
        with self.assertRaisesRegex(ValueError,'SIZE_LIMIT'):a.read_private(self.p,1)
    def test_journal_binding_and_durability(self):
        p=self.root/'journal';p.touch(mode=0o600)
        with p.open('w') as stream:a.audit(stream,'INTENT',manifest_sha256=self.pin,index=0)
        raw,events=a.journal_events(p,self.pin,0)
        self.assertEqual(events[0]['event'],'INTENT')
        with self.assertRaisesRegex(ValueError,'JOURNAL_BINDING'):a.journal_events(p,self.pin,1)
