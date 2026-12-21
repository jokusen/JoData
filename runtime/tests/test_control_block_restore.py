import hashlib,json,tempfile,unittest,time
from pathlib import Path
from unittest.mock import patch
import project_backup_control as c
import project_backup_jobs as j
import project_backup_budget as b
import test_backup_dependency as dep

class BlockRestoreTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup)
        self.root=Path(self.t.name);self.store=self.root/"store";self.store.mkdir()
        self.objects=self.store/"objects";self.objects.mkdir()
        self.raw=b"abc"*5000;self.sha=hashlib.sha256(self.raw).hexdigest()
        self.obj=self.objects/self.sha;self.obj.write_bytes(self.raw)
        self.entry=dict(path="sqlite/example.gz",sha256=self.sha,size=len(self.raw))
        self.manifest=self.root/"manifest.json";self.manifest.write_text(json.dumps({"files":[self.entry]}))
        self.block=patch.object(c,"RESTORE_BLOCK",4096);self.block.start();self.addCleanup(self.block.stop)
    def verify(self,allow=True):
        calls=[]
        def admit(store,home,peak):
            calls.append(peak);return b.plan(0 if allow else b.STORE_CEILING,100*b.GIB,peak)
        with patch.object(b,"admission",side_effect=admit):
            result,cap=c.verify_control_sequential(self.store,self.manifest)
        self.assertEqual(calls,[4096+b.OVERHEAD]);return result,cap
    def test_large_block_restore(self):
        result,cap=self.verify();self.assertIsNone(cap);self.assertEqual(result["verification_mode"],"sequential_physical_block_readback")
        self.assertEqual(result["bytes"],len(self.raw));self.assertEqual(result["block_files"],1)
        self.assertEqual(self.obj.read_bytes(),self.raw);self.assertFalse(list((self.store/"staging").iterdir()))
    def test_denied_before_writer(self):
        with patch.object(c,"restore_large_entry") as fn:
            result,cap=self.verify(False)
            fn.assert_not_called()
        self.assertIsNone(result);self.assertFalse(cap["allowed"])
    def test_same_size_corruption(self):
        self.obj.write_bytes(b"x"*len(self.raw))
        with self.assertRaisesRegex(ValueError,"aggregate restore mismatch"):self.verify()
        self.assertFalse(list((self.store/"staging").iterdir()))
    def test_timeout(self):
        with self.assertRaises(TimeoutError):c.verify_control_sequential(self.store,self.manifest,seconds=-1)
    def test_cloud_compare_same_coverage(self):
        reports=self.root/"reports";reports.mkdir();g="a"*32;folder=self.store/"manifests"/c.PROJECT;folder.mkdir(parents=True)
        old={"database_index":0,"decompressed_sha256":"b"*64}
        (folder/("1-"+g+".json")).write_text(json.dumps(dict(generation=g,project=c.PROJECT,restore_verified=True,database_restore_recipes=[old])))
        receipt=reports/f"cloud-{c.PROJECT}.json"
        proof=dict(schema="jodata-cloud-generation-v1",project=c.PROJECT,generation=g,external_verified=True,restore_verified=True)
        receipt.write_text(json.dumps(proof))
        new=dict(old,decompressed_sha256="c"*64)
        self.assertEqual(c.cloud_database_updates(self.store,reports,[new]),{"cloud_reference_generation":g,"cloud_database_updates":[0]})
        self.assertEqual(c.cloud_database_updates(self.store,reports,[old])["cloud_database_updates"],[])
        receipt.write_text(json.dumps(dict(proof,external_verified=False)))
        self.assertEqual(c.cloud_database_updates(self.store,reports,[new]),{})

class UpdatedDependencyTests(unittest.TestCase):
    setUp=dep.BackupDependencyTests.setUp
    row=dep.BackupDependencyTests.row
    change=dep.BackupDependencyTests.change
    finish=dep.BackupDependencyTests.finish
    control_result=dep.BackupDependencyTests.control_result
    def test_changed_hash_same_coverage(self):
        self.change(self.control,progress=json.dumps({"missing":[]}))
        proof={"generation":"a"*32,"external_verified":True,"restore_verified":True}
        self.change(self.cloud,progress=json.dumps(proof))
        self.finish(self.control,progress=dict(self.control_result([]),cloud_reference_generation=proof["generation"],cloud_database_updates=[0]))
        self.assertEqual(self.row(self.cloud)["due"],self.now)
    def test_reference_mismatch_and_unverified(self):
        self.change(self.control,progress=json.dumps({"missing":[]}))
        for proof in ({"generation":"b"*32,"external_verified":True,"restore_verified":True},{"generation":"a"*32,"external_verified":False,"restore_verified":True}):
            self.change(self.cloud,progress=json.dumps(proof))
            self.finish(self.control,progress=dict(self.control_result([]),cloud_reference_generation="a"*32,cloud_database_updates=[0]))
            self.assertGreater(self.row(self.cloud)["due"],self.now)

    def test_running_cloud_not_replaced_by_newer_recipe(self):
        self.change(self.control,progress=json.dumps({"missing":[]}))
        proof={"generation":"a"*32,"part":4,"external_verified":True,"restore_verified":True}
        self.change(self.cloud,state="CONTINUE",progress=json.dumps(proof))
        before=self.row(self.cloud)
        self.finish(self.control,progress=dict(self.control_result([]),cloud_reference_generation=proof["generation"],cloud_database_updates=[0]))
        self.assertEqual(self.row(self.cloud),before)
