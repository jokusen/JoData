import os, json, zipfile, tempfile, unittest
from pathlib import Path
import seagate_auto as j

class Fixture(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory()
  self.addCleanup(self.tmp.cleanup)
  self.root=Path(self.tmp.name)
  self.src=self.root/'src'; self.dst=self.root/'dst';self.rep=self.root/'reports'
  for d in (self.src,self.dst,self.rep):d.mkdir()
  self.path=self.src/'sample.zip'
  self.source=('source',j.SOURCE_UUID); self.target=('target',j.TARGET_UUID)
  (self.rep/j.POLICY_FILE).write_text(json.dumps(j.POLICY)); os.chmod(self.rep/j.POLICY_FILE,0o600)
  self.archive([('pictures/a.txt',b'apple'),('b.txt',b'banana')])
 def archive(self,items):
  with zipfile.ZipFile(self.path,'w') as z:
   for n,b in items:z.writestr(n,b)
  s=self.path.stat()
  (self.rep/j.INVENTORY).write_text(json.dumps({'archives':[{'path':str(self.path),'type':'zip','size':s.st_size,'mtime_ns':s.st_mtime_ns}]}))
 def mounts(self,role):
  path,uuid=(self.src,self.source[1]) if role==j.SOURCE_ROLE else (self.dst,self.target[1])
  return path,uuid,path.stat().st_dev
 def runjob(self,**kwargs):
  return j.run(self.rep,self.mounts,{},scope=(self.src,self.dst),same_device_for_fixture=True,free_bytes=kwargs.pop('free',lambda _:500*j.GIB),**kwargs)
 def finish(self):
  for i in range(20):
   s,p=self.runjob(steps=1)
   if p.get('result')=='PUBLISHED':return p
  self.fail('no publication')
 def published(self):return list(self.dst.glob('JoData_Seagate_Auto_*'))
 def test_resume_and_readback(self):
  self.runjob(steps=1)
  self.assertFalse(self.published())
  with self.assertRaises(InterruptedError):self.runjob(steps=1,interrupt=lambda:(_ for _ in ()).throw(InterruptedError()))
  self.assertFalse(self.published())
  a=self.finish()
  self.assertEqual(len(self.published()),1)
  d=self.published()[0]
  self.assertEqual((d/'Daten/pictures/a.txt').read_bytes(),b'apple')
  self.assertEqual(json.loads((d/'JoData_Abnahme.json').read_text())['verified_files'],2)
  self.assertEqual(a['published_total'],1)
  self.runjob(); self.assertEqual(len(self.published()),1)
 def test_revocation_between_ticks(self):
  self.runjob(steps=1)
  (self.rep/j.POLICY_FILE).unlink()
  self.assertEqual(self.runjob()[0],'WAIT_APPROVAL');self.assertFalse(self.published())
 def test_free_space_and_identity(self):
  self.assertEqual(self.runjob(free=lambda _:99*j.GIB)[0],'WAIT_RESOURCES')
  self.target=('x','wrong')
  self.assertEqual(self.runjob()[0],'WAIT_MEDIA');self.assertFalse(self.published())
 def test_unsafe_path_rejected(self):
  original=self.archive([('../not-allowed',b'x')])
  for i in range(4):self.runjob()
  self.assertFalse(self.published());self.assertFalse((self.root/'not-allowed').exists())
 def test_source_change_after_manifest(self):
  self.runjob(steps=1); self.path.write_bytes(b'changed')
  self.assertEqual(self.runjob()[0],'WAIT_PROOF'); self.assertFalse(self.published())
 def test_collision_never_replaced(self):
  self.runjob(steps=1)
  state=json.loads((self.rep/j.STATE).read_text()); d=self.dst/state['current']['target'];d.mkdir()
  (d/'keep').write_bytes(b'keep')
  self.runjob()
  self.assertEqual((d/'keep').read_bytes(),b'keep')
  self.assertFalse((d/'JoData_Abnahme.json').exists())
 def test_root_directory_placeholder_only(self):
  self.archive([('/',b''),('a.txt',b'valid')])
  self.assertEqual(self.finish()['published_total'],1)
 def test_bad_readback_cannot_publish(self):
  self.runjob(steps=1); self.runjob(steps=2)
  staged=list(self.dst.glob('.JoData_Seagate_Auto_*/files/Daten/b.txt'))
  self.assertEqual(len(staged),1); staged[0].write_bytes(b'xxxxxx')
  for i in range(4):
   if self.runjob(steps=1)[0]=='WAIT_PROOF':break
  self.assertFalse(self.published())

if __name__=='__main__':unittest.main()
