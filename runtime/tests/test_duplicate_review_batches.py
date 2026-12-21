import unittest
from pathlib import Path
import daueraufgaben as t

class ReviewBatchTests(unittest.TestCase):
    def item(self, role, name, size=100, standalone=True):
        return dict(role=role,path='/'+role+'/'+name,allocated_bytes=size,standalone_link=standalone)
    def group(self, files):
        return dict(files=files,sha256='a'*64,logical_bytes_each=100)
    def live(self, **kw):
        return {r:(Path('/'+r),'id-'+r,d) for r,d in kw.items()}
    def test_two_keepers_and_only_one_source_role(self):
        live=self.live(NVMe_OS=1,Toshiba_SATA=2,WD1003=3,SanDisk_RO=4)
        g=self.group([self.item(r,'a',200 if r=='NVMe_OS' else 100) for r in live])
        batches=t.duplicate_review_batches([g],live)
        self.assertEqual(len(batches),1)
        self.assertEqual(batches[0]['source_role'],'NVMe_OS')
        row=batches[0]['entries'][0]
        self.assertEqual(len(row['copy_paths']),2)
        self.assertNotIn('NVMe_OS',row['copy_paths'])
        self.assertFalse(row['delete_approved'])
        self.assertFalse(batches[0]['approval'])
    def test_protected_and_unqualified_media_not_sources(self):
        live=self.live(WD1003=1,SanDisk_RO=2,WD30_RO=3,WD20EARX_USB=4)
        self.assertEqual(t.duplicate_review_batches([self.group([self.item(r,'a') for r in live])],live),[])
    def test_no_aliases_or_unqualified_usb_as_keeper(self):
        live=self.live(NVMe_OS=1,WD1003=2,SanDisk_RO=2,WD20EARX_USB=3)
        self.assertEqual(t.duplicate_review_batches([self.group([self.item(r,'a') for r in live])],live),[])
    def test_batch_bound_and_no_hardlinks(self):
        live=self.live(NVMe_OS=1,WD1003=2,SanDisk_RO=3)
        g=self.group([self.item('NVMe_OS',str(i)) for i in range(130)]+
                     [self.item('NVMe_OS','hard',100,False),
                      self.item('WD1003','keeper'),self.item('SanDisk_RO','keeper')])
        batches=t.duplicate_review_batches([g],live)
        self.assertEqual([len(x['entries']) for x in batches],[64,64,2])
        self.assertEqual(sum(x['allocated_bytes'] for x in batches),13000)
        self.assertTrue(all(x['data_action']=='NONE' for x in batches))
    def test_allocated_limit(self):
        live=self.live(NVMe_OS=1,WD1003=2,SanDisk_RO=3)
        g=self.group([self.item('NVMe_OS',str(i),3*t.GIB) for i in range(3)]+
                     [self.item('WD1003','a'),self.item('SanDisk_RO','a')])
        self.assertEqual(len(t.duplicate_review_batches([g],live)),3)
