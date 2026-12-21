import gzip
import tempfile
import unittest
from pathlib import Path
import importlib.util

AVAILABLE=importlib.util.find_spec('project_backup_control') is not None
if AVAILABLE:import project_backup_control as control

class ControlArchive(unittest.TestCase):
    def test_module_exists(self):self.assertTrue(AVAILABLE)

    @unittest.skipUnless(AVAILABLE,'pending')
    def test_database_compression_roundtrips_and_deduplicates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);source=root/'database';source.write_bytes(b'private-data'*100)
            result=control.compress_object(source,root/'objects')
            obj=root/'objects'/result['sha256']
            self.assertEqual(gzip.decompress(obj.read_bytes()),source.read_bytes())
            again=control.compress_object(source,root/'objects')
            self.assertEqual(result,again)
            self.assertEqual(len(list((root/'objects').iterdir())),1)

if __name__=='__main__':unittest.main()
