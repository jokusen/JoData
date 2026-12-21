import tempfile
import unittest
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from wd20earx_health_pilot import file_fingerprint

class WD20EARXHealthPilotTests(unittest.TestCase):
    def test_read_only_fingerprint_twice_without_changing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"payload.bin"
            p.write_bytes((b"health pilot test\x00"*257))
            before=p.stat()
            one=file_fingerprint(p,before.st_dev)
            two=file_fingerprint(p,before.st_dev)
            after=p.stat()
            self.assertEqual(one,two)
            self.assertEqual(before.st_size,after.st_size)
            self.assertEqual(before.st_mtime_ns,after.st_mtime_ns)

    def test_symlink_target_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            f=root/"data.bin"
            f.write_bytes(b"original")
            link=root/"symlink.bin"
            link.symlink_to(f)
            with self.assertRaises(RuntimeError):
                file_fingerprint(link,root.stat().st_dev)
