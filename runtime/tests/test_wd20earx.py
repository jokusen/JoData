import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from wd20earx_compare import scan
from wd20earx_music_proof import sha

class WD20EARXSafetyTests(unittest.TestCase):
    def test_same_name_and_size_does_not_mean_same_content(self):
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp)
            a=base/"usb";b=base/"other"
            a.mkdir();b.mkdir()
            (a/"song.mp3").write_bytes(b"abcd")
            (b/"song.mp3").write_bytes(b"wxyz")
            left,ls=scan(a,"WD20",limit=100,time_limit=2)
            right,rs=scan(b,"Other",limit=100,time_limit=2)
            self.assertEqual(set(left),set(right))
            self.assertNotEqual(sha(a/"song.mp3")[0],sha(b/"song.mp3")[0])
            self.assertFalse(ls["partial"])
    def test_wd20_scanner_skips_symlinks(self):
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp)
            (base/"file.wav").write_bytes(b"hello")
            (base/"alias.wav").symlink_to(base/"file.wav")
            found,stats=scan(base,"WD20",limit=30,time_limit=2)
            self.assertEqual(1,stats["scanned"])
            self.assertEqual(1,stats["indexed"])
            self.assertEqual(0,stats["errors"])
            self.assertEqual(1,len(found))
