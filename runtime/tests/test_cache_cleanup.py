import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import cache_cleanup as c


class CacheCleanupTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base=Path(temp.name)
        (self.base/"kio_http").mkdir()
        (self.base/"appstream").mkdir()
        (self.base/"discover").mkdir()
        (self.base/"systemsettings").mkdir()
        (self.base/"discoverupdate").mkdir()
        (self.base/"private-original.txt").write_text("preserve")
        self.older=time.time()-30*86400

    def write(self,name,bytes_=4096,old=True):
        path=self.base/name
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(b"x"*bytes_)
        if old:os.utime(path,(self.older,self.older))
        return path

    def test_preview_never_removes_anything(self):
        old=self.write("kio_http/h1",8192)
        result=c.scan_and_clean(self.base,("kio_http",),execute=False)
        self.assertTrue(old.exists())
        self.assertEqual(1,result[0]["planned_file_count"])
        self.assertEqual(0,result[0]["deleted_file_count"])

    def test_only_allowed_and_old_files_removed(self):
        old=self.write("kio_http/a/old",12000)
        young=self.write("kio_http/a/young",2000,old=False)
        spare=self.write("appstream/protected",2000)
        result=c.scan_and_clean(self.base,("kio_http",),execute=True)
        self.assertFalse(old.exists())
        self.assertTrue(young.exists())
        self.assertTrue(spare.exists())
        self.assertTrue((self.base/"private-original.txt").exists())
        self.assertEqual(1,result[0]["deleted_file_count"])

    def test_symlink_external_target_never_followed(self):
        outside=self.write("private-original.txt",9999)
        target=self.base/"kio_http"/"outside-link"
        target.symlink_to(outside)
        directory=self.base/"kio_http"/"folder-link"
        directory.symlink_to(self.base,target_is_directory=True)
        entries=c.scan_and_clean(self.base,("kio_http",),execute=True)
        self.assertTrue(outside.exists())
        self.assertTrue(target.is_symlink())
        self.assertTrue(directory.is_symlink())
        self.assertEqual(0,entries[0]["deleted_file_count"])
        self.assertGreaterEqual(entries[0]["symlink_or_special_skipped"],2)

    def test_hardlinked_files_not_removed(self):
        first=self.write("appstream/one",1000)
        another=self.base/"appstream"/"two"
        os.link(first,another)
        os.utime(first,(self.older,self.older))
        result=c.scan_and_clean(self.base,("appstream",),execute=True)
        self.assertTrue(first.exists() and another.exists())
        self.assertEqual(0,result[0]["deleted_file_count"])

    def test_newer_file_preserved(self):
        new=self.write("systemsettings/current-qml",3000,old=False)
        result=c.scan_and_clean(self.base,("systemsettings",),execute=True)
        self.assertTrue(new.exists())
        self.assertEqual(1,result[0]["newer_or_linked_skipped"])

    def test_never_accept_root_arbitrary_tree(self):
        with self.assertRaises(ValueError):
            c.scan_and_clean(self.base,("../Privat",),execute=True)
        with self.assertRaises(ValueError):
            c.scan_and_clean(self.base,("puppeteer",),execute=True)
        with self.assertRaises(ValueError):
            c.scan_and_clean(self.base,("kio_http",),min_age_days=0,execute=True)

    def test_file_limit(self):
        self.write("kio_http/a",1000)
        self.write("kio_http/b",1000)
        result=c.scan_and_clean(self.base,("kio_http",),max_files=1,execute=True)
        self.assertEqual(1,result[0]["deleted_file_count"])
        self.assertEqual(1,len(list((self.base/"kio_http").glob("*"))))


if __name__=="__main__":
    unittest.main()
