import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import jodata

class GermanOCRTests(unittest.TestCase):
    def test_local_language_pack_is_used_when_present(self):
        with tempfile.TemporaryDirectory() as path:
            data=Path(path)
            for lang in ("deu","eng"):
                (data/(lang+".traineddata")).touch()
            with patch.object(jodata,"LOCAL_OCR_DATA",data):
                args=jodata.tesseract_argv("stdin")
                self.assertEqual("tesseract",args[0])
                self.assertIn("deu+eng",args)
                self.assertIn("--tessdata-dir",args)
                self.assertIn(str(data),args)

    def test_fallback_does_not_require_new_package(self):
        with tempfile.TemporaryDirectory() as path:
            with patch.object(jodata,"LOCAL_OCR_DATA",Path(path)):
                args=jodata.tesseract_argv("stdin")
                self.assertEqual(["tesseract","stdin","stdout","-l","eng"],args)

    def test_actual_german_image_ocr(self):
        path=jodata.LOCAL_OCR_DATA.parent/"deu_ocr_probe.png"
        self.assertTrue(path.is_file())
        contents,source=jodata.content(path,"Bild")
        self.assertIn("Heizkurve",contents)
        self.assertIn("Rücklauf",contents)
        self.assertIn("OCR",source)
