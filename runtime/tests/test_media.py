import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from jodata import content

class MediaProbeTests(unittest.TestCase):
    def test_scanned_pdf_and_image(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            image=Image.new("RGB",(1100,320),"white")
            draw=ImageDraw.Draw(image)
            font=ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",67)
            draw.text((30,110),"INVOICE SOLAR",fill="black",font=font)
            image.save(root/"scan.pdf",resolution=150)
            image.save(root/"image.png")
            pdftext,source=content(root/"scan.pdf","PDF")
            image_text,source2=content(root/"image.png","Bild")
            self.assertIn("INVOICE",pdftext.upper())
            self.assertIn("INVOICE",image_text.upper())
            self.assertIn("Scan-PDF OCR",source)
            self.assertIn("Bild-OCR",source2)
    def test_video_single_frame_pipeline(self):
        with tempfile.TemporaryDirectory() as d:
            video=Path(d)/"testvideo.mp4"
            subprocess.run(["ffmpeg","-y","-hide_banner","-loglevel","error",
                            "-f","lavfi","-i","color=c=white:s=640x360:d=2",
                            "-c:v","mpeg4",str(video)],
                           check=True,timeout=15)
            words,source=content(video,"Video")
            self.assertIn("Video-Tags",source)
            self.assertIn("keine Szenenerkennung",source)
if __name__=="__main__":unittest.main()
