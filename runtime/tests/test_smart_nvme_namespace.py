import unittest
from unittest.mock import patch
import tempfile
from pathlib import Path
from datetime import datetime
import genehmigte_nvme_bereinigung as c

class NamespaceLogTests(unittest.TestCase):
    def test_exact_namespace_log_used_not_old_log(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            name=c.HEALTH_FILES["system"]
            self.assertTrue(name.endswith("-n1.nvme.csv"))
            stamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            row=stamp+";critical-warning;0;media-errors;0;available-spare;100;available-spare-threshold;10;\n"
            with patch.object(c,"SMART",root):
                (root/name.replace("-n1.nvme",".nvme")).write_text(row)
                self.assertEqual(c.cached_health(name)["state"],"KEIN_PASSIVER_SMART_BELEG")
                (root/name).write_text(row)
                self.assertEqual(c.cached_health(name)["state"],"AKTUELLE_INDIKATOREN_UNAUFFAELLIG")
                (root/name).write_text(row.replace("media-errors;0","media-errors;1"))
                self.assertEqual(c.cached_health(name)["state"],"WARNINDIKATOR")
