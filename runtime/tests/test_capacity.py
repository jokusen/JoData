import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import backup_capacity as cap

class CapacitySafetyTests(unittest.TestCase):
    def test_optional_usb_absent_does_not_count_or_enable_writes(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)
            (base/"berichte").mkdir()
            optional="/nonexistent-jodata-wd20earx"
            cfg=[
                ("wd3_internal","/fake-readonly","QUELLE_NUR_LESEN","source"),
                ("wd20earx_usb",optional,"USB_BESTAND_UNGEPRUEFT","external")
            ]
            def fake_volume(label,path,role,uid):
                if label=="wd20earx_usb":
                    raise AssertionError("Unplugged device must not be read")
                return {"key":label,"raw_free":0,"used":4000,
                        "new_backup_budget_bytes":0}
            with patch.object(cap,"ROOTS",cfg),patch.object(cap,"BASE",base),patch.object(cap,"volume",side_effect=fake_volume):
                cap.snapshot()
            result=json.loads((base/"berichte/backup_kapazitaet_preflight.json").read_text())
            self.assertEqual(["wd20earx_usb"],result["optional_offline_devices"])
            self.assertFalse(result["migration_approved"])
            self.assertEqual(0,result["actual_policy_qualified_new_backup_bytes"])
