import unittest
from types import SimpleNamespace
from unittest.mock import patch
import daueraufgaben as tasks
import genehmigte_nvme_bereinigung as cleanup

class CapacityPolicyV2Tests(unittest.TestCase):
    def test_exact_boundaries(self):
        for size, expected in ((30*tasks.GIB, "RESERVE_OK"),
                               (30*tasks.GIB-1, "BEOBACHTEN"),
                               (15*tasks.GIB, "BEOBACHTEN"),
                               (15*tasks.GIB-1, "UNTER_RESERVE"),
                               (5*tasks.GIB, "UNTER_RESERVE"),
                               (5*tasks.GIB-1, "KRITISCH"),
                               (0, "KRITISCH")):
            with self.subTest(size=size), patch.object(tasks, "mounted", return_value=("/fixture",)), patch.object(tasks.os,"statvfs",return_value=SimpleNamespace(f_bavail=size,f_frsize=1)):
                state, report=tasks.reserve()
                self.assertEqual(state,"DONE")
                self.assertEqual(report["state"],expected)
                self.assertEqual(report["available_bytes"],size)
                self.assertEqual(report["missing_bytes"],max(0,15*tasks.GIB-size))
                self.assertEqual(report["policy"],"capacity-v2")

    def test_unavailable_medium(self):
        with patch.object(tasks,"mounted",return_value=None), patch.object(tasks.os,"statvfs") as read:
            self.assertEqual(tasks.reserve()[0],"WAIT_MEDIA")
            read.assert_not_called()

    def test_observation_does_not_trigger_legacy_cleanup(self):
        with patch.object(tasks,"mounted",return_value=("/fixture",)), patch.object(tasks.os,"statvfs",return_value=SimpleNamespace(f_bavail=20*tasks.GIB,f_frsize=1)), patch.object(cleanup.genehmigte_kopie,"read_envelope") as approval:
            self.assertEqual(cleanup.run(None,tasks.reserve)[0],"DONE")
            approval.assert_not_called()
