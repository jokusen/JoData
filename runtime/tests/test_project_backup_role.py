"""Portable V7 role contracts. Never mount, issue a grant or inspect real media."""
import copy
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch, Mock, MagicMock
import project_backup_role as role
import project_backup_budget as budget
import project_backup_jobs as jobs
import project_backup_stream_job as stream

def fixture():
    return dict(schema="jodata-hdd-activation-v7",mode="hdd",copy_manifest_sha256="a"*64,
        approval="owner-cutover-approved",frozen_manifest_sha256="b"*64,owner_uid=1000,
        generation="c"*64,legacy_index_sha256="d"*64,
        proofs={k:"e"*64 for k in ("source_restore","destination_restore","independent_restore","rollback","protected_layout")},
        backing_names=["store.img","scratch.img"],layout=dict(
            outer_uuid="00000000-0000-4000-8000-000000000001",
            store_uuid="00000000-0000-4000-8000-000000000002",
            scratch_uuid="00000000-0000-4000-8000-000000000003",
            outer_serial="SYNTHETIC_DISK",backing_directory="fixture/roles",
            legacy_store="/fixture/home/JoData-Projektsicherungen"))

class RoleTests(unittest.TestCase):
    def config(self,d):
        with patch.object(role,"secure_directory"),patch.object(role,"CONFIG_DIR",MagicMock()),patch.object(role,"trusted_json",return_value=(d,"f"*64)):
            return role.configuration()
    def test_no_latch_no_observation(self):
        path=Mock();path.lstat.side_effect=FileNotFoundError
        with patch.object(role,"secure_directory"),patch.object(role,"CONFIG_DIR",path),patch.object(role,"observed") as observed:
            self.assertIsNone(role.active());observed.assert_not_called()
    def test_untrusted_or_missing_activation_not_fallback(self):
        with patch.object(role,"secure_directory"),patch.object(role,"CONFIG_DIR",MagicMock()),patch.object(role,"trusted_json",side_effect=FileNotFoundError):
            with self.assertRaises(FileNotFoundError):role.active()
    def test_local_layout_required(self):
        c=fixture();self.assertEqual(self.config(c),(c,"f"*64))
        del c["layout"]
        with self.assertRaisesRegex(ValueError,"ROLE_LAYOUT_REQUIRED"):self.config(c)
    def test_malformed_layout(self):
        for key,value in (("outer_serial","bad\nserial"),("store_uuid",fixture()["layout"]["outer_uuid"]),("backing_directory","../elsewhere"),("backing_directory","."),("backing_directory","/absolute"),("legacy_store",str(role.STORE/"JoData-Projektsicherungen"))):
            with self.subTest(key=key,value=value):
                c=fixture();c["layout"][key]=value
                with self.assertRaises(ValueError):self.config(c)
    def test_copy_binding_and_required_proofs(self):
        for key,value in (("copy_manifest_sha256","invalid"),("proofs",{}),("owner_uid",True),("backing_names",["same","same"])):
            c=fixture();c[key]=value
            with self.assertRaises(ValueError):self.config(c)
    def test_receipt_requires_same_boot_layout_and_owner(self):
        c=fixture();boot={"boot_id":"synthetic","mount_namespace":123};live={"outer":{"uuid":c["layout"]["outer_uuid"]},"roles":[]}
        receipt=dict(schema="jodata-hdd-boot-v7",config_sha256="f"*64,**boot,kernel_backing_verified=True,live=live)
        active=role.verify_receipt(c,"f"*64,receipt,boot,live,1000)
        self.assertEqual(active.copy_manifest_hash,c["copy_manifest_sha256"])
        self.assertEqual(active.legacy_store,c["layout"]["legacy_store"])
        for digest,b,l,uid in (("0"*64,boot,live,1000),("f"*64,{**boot,"mount_namespace":456},live,1000),("f"*64,boot,{"roles":[]},1000),("f"*64,boot,live,1001)):
            with self.assertRaisesRegex(ValueError,"ROLE_RECEIPT_MISMATCH"):role.verify_receipt(c,digest,receipt,b,l,uid)
    def test_capacity_includes_headroom(self):
        fs=SimpleNamespace(f_blocks=1000,f_bfree=400,f_bavail=390,f_frsize=1024**2,f_favail=20)
        with patch.object(role.os,"statvfs",return_value=fs):
            self.assertTrue(role.capacity(role.STORE,100*role.GIB,100*1024**2,200*1024**2)["allowed"])
            self.assertFalse(role.capacity(role.STORE,100*role.GIB,200*1024**2,200*1024**2)["allowed"])
    def test_hdd_admission_cannot_fallback(self):
        with patch.object(role,"require",side_effect=ValueError("ROLE_NOT_ACTIVE")),patch.object(budget.subprocess,"check_output") as du:
            with self.assertRaises(ValueError):budget.admission(role.STORE,Path("/fixture/home"),0)
            du.assert_not_called()
    def test_invalid_activation_preserves_wait(self):
        with patch.object(role,"active",side_effect=ValueError("ROLE_RECEIPT_MISMATCH")),patch.object(jobs.subprocess,"check_output") as cmd:
            self.assertIn("HDD",jobs.media_ready());cmd.assert_not_called()
    def test_wrong_legacy_store_never_activates(self):
        a=role.Active("a"*64,"b"*64,"c"*64,"d"*64,"/other/JoData-Projektsicherungen")
        with patch.object(role,"active",return_value=a),patch.object(jobs.subprocess,"check_output") as cmd,patch.object(jobs,"STORE",jobs.HOME/"JoData-Projektsicherungen"):
            self.assertIn("HDD",jobs.media_ready());cmd.assert_not_called()
            self.assertNotEqual(jobs.STORE,role.STORE)
    def test_generation_change_invalidates_stream_cursor(self):
        row={"sha256":"a"*64,"bytes":4096}
        old=stream.checkpoint(None,[1,2],row,1,{},"b"*64)
        old["cursor"]=1
        new=stream.checkpoint(None,[1,2],row,1,{"stream_job":old},"c"*64)
        self.assertEqual(new["cursor"],0)
        self.assertEqual(new["binding"]["store_generation"],"c"*64)

    def test_direct_internal_sata_admission(self):
        props="DEVTYPE=partition\nID_BUS=ata\nID_ATA=1"
        with patch.object(role,"command",side_effect=["sdc part 8:33","disk sata 0","/dev/nvme0n1p3","nvme0n1 part"]):
            self.assertEqual(role.direct_sata_parent("/dev/sdc1","8:33",props),"/dev/sdc")

    def test_external_or_hotplug_transport_rejected(self):
        props="DEVTYPE=partition\nID_BUS=ata\nID_ATA=1"
        for transport in ("disk usb 0","disk sata 1","disk 0","disk sas 0","disk sata 0\ndisk sata 0"):
            with self.subTest(transport=transport),patch.object(role,"command",side_effect=["sdc part 8:33",transport]):
                with self.assertRaisesRegex(ValueError,"ROLE_INTERNAL_SATA_REQUIRED"):
                    role.direct_sata_parent("/dev/sdc1","8:33",props)

    def test_usb_properties_denied_before_disk_query(self):
        with patch.object(role,"command") as cmd:
            with self.assertRaisesRegex(ValueError,"ROLE_INTERNAL_ATA"):
                role.direct_sata_parent("/dev/sdc1","8:33","DEVTYPE=partition\nID_BUS=usb\nID_ATA=1")
            cmd.assert_not_called()

    def test_same_physical_disk_as_system_rejected(self):
        props="DEVTYPE=partition\nID_BUS=ata\nID_ATA=1"
        with patch.object(role,"command",side_effect=["sdc part 8:33","disk sata 0","/dev/sdc2","sdc part"]):
            with self.assertRaisesRegex(ValueError,"ROLE_PHYSICAL_SOURCE_SEPARATION"):
                role.direct_sata_parent("/dev/sdc1","8:33",props)

    def test_ambiguous_or_wrong_parent_rejected(self):
        props="DEVTYPE=partition\nID_BUS=ata\nID_ATA=1"
        for row in ("sdc part 8:34","sdd part 8:33","sdc disk 8:33","sdc part 8:33\nsdc part 8:33"):
            with self.subTest(row=row),patch.object(role,"command",return_value=row):
                with self.assertRaisesRegex(ValueError,"ROLE_INTERNAL_PARENT"):
                    role.direct_sata_parent("/dev/sdc1","8:33",props)
