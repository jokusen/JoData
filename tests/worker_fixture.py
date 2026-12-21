"""Synthetic configuration for worker integration tests; not an installation tool.

No real mount points, account IDs, device identifiers, grants or personal data.
All paths are below a caller-created temporary directory.
"""
from pathlib import Path


def fixture(root):
    root=Path(root)
    if not root.is_absolute() or not root.is_dir():
        raise ValueError("FIXTURE_ROOT")
    home=root/"user"
    project=home/"JoData"
    roles=("NVMe_OS","Toshiba_SATA","SanDisk_RO","WD1003","WD30_RO",
           "SEAGATE_RETTUNG","WD20EARX_USB")
    mounts={role:str(home if role=="NVMe_OS" else root/"volumes"/role) for role in roles}
    media={role:[mounts[role],f"fixture-volume-{i}","synthetic"]
           for i,role in enumerate(roles)}
    origin=str(home/"Privat"/"dings-Originalstruktur")
    downloads=str(home/"Downloads")
    flac=str(home/"flac")
    intake=str(Path(mounts["Toshiba_SATA"])/"Dateiablage"/"00_Eingang")
    source_roots={"NVMe_OS":[origin,flac,downloads],"Toshiba_SATA":[intake]}
    health={"system":"attrlog.fixture-system-n1.nvme.csv",
            "usb":"attrlog.fixture-usb-n1.nvme.csv","sata":"attrlog.fixture-sata.ata.csv"}
    passive={role:f"attrlog.fixture-{role}.ata.csv" for role in roles}
    passive.update(NVMe_OS=health["system"],SanDisk_RO=health["usb"],WD1003=health["sata"])
    historical=str(home/"JoStage"/"storage-management")
    return {"schema":"jodata-site-v2",
        "default_roots":[origin,flac,downloads,intake],
        "organize_tool":str(root/"bin"/"organize"),
        "forbidden_scan_roots":["/",str(root),str(home)],
        "volume_targets":{role:path for role,path in mounts.items()},
        "media":media,"source_roots":source_roots,
        "audit_roots":[origin,intake],"nvme_serial":"fixture-system",
        "legacy":{"project":str(project),"root":origin,"host":"fixture-host",
                  "uid":1234,"pin":"a"*64},
        "worker":{"home":str(home),"reports":str(project/"berichte"),
            "historical_manifests":historical,"private_origin":origin,
            "intake":intake,"control_owner_source":str(root/"runner"),
            "pack_rclone":str(root/"bin"/"rclone"),"oauth_rclone":str(root/"bin"/"rclone"),
            "oauth_config":str(home/".config"/"rclone"/"jodata.conf"),
            "reconstruct_source":str(root/"rescue"),
            "reconstruct_targets":[mounts["Toshiba_SATA"],mounts["SEAGATE_RETTUNG"],mounts["WD1003"]],
            "music_roots":[str(Path(mounts["Toshiba_SATA"])/"music")],
            "du_roots":[str(home),mounts["Toshiba_SATA"]],
            "du_detail":[origin,str(home/".cache")],
            "compare_volumes":{alias:media[role][:2] for alias,role in
                (("NVMe","NVMe_OS"),("Toshiba","Toshiba_SATA"),("WD1003","WD1003"),
                 ("WD20SDRW","SEAGATE_RETTUNG"),("WD20EARX","WD20EARX_USB"),
                 ("SanDisk","SanDisk_RO"),("WD30","WD30_RO"))},
            "indexed_roots":{path:role for role,paths in source_roots.items() for path in paths},
            "drive_root_id":"fixture-folder","seagate_approval":"fixture-policy-not-a-grant",
            "cache_root":str(home/".cache"),
            "device_serials":{role:f"fixture-serial-{i}" for i,role in enumerate(roles) if role!="NVMe_OS"},
            "health_files":health,"passive_health_files":passive,
            "cycle7_frozen_pin":"b"*64,"large_reference_pin":"c"*64}}
