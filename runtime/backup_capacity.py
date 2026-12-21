#!/usr/bin/env python3
"""JoData Speichergates: nur lesen, kein formatieren oder verschieben."""
from datetime import datetime,timezone
from pathlib import Path
import json
import os
import shutil
import subprocess

from jodata_core.site_config import local as _site_config
_SITE = _site_config()
_WORKER = _SITE["worker"]

BASE=Path((_SITE["legacy"]["project"]))
ROOTS=[
 ("nvme_os", "/", "SSD_AKTIV", (_SITE["media"]['NVMe_OS'][1])),
 ("toshiba_internal", (_SITE["media"]['Toshiba_SATA'][0]), "HDD_AKTIV", (_SITE["media"]['Toshiba_SATA'][1])),
 ("wd1_internal", (_SITE["media"]['WD1003'][0]), "HDD_AKTIV", (_SITE["media"]['WD1003'][1])),
 ("wd_rescue_usb", (_SITE["media"]['SEAGATE_RETTUNG'][0]), "GESCHUETZTES_BACKUP", (_SITE["media"]['SEAGATE_RETTUNG'][1])),
 ("sandisk_usb", (_SITE["media"]['SanDisk_RO'][0]), "USB_NUR_LESEN", (_SITE["media"]['SanDisk_RO'][1])),
 ("wd20earx_usb", (_SITE["media"]['WD20EARX_USB'][0]), "USB_BESTAND_UNGEPRUEFT", (_SITE["media"]['WD20EARX_USB'][1])),
 ("wd3_internal", (_SITE["media"]['WD30_RO'][0]), "QUELLE_NUR_LESEN", (_SITE["media"]['WD30_RO'][1]))
]
GIB=1024**3

def volume(label,path,role,expected_uuid):
    path=Path(path)
    if not path.is_mount():raise RuntimeError("Not mounted: "+str(path))
    mount=subprocess.check_output(["findmnt","-n","-M",str(path),"-o","SOURCE,OPTIONS"],text=True).strip()
    src,opts=mount.split(" ",1)
    identity=subprocess.run(["lsblk","-n","-o","UUID",src],capture_output=True,text=True,timeout=5)
    actual_uuid=identity.stdout.strip()
    if actual_uuid!=expected_uuid:raise RuntimeError(f"UUID mismatch for {label}")
    total,used,free=shutil.disk_usage(path)
    is_ro="ro" in opts.split(",")
    expected_ro=role in ("USB_NUR_LESEN","QUELLE_NUR_LESEN")
    if role!="USB_BESTAND_UNGEPRUEFT" and is_ro!=expected_ro:
        raise RuntimeError(f"Mount safety changed for {label}")
    preserve=90*GIB if label=="nvme_os" else max(50*GIB, int(total*0.10))
    if role in ("GESCHUETZTES_BACKUP","USB_BESTAND_UNGEPRUEFT"): preserve=free
    permitted_new_backup_bytes=max(0,free-preserve) if role in ("SSD_AKTIV","HDD_AKTIV") and not is_ro else 0
    return {"key":label,"mount":str(path),"role":role,
            "uuid":actual_uuid, "raw_total":total,"used":used,"raw_free":free,
            "read_only":is_ro,"reserve_bytes":preserve,
            "new_backup_budget_bytes":permitted_new_backup_bytes}

def snapshot():
    vols=[]
    optional_offline=[]
    for x in ROOTS:
        if x[0]=="wd20earx_usb" and not Path(x[1]).is_mount():
            optional_offline.append(x[0])
            continue
        vols.append(volume(*x))
    source=next(x for x in vols if x["key"]=="wd3_internal")
    others=[x for x in vols if x["key"]!="wd3_internal"]
    raw_avail=sum(x["raw_free"] for x in others)
    safe=sum(x["new_backup_budget_bytes"] for x in others)
    report={"created":datetime.now(timezone.utc).isoformat(),
            "mode":"READ_ONLY_NO_MIGRATION_NO_DELETE",
            "source_wd_bytes":source["used"],"all_other_raw_free_bytes":raw_avail,
            "gross_capacity_gap_bytes":max(0,source["used"]-raw_avail),
            "gross_capacity_surplus_bytes":max(0,raw_avail-source["used"]),
            "actual_policy_qualified_new_backup_bytes":safe,
            "policy_gap_bytes":max(0,source["used"]-safe),
            "migration_approved":False,"destructive_repartition_approved":False,
            "media":[*vols],
            "optional_offline_devices":optional_offline,
            "explanation":"Brutto freie Kapazität ist NICHT sichere Backup-Kapazität: USB-SanDisk RO, WD20EARX mit bestehendem Datenbestand und gesperrter SMART-Abfrage, Rettungslaufwerke und Systemreserven nicht anrechnen; Vollkopie der WD fehlt.",
            "blockers":["Keine aktuelle unabhängige Vollkopie der WD30EZRX",
                        "WD30EZRX mit 4K/512B nur sicher read-only",
                        "Nicht genug sicherer freier Platz auf unabhängigen schreibbaren Volumes",
                        "SanDisk momentan ausdrücklich read-only",
                        "WD20EARX 2 TB (USB) mit vorhandenem Inhalt und unbestätigter Mediengesundheit: keine Kopierfreigabe",
                        "USB-Rettungsdatenträger schützt existierende wertvolle Daten",
                        "Keinerlei Freigabe zur Löschung/Formatierung"]}
    target=BASE/"berichte/backup_kapazitaet_preflight.json"
    temp=target.with_suffix(".json.tmp")
    temp.write_text(json.dumps(report,indent=2,ensure_ascii=False),encoding="utf-8")
    os.chmod(temp,0o600);os.replace(temp,target)
    print(json.dumps({"WD_source_GiB":round(source["used"]/GIB,1),
                      "other_raw_free_GiB":round(raw_avail/GIB,1),
                      "gross_gap_GiB":round(report["gross_capacity_gap_bytes"]/GIB,1),
                      "qualified_new_backup_GiB":round(safe/GIB,1),
                      "migration_approved":False,"report":str(target)},ensure_ascii=False))

if __name__=="__main__":snapshot()
