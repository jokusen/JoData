#!/usr/bin/env python3
"""JoData: eng begrenzter read-only Vergleich der WD20EARX.
Kein Vollscan, kein SMART, keine Loeschung, keine Schreibzugriffe auf Datenplatten.
"""
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import signal
import sqlite3
import stat
import subprocess
import time

from jodata_core.site_config import local as _site_config
_SITE = _site_config()
_WORKER = _SITE["worker"]

BASE=Path((_SITE["legacy"]["project"]))
WD=Path((_SITE["media"]['WD20EARX_USB'][0]))
SOURCE={
  "music":WD/"DATA C/Musik",
  "pictures":WD/"DATA C/bilder",
  "calcam":WD/"C/CalCam",
  "qlc4":WD/"C/QLC+",
  "qlc5":WD/"C/QLC+5"
}
META_LIMIT=17000
TIME_PER_ROOT=10.0
MAX_BYTES=64*1024**2
MAX_FILE_BYTES=16*1024**2
ALLOWED_QXF={".qxw",".qxf",".qss",".qsa",".json",".yaml",".yml",".xml",".md",".py",".js",".jpg",".png",".jpeg",".mp4"}
TARGETS=[
 (Path((_WORKER["private_origin"])),"nvme"),
 (Path((_SITE["source_roots"]["NVMe_OS"][1])),"nvme"),
 (Path((_SITE["media"]['SanDisk_RO'][0]+'/TMC')),"sandisk_ro")
]
CATALOG=Path((_WORKER["home"]+'/.local/share/dateiorganisation/Katalog.sqlite3'))

def volume_identity():
    mount=subprocess.check_output(["findmnt","-n","-M",str(WD),"-o","SOURCE,OPTIONS"],text=True).strip()
    dev,opts=mount.split(" ",1)
    uid=subprocess.check_output(["lsblk","-n","-o","UUID",dev],text=True).strip()
    if uid!=(_SITE["media"]['WD20EARX_USB'][1]):
        raise RuntimeError("USB volume UUID mismatch; fail closed")
    props=subprocess.check_output(["udevadm","info","-q","property","-n",dev],text=True)
    if ('ID_SERIAL=WDC_WD20EARX-00PASB0_'+_WORKER["device_serials"]['WD20EARX_USB']) not in props:
        raise RuntimeError("USB drive identity mismatch")
    if "ID_ATA_SMART_ACCESS=none" not in props:
        raise RuntimeError("Known safety udev rule not applied")
    return {"uuid":uid,"mount_options":opts,"safety":"No SMART, no data-drive writes"}

def scan(root,label,limit=META_LIMIT,time_limit=TIME_PER_ROOT,qlc=False):
    if not root.is_dir():return {},{"missing":True,"scanned":0,"partial":True}
    dev=root.stat().st_dev
    start=time.monotonic()
    stack=[root]
    out=defaultdict(list)
    count=errors=0
    partial=False
    while stack:
        if time.monotonic()-start>time_limit or count>=limit:
            partial=True
            break
        path=stack.pop()
        try:
            with os.scandir(path) as it: entries=list(it)
        except OSError:
            errors+=1
            continue
        for e in entries:
            try:
                if e.is_symlink():continue
                s=e.stat(follow_symlinks=False)
                if s.st_dev!=dev:continue
                if stat.S_ISDIR(s.st_mode):
                    stack.append(Path(e.path))
                elif stat.S_ISREG(s.st_mode):
                    count+=1
                    if not qlc or Path(e.name).suffix.lower() in ALLOWED_QXF:
                        out[(e.name.casefold(),s.st_size)].append(e.path)
                if count>=limit:partial=True;break
            except OSError:
                errors+=1
        if count>=limit:break
    return out,{"root":str(root),"label":label,"scanned":count,
                "indexed":sum(len(v) for v in out.values()),
                "partial":partial or bool(stack),"errors":errors,
                "duration_seconds":round(time.monotonic()-start,2)}

def catalog():
    if not CATALOG.is_file():return {},{"available":False,"rows":0}
    data=defaultdict(list)
    n=0
    with sqlite3.connect(f"file:{CATALOG}?mode=ro",uri=True) as db:
        for path,size in db.execute("SELECT path,bytes FROM files WHERE path LIKE ?",(_SITE["media"]["Toshiba_SATA"][0]+"/%",)):
            if size is None:continue
            data[(Path(path).name.casefold(),int(size))].append(path)
            n+=1
    return data,{"available":True,"rows":n,"note":"Historical indexed metadata, not a current backup proof"}

def sha256(path):
    path=Path(path)
    before=path.lstat()
    if not stat.S_ISREG(before.st_mode):raise RuntimeError("Not regular")
    h=hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda:fh.read(1024*1024),b""):
            h.update(block)
    after=path.lstat()
    if (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns)!=(
        after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns):
        raise RuntimeError("Concurrent source change")
    return h.hexdigest(),before.st_dev

def run():
    identity=volume_identity()
    indexed_sources=defaultdict(list)
    source_stats={}
    for name,root in SOURCE.items():
        data,stats=scan(root,name)
        source_stats[name]=stats
        for key,paths in data.items():
            for p in paths:indexed_sources[key].append((name,p))
        print("WD_SCAN",name,stats["scanned"],"partial",stats["partial"],flush=True)
    indexed_targets=defaultdict(list)
    target_stats=[]
    for root,label in TARGETS:
        data,stats=scan(root,label,limit=55000,time_limit=18)
        target_stats.append(stats)
        for key,paths in data.items():
            indexed_targets[key].extend((label,p) for p in paths)
    catalog_data,catalog_status=catalog()
    matches=[]
    for key,roots in indexed_sources.items():
        found=indexed_targets.get(key,[])
        historic=catalog_data.get(key,[])
        if not found and not historic:continue
        matches.append({"filename":key[0],"bytes":key[1],
                        "wd_paths":roots[:3],"mounted_matches":found[:4],
                        "catalog_toshiba_candidates":historic[:4],
                        "metadata_only":True,"deletion_approved":False})
    matches.sort(key=lambda x:(-x["bytes"],x["filename"]))
    proofs=[]
    spent=0
    for m in sorted(matches,key=lambda m:(m["bytes"],m["filename"])):
        if len(proofs)>=8 or spent>=MAX_BYTES:break
        if not 0<m["bytes"]<=MAX_FILE_BYTES:continue
        # only one source / one currently mounted and distinct filesystem
        candidates=[p for group,p in m["mounted_matches"]]
        candidates+=m["catalog_toshiba_candidates"][:1]
        left=m["wd_paths"][0][1]
        for right in candidates:
            try:
                if not Path(right).is_file():continue
                if Path(right).stat().st_size!=m["bytes"]:continue
                h1,d1=sha256(left)
                h2,d2=sha256(right)
                if d1==d2:continue
                proofs.append({"wd20earx_path":left,"other_path":right,
                               "bytes":m["bytes"],"equal":h1==h2,
                               "same_hash":h1 if h1==h2 else None,
                               "deletion_approved":False})
                spent+=m["bytes"]
                break
            except OSError:
                continue
    report={
        "created":datetime.now(timezone.utc).isoformat(),
        "operation":"READ_ONLY_SCOPED_WD20EARX_METADATA_AND_SMALL_HASH_PILOT",
        "drive":identity,
        "source_scan":source_stats,
        "target_scan":target_stats,
        "historical_catalog":catalog_status,
        "candidate_groups":len(matches),
        "candidate_file_bytes_with_possible_duplicates":sum(m["bytes"] for m in matches),
        "proofs":proofs,
        "verified_equal_pairs":sum(p["equal"] for p in proofs),
        "verified_equal_bytes":sum(p["bytes"] for p in proofs if p["equal"]),
        "note":"Partial indexes and historical metadata; no full-volume or filesystem health validation.",
        "new_backup_capacity_approved":False,
        "deletions":0,"moves":0,"copies":0,
        "candidate_samples":matches[:70]
    }
    dest=BASE/"berichte/wd20earx_teilvergleich.json"
    tmp=dest.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding="utf8")
    os.chmod(tmp,0o600)
    os.replace(tmp,dest)
    print(json.dumps({"wd_scans":source_stats,
        "candidate_groups":len(matches),
        "metadata_candidate_gib":round(report["candidate_file_bytes_with_possible_duplicates"]/1024**3,2),
        "fresh_hash_pairs":len(proofs),
        "equal_pairs":report["verified_equal_pairs"],
        "equal_mib":round(report["verified_equal_bytes"]/1024**2,2),
        "deleted":0,"changed_drives":0,
        "report":str(dest)},ensure_ascii=False))

if __name__=="__main__":run()
