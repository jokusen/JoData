#!/usr/bin/env python3
"""Kleine aktuelle SHA256-Validierung einer begrenzten WD20EARX-Musik-Stichprobe."""
from pathlib import Path
from datetime import datetime,timezone
import json,os,stat,hashlib,subprocess

from jodata_core.site_config import local as _site_config
_SITE = _site_config()
_WORKER = _SITE["worker"]

BASEDIR=Path((_WORKER["reports"]))
INPUT=BASEDIR/"wd20earx_musik_teilvergleich.json"
OUT=BASEDIR/"wd20earx_musik_hash_stichprobe.json"
MAX_SAMPLES=3
MAX_BYTES=150*1024**2

def sha(path):
    p=Path(path)
    before=p.lstat()
    if not stat.S_ISREG(before.st_mode):raise RuntimeError("Not regular file")
    h=hashlib.sha256()
    with p.open("rb",buffering=1024*1024) as stream:
        for block in iter(lambda:stream.read(1024*1024),b""):
            h.update(block)
    after=p.lstat()
    attrs=lambda s:(s.st_ino,s.st_dev,s.st_size,s.st_mtime_ns)
    if attrs(before)!=attrs(after):raise RuntimeError("File changed during check")
    return h.hexdigest(),before.st_dev,before.st_size

def run():
    d=json.loads(INPUT.read_text(encoding="utf8"))
    if d["mode"]!="READ_ONLY_METADATA_ONLY_LIMITED_TIME_AND_ITEMS":raise RuntimeError("Input changed")
    src=subprocess.check_output(["findmnt","-n","-M",(_SITE["media"]['WD20EARX_USB'][0]),"-o","SOURCE"],text=True).strip()
    uid=subprocess.check_output(["lsblk","-n","-o","UUID",src],text=True).strip()
    if uid!=(_SITE["media"]['WD20EARX_USB'][1]):raise RuntimeError("WD20EARX missing")
    entries=[x for x in d["samples"] if 30*1024**2<=x["bytes"]<55*1024**2 and "sandisk_musik" in x["metadata_matches"]]
    entries.sort(key=lambda x:x["bytes"])
    outputs=[]
    total=0
    for item in entries:
        if len(outputs)>=MAX_SAMPLES:break
        if total+item["bytes"]>MAX_BYTES:break
        left=Path(item["wd"][0]);right=Path(item["metadata_matches"]["sandisk_musik"][0])
        if not str(left).startswith((_SITE["media"]['WD20EARX_USB'][0]+'/DATA C/Musik/')):continue
        if not str(right).startswith((_SITE["media"]['SanDisk_RO'][0]+'/Musik/')):continue
        a=sha(left);b=sha(right)
        if a[1]==b[1] or a[2]!=b[2] or a[2]!=item["bytes"]:raise RuntimeError("Drive or size mismatch")
        outputs.append({"wd20earx":str(left),"sandisk":str(right),
                        "size":a[2],"sha256_wd":a[0],"sha256_sandisk":b[0],
                        "equal":a[0]==b[0],"safe_to_delete":False})
        total+=a[2]
        print("HASH_CHECK",len(outputs),"SAME",a[0]==b[0],flush=True)
    report={"when":datetime.now(timezone.utc).isoformat(),
            "status":"READ_ONLY_SAMPLE_WITHOUT_DELETION_APPROVAL",
            "files":outputs,"checked":len(outputs),
            "verified_equal_count":sum(x["equal"] for x in outputs),
            "verified_equal_bytes":sum(x["size"] for x in outputs if x["equal"]),
            "changes_on_data_disks":0}
    t=OUT.with_suffix(".json.tmp")
    t.write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding="utf8")
    os.chmod(t,0o600);os.replace(t,OUT)
    print(json.dumps({"verified_pairs":report["verified_equal_count"],
                      "verified_mib":round(report["verified_equal_bytes"]/1024**2,2),
                      "sample_count":len(outputs),
                      "report":str(OUT)},ensure_ascii=False))
if __name__=="__main__":run()
