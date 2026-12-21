#!/usr/bin/env python3
"""JoData: drei physisch getrennte Dateien nur lesend prüfen, ohne Löschfreigabe."""
from collections import defaultdict, Counter
from datetime import datetime, timezone
import hashlib,json,os,stat,subprocess
from pathlib import Path

from jodata_core.site_config import local as _site_config
_SITE = _site_config()
_WORKER = _SITE["worker"]

HOME=Path((_WORKER["home"]))
NV=HOME/"Privat/dings-Originalstruktur"
USB=Path((_SITE["media"]['SanDisk_RO'][0]+'/TMC'))
WDROOT=Path((_SITE["media"]['WD1003'][0]+'/_Seagate_Rettung_20261015'))
REPORT=HOME/"JoData/berichte/triple_copy_proofs.json"
GIB=1024**3
MAX_SUM=2*GIB
MAX_FILE=850*1024**2
MAX_FILES=40

def check_mount():
    required={
        "/":((_SITE["media"]['NVMe_OS'][1]),False),
        (_SITE["media"]['SanDisk_RO'][0]):((_SITE["media"]['SanDisk_RO'][1]),True),
        (_SITE["media"]['WD1003'][0]):
            ((_SITE["media"]['WD1003'][1]),False)}
    for target,(uid,ro) in required.items():
        out=subprocess.check_output(["findmnt","-n","-M",target,"-o","SOURCE,OPTIONS"],text=True).strip()
        src,opts=out.split(" ",1)
        mount_uuid=subprocess.check_output(["lsblk","-n","-o","UUID",src],text=True).strip()
        if mount_uuid!=uid or (ro != ("ro" in opts.split(","))):
            raise RuntimeError("Mount UUID or mode changed: "+target)

def inventory(roots):
    result=defaultdict(list)
    logical=errors=count=0
    for root in roots:
        device=root.stat().st_dev
        todo=[root]
        while todo:
            folder=todo.pop()
            try:
                with os.scandir(folder) as scan: entries=list(scan)
            except OSError:
                errors+=1;continue
            for item in entries:
                try:
                    if item.is_symlink():continue
                    s=item.stat(follow_symlinks=False)
                    if s.st_dev!=device:continue
                    if stat.S_ISDIR(s.st_mode):todo.append(Path(item.path))
                    elif stat.S_ISREG(s.st_mode):
                        result[(item.name.casefold(),s.st_size)].append(item.path)
                        count+=1;logical+=s.st_size
                except OSError:errors+=1
    return result,{"file_count":count,"logical_bytes":logical,"access_errors":errors}

def fingerprint(path):
    path=Path(path)
    first=path.lstat()
    if not stat.S_ISREG(first.st_mode):raise RuntimeError("No regular file")
    sha=hashlib.sha256()
    with path.open("rb",buffering=1024*1024) as inp:
        for block in iter(lambda:inp.read(2*1024*1024),b""):
            sha.update(block)
    last=path.lstat()
    if (first.st_dev,first.st_ino,first.st_size,first.st_mtime_ns)!=(last.st_dev,last.st_ino,last.st_size,last.st_mtime_ns):
        raise RuntimeError("Source changed while reading")
    return sha.hexdigest(),first

def proof():
    check_mount()
    roots=sorted([p for p in WDROOT.glob("_Seagate_Kontrolliert_*/Backup/dings") if p.is_dir()])
    roots+=sorted([p for p in WDROOT.glob("_Toshiba_Rettungskopien_20261027/_Seagate_Kontrolliert_*/Backup/dings") if p.is_dir()])
    n,n_stats=inventory([NV])
    u,u_stats=inventory([USB])
    w,w_stats=inventory(roots)
    if any(x["access_errors"] for x in [n_stats,u_stats,w_stats]):
        raise RuntimeError("Partial scan; refuse incomplete comparison")
    triple=set(n)&set(u)&set(w)
    choices=sorted((k for k in triple if 0<k[1]<=MAX_FILE),
                   key=lambda k:(-k[1],k[0]))
    selected=[]
    budget=0
    for k in choices:
        if len(selected)>=MAX_FILES:break
        if budget+k[1]>MAX_SUM:continue
        selected.append(k);budget+=k[1]
    records=[]
    for i,k in enumerate(selected):
        paths=(sorted(n[k])[0],sorted(u[k])[0],sorted(w[k])[0])
        checked=[fingerprint(p) for p in paths]
        if len({v[1].st_dev for v in checked}) != 3:
            raise RuntimeError("Not independent physical filesystems")
        same=len({v[0] for v in checked})==1
        records.append({"NVMe":paths[0],"SanDisk":paths[1],"WD1003":paths[2],
                        "bytes":k[1],"sha256":[v[0] for v in checked],
                        "all_three_identical":same,
                        "evidence":"fresh SHA256 on 3 distinct devices",
                        "safe_to_delete":False})
        if i%5==0:
            print("VERIFICATION_PROGRESS",i+1,"of",len(selected),flush=True)
    report={
      "created":datetime.now(timezone.utc).isoformat(),
      "status":"READ_ONLY_VERIFIED_SAMPLES_NOT_A_DELETION_APPROVAL",
      "mount_ids_verified":True,
      "NVMe":n_stats,"SanDisk":u_stats,"WD1003_recovery":w_stats,
      "three_way_metadata_key_count":len(triple),
      "potential_nvme_bytes":sum(k[1]*len(n[k]) for k in triple),
      "hashed_samples_count":len(records),
      "equal_samples_count":sum(v["all_three_identical"] for v in records),
      "equal_bytes":sum(v["bytes"] for v in records if v["all_three_identical"]),
      "files":records,"moves":0,"deletes":0}
    temp=REPORT.with_suffix(".json.tmp")
    temp.write_text(json.dumps(report,indent=2,ensure_ascii=False),encoding="utf8")
    os.chmod(temp,0o600);os.replace(temp,REPORT)
    print(json.dumps({"metadata_candidates":len(triple),
      "potential_gib":round(report["potential_nvme_bytes"]/GIB,2),
      "hashed":len(records),"matching_three_devices":report["equal_samples_count"],
      "verified_gib":round(report["equal_bytes"]/GIB,3),
      "report":str(REPORT),"moved":0,"deleted":0},ensure_ascii=False))

if __name__=="__main__":proof()
