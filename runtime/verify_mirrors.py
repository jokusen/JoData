#!/usr/bin/env python3
"""Vergleicht zwei vorhandene Speicherbestände: Metadaten + begrenzte SHA256-Stichprobe.
Keine Migration, kein Löschen und kein automatischer Sicherungsfreigabestatus.
"""
import argparse
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import stat

from jodata_core.site_config import local as _site_config
_SITE = _site_config()
_WORKER = _SITE["worker"]

REPORT_DIR = Path((_WORKER["reports"]))
DEFAULT_LEFT = Path((_WORKER["private_origin"]))
DEFAULT_RIGHT = Path((_SITE["media"]['SanDisk_RO'][0]+'/TMC'))
MAX_ENTRIES = 200000
MAX_HASH_PAIR_BYTES = 512 * 1024 * 1024
MAX_TOTAL_BYTES_PER_SOURCE = 1024 * 1024 * 1024

def inventory(root, limit=MAX_ENTRIES):
    root=Path(root).resolve(strict=True)
    if not root.is_dir(): raise ValueError("Scan root must be directory")
    dev=root.stat().st_dev
    pending=[root]
    results=[]
    warnings=0
    while pending and len(results)<limit:
        current=pending.pop()
        try:
            with os.scandir(current) as it:
                entries=list(it)
        except OSError:
            warnings+=1
            continue
        for entry in entries:
            try:
                if entry.is_symlink():
                    continue
                s=entry.stat(follow_symlinks=False)
                if s.st_dev!=dev: continue
                if stat.S_ISDIR(s.st_mode):
                    pending.append(Path(entry.path))
                elif stat.S_ISREG(s.st_mode):
                    results.append({"path":entry.path,
                                    "base":entry.name.casefold(),
                                    "relative":str(Path(entry.path).relative_to(root)).casefold(),
                                    "bytes":s.st_size,
                                    "mtime_ns":s.st_mtime_ns,
                                    "inode":s.st_ino})
                    if len(results)>=limit:break
            except (OSError,ValueError):
                warnings+=1
    return results,{"errors":warnings,"limit_reached":len(results)>=limit,
                    "logical_bytes":sum(x["bytes"] for x in results)}

def digest(path):
    sha=hashlib.sha256()
    with open(path,"rb") as fh:
        for chunk in iter(lambda:fh.read(2*1024*1024),b""):
            sha.update(chunk)
    return sha.hexdigest()

def compare(left,right,hash_max=MAX_TOTAL_BYTES_PER_SOURCE,pairs=60):
    left_data,lstats=inventory(left)
    right_data,rstats=inventory(right)
    target=defaultdict(list)
    for idx,f in enumerate(right_data):
        target[(f["base"],f["bytes"])].append(idx)
    candidates=[]
    for l in left_data:
        for j in target.get((l["base"],l["bytes"]),[]):
            r=right_data[j]
            candidates.append({"left":l,"right":r,"relative_exact":l["relative"]==r["relative"]})
    candidate_bytes=sum(i["left"]["bytes"] for i in candidates)
    shortlist=sorted(candidates,
        key=lambda x:(not x["relative_exact"],-x["left"]["bytes"],x["left"]["path"]))
    verified=[]
    bytes_hashed=0
    mismatches=0
    used_left=set()
    for match in shortlist:
        l,r=match["left"],match["right"]
        key=l["path"]
        if key in used_left:continue
        amount=l["bytes"]
        if amount>MAX_HASH_PAIR_BYTES or bytes_hashed+amount>hash_max:
            continue
        if len(verified)>=pairs:break
        before_left=os.stat(l["path"],follow_symlinks=False)
        before_right=os.stat(r["path"],follow_symlinks=False)
        sha_l=digest(l["path"])
        sha_r=digest(r["path"])
        after_left=os.stat(l["path"],follow_symlinks=False)
        after_right=os.stat(r["path"],follow_symlinks=False)
        original=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns)
        if any((original(before_left)!=original(after_left),
                original(before_right)!=original(after_right),
                original(before_left)!=(before_left.st_dev,l["inode"],l["bytes"],l["mtime_ns"]),
                original(before_right)!=(before_right.st_dev,r["inode"],r["bytes"],r["mtime_ns"]))):
            raise RuntimeError("A file changed while hashing; invalidated entire comparison")
        same=sha_l==sha_r
        used_left.add(key)
        if not same:mismatches+=1
        verified.append({"left":l["path"],"right":r["path"],
                         "bytes":amount,"sha256_left":sha_l,"sha256_right":sha_r,
                         "equal":same,"relative_exact":match["relative_exact"],
                         "proof":"frisch SHA-256 beider physischer Laufwerke"})
        bytes_hashed+=amount
    seen_names={x["base"] for x in right_data}
    return {"left":{"root":str(left),"file_count":len(left_data),**lstats},
            "right":{"root":str(right),"file_count":len(right_data),**rstats},
            "possible_duplicate_pairs_by_name_and_size":len(candidates),
            "possible_duplicate_pair_bytes_upper_bound":candidate_bytes,
            "left_files_with_name_on_right":sum(l["base"] in seen_names for l in left_data),
            "matched_relative_paths":sum(c["relative_exact"] for c in candidates),
            "fresh_hashes":{"pairs":len(verified),"matching_pairs":sum(v["equal"] for v in verified),
                            "mismatch_pairs":mismatches,
                            "matching_bytes":sum(v["bytes"] for v in verified if v["equal"]),
                            "scanned_bytes_per_source":bytes_hashed,
                            "entries":verified},
            "notes":["Name+Größe sind nur Kandidaten, keine Kopienachweise",
                     "Frische Gleichheit von zwei Dateien allein erlaubt KEINE Quelllöschung",
                     "Keine Vollprüfung, keine backup_approved oder migration_approved Flags",
                     "Daten nur gelesen; Berichte privat gespeichert"]}

def run(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--left",type=Path,default=DEFAULT_LEFT)
    p.add_argument("--right",type=Path,default=DEFAULT_RIGHT)
    p.add_argument("--pairs",type=int,default=60)
    p.add_argument("--max-hash-mib",type=int,default=1024)
    args=p.parse_args(argv)
    if not 0<=args.pairs<=300 or not 0<=args.max_hash_mib<=2048:
        p.error("Safety limit exceeded")
    if args.left==args.right: p.error("Cannot compare folder to itself")
    out={"created":datetime.now(timezone.utc).isoformat(),
         "permission":"READ_ONLY_NO_COPY_NO_MOVE_NO_DELETE",
         "comparison":compare(args.left,args.right,args.max_hash_mib*1024*1024,args.pairs)}
    REPORT_DIR.mkdir(parents=True,exist_ok=True,mode=0o700)
    final=REPORT_DIR/"usb_nvme_duplikat_pilot.json"
    tmp=REPORT_DIR/"usb_nvme_duplikat_pilot.json.tmp"
    tmp.write_text(json.dumps(out,ensure_ascii=False,indent=2),encoding="utf8")
    os.chmod(tmp,0o600)
    os.replace(tmp,final)
    c=out["comparison"]
    print(json.dumps({"left_files":c["left"]["file_count"],"right_files":c["right"]["file_count"],
                      "candidates":c["possible_duplicate_pairs_by_name_and_size"],
                      "verified_matching_pairs":c["fresh_hashes"]["matching_pairs"],
                      "verified_bytes":c["fresh_hashes"]["matching_bytes"],
                      "hashed_bytes_each_source":c["fresh_hashes"]["scanned_bytes_per_source"],
                      "read_warnings":c["left"]["errors"]+c["right"]["errors"],
                      "report":str(final),"deleted":0,"moved":0},ensure_ascii=False))
if __name__=="__main__":run()
