#!/usr/bin/env python3
"""JoData v1.0: begrenzte Revalidierung bestehender NVMe/SanDisk/WD1003-Belege.

Liest ausschließlich bereits benannte, früher von drei Medien gehashte
Einzeldateien. Alle drei Medien und der SQLite-Inventareintrag müssen
dieses Mal wieder zum gleichen SHA256 passen. Weder Backup noch Löschung.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import sqlite3
import time

import backup_verify as bv
import protection

from jodata_core.site_config import local as _site_config
_SITE = _site_config()
_WORKER = _SITE["worker"]

BASE=Path(__file__).resolve().parent
REPORTS=BASE/"berichte"
INVENTORY=REPORTS/"autopilot.sqlite3"
HISTORIC=REPORTS/"triple_copy_proofs.json"
REPORT=REPORTS/"triple_live_belege.json"
LOCK=REPORTS/"triple_live_belege.lock"
POLICY="BOUND_HISTORICAL_NVME_THREE_MEDIA_HASH_RECHECK_NO_RELEASE"
MAX_SINGLE=8*1024*1024
MAX_BYTES=40*1024*1024
MAX_FILES=2
MAX_SECONDS=40
CURRENT_ROOT=(_WORKER["private_origin"])
GOOD="CURRENT_THREE_MEDIA_FULL_SHA256_MATCH"


def now():
    return datetime.now(timezone.utc).isoformat()


def historical_candidates(*, historical=HISTORIC, media=None, catalog=None,
                          limit_bytes=MAX_SINGLE):
    media=bv.verify_media() if media is None else media
    needed=("NVMe_OS","SanDisk_RO","WD1003")
    if any(name not in media for name in needed):
        return [],"REQUIRED_MEDIA_OFFLINE_OR_UUID_CHANGED"
    if len({media[n]["device"] for n in needed})!=len(needed):
        return [],"DEVICES_NOT_DISTINCT"
    if not media["SanDisk_RO"]["read_only"]:
        return [],"SANDISK_NOT_READ_ONLY"
    try:
        data=json.loads(Path(historical).read_text(encoding="utf-8"))
        if (data.get("status")!="READ_ONLY_VERIFIED_SAMPLES_NOT_A_DELETION_APPROVAL"
           or data.get("mount_ids_verified") is not True
           or not isinstance(data.get("files"),list)):
            return [],"HISTORICAL_PROOF_UNRECOGNIZED"
    except (OSError,TypeError,ValueError):
        return [],"HISTORICAL_PROOF_NOT_READABLE"
    entries=[]
    if catalog is None:
        return [],"CURRENT_INVENTORY_REQUIRED"
    for entry in data["files"]:
        try:
            size=entry["bytes"]
            paths={"NVMe_OS":entry["NVMe"],"SanDisk_RO":entry["SanDisk"],
                   "WD1003":entry["WD1003"]}
            digests=entry["sha256"]
            if (entry.get("all_three_identical") is not True
               or entry.get("safe_to_delete") is not False
               or not isinstance(size,int) or not 0<size<=limit_bytes
               or len(digests)!=3 or len(set(digests))!=1
               or not isinstance(digests[0],str)
               or len(digests[0])!=64
               or any(ch not in "0123456789abcdef" for ch in digests[0].lower())):
                continue
            if (not isinstance(paths["NVMe_OS"],str)
                or not bv.within(paths["NVMe_OS"],CURRENT_ROOT)):
                continue
            if any(not isinstance(paths[k],str)
                   or not bv.within(paths[k],media[k]["root"])
                   for k in ("SanDisk_RO","WD1003")):
                continue
            match=catalog.execute("""SELECT s.device FROM files f
                JOIN scopes s ON s.root=f.root AND s.generation=f.generation
                WHERE f.path=? AND f.root=? AND f.size=?""",
                (paths["NVMe_OS"],CURRENT_ROOT,size)).fetchone()
            if match is None or match[0]!=media["NVMe_OS"]["device"]:
                continue
            entries.append({"size":size,"paths":paths,
                            "sha256":digests[0].lower()})
        except (ValueError,KeyError,TypeError,sqlite3.Error):
            continue
    # Kleine Dateien zuerst, um die Probe sparsam und nachvollziehbar zu halten.
    entries.sort(key=lambda x:(x["size"],x["paths"]["NVMe_OS"]))
    return entries,"HISTORICAL_CANDIDATES_ONLY"


def audit(*, db, media=None, historical=HISTORIC, max_files=MAX_FILES,
          budget=MAX_BYTES, seconds=MAX_SECONDS):
    if not 1<=max_files<=3 or not 4*1024*1024<=budget<=64*1024*1024 or not 1<=seconds<=70:
        raise ValueError("Invalid strict triple-source read budget")
    media=bv.verify_media() if media is None else media
    entries,source_status=historical_candidates(
        historical=historical,media=media,catalog=db)
    remaining=budget
    deadline=time.monotonic()+seconds
    results=[]
    for entry in entries[:max_files]:
        expected=entry["size"]
        row={"source":entry["paths"]["NVMe_OS"],"size_bytes":expected,
             "status":"NOT_VERIFIED","deletion_approved":False,
             "backup_approved":False}
        if 3*expected>remaining or time.monotonic()>=deadline:
            row["status"]="BUDGET_SKIPPED"
            results.append(row)
            continue
        digests={}
        fingerprints={}
        try:
            for role in ("NVMe_OS","SanDisk_RO","WD1003"):
                digest,fp=bv.checked_digest(entry["paths"][role],
                    media[role]["root"],expected,deadline,media[role]["device"],
                    max_single_bytes=MAX_SINGLE)
                # This is a bounded source read. Failed subsequent reads must
                # NOT be recorded as a success.
                remaining-=expected
                digests[role]=digest
                fingerprints[role]=fp
            if all(value==entry["sha256"] for value in digests.values()):
                row.update({"status":GOOD,"sha256":entry["sha256"],
                            "media_uuids":{r:media[r]["uuid"] for r in digests},
                            "copy_fingerprints":fingerprints,
                            "verified_utc":now()})
            else:
                row["status"]="THREE_MEDIA_CONTENT_MISMATCH_NO_RELEASE"
        except (OSError,ValueError,TimeoutError) as err:
            row["status"]="NOT_VERIFIED_"+type(err).__name__
        results.append(row)
    return {"created_utc":now(),"policy":POLICY,
        "media_status":source_status,
        "eligible_historical_small_sources":len(entries),
        "results":results,
        "counts":dict(Counter(x["status"] for x in results)),
        "bytes_read_upper_bound":budget-remaining,
        "limits":{"max_files":max_files,"max_individual_bytes":MAX_SINGLE,
                  "max_total_bytes":budget,"seconds":seconds},
        "current_backup_proof_only_for_matching_report_paths":True,
        "unqualified_other_files_not_in_this_report":True,
        "restore_test_performed":False,
        "global_backup_approved":False,"global_deletion_approved":False,
        "global_migration_approved":False}


def write(data, reports=REPORTS):
    reports=Path(reports)
    protection.atomic_private(reports/"triple_live_belege.json",
        json.dumps(data,ensure_ascii=False,indent=2))
    table="".join(
       "<tr><td>"+str(round(v["size_bytes"]/1048576,2))+
       " MiB</td><td>"+__import__("html").escape(v["status"])+
       "</td></tr>" for v in data["results"])
    page=("""<!doctype html><html lang="de"><meta charset="utf-8">
    <title>JoData: aktuelle Dreifach-Belege</title>
    <style>body{font:15px/1.5 system-ui;max-width:960px;margin:2em auto;padding:0 1em}
    td,th{padding:9px;text-align:left;border-bottom:1px solid #aaa}
    table{border-collapse:collapse;width:100%}</style>
    <h1>Aktuelle NVMe/SanDisk/WD1003-Dreifachbelege</h1>
    <p>Jeweils vollständige SHA256-Probe vorhandener Kopien, zeitlich begrenzt.
    Keine Wiederherstellungs-, Lösch- oder Umzugsfreigabe.
    Die historischen 718 Größen-/Namensgruppen sind <strong>keine</strong>
    vollständigen SHA256-Nachweise.</p>"""
    "<p>Stand UTC: "+__import__("html").escape(data["created_utc"])+
    "</p><table><tr><th>Dateigröße</th><th>Ergebnis</th></tr>"+
    table+"</table><p><a href='zentrale.html'>JoData Datenzentrale</a></p></html>")
    protection.atomic_private(reports/"triple_live_belege.html",page)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--files",type=int,default=MAX_FILES)
    p.add_argument("--mib",type=int,default=40)
    p.add_argument("--seconds",type=int,default=40)
    args=p.parse_args(argv)
    if not 1<=args.files<=3 or not 4<=args.mib<=64 or not 1<=args.seconds<=70:
        p.error("Invalid bounded recheck limits")
    REPORTS.mkdir(mode=0o700,parents=True,exist_ok=True)
    with LOCK.open("a+") as handle:
        os.fchmod(handle.fileno(),0o600)
        try:
            fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            print(json.dumps({"state":"ALREADY_RUNNING"}))
            return 0
        with sqlite3.connect("file:"+str(INVENTORY)+"?mode=ro",uri=True) as db:
            output=audit(db=db,max_files=args.files,budget=args.mib*1024*1024,
                         seconds=args.seconds)
        write(output)
    print(json.dumps({"state":"OK","counts":output["counts"],
        "candidate_files":output["eligible_historical_small_sources"],
        "no_global_approval":True},ensure_ascii=False))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
