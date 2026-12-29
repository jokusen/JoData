#!/usr/bin/env python3
"""JoData v1.1 – begrenzte Restore-Proben aus vorhandenen NVMe-Backupkopien.

VOR dem Restore werden NVMe/SanDisk/WD1003 frisch per SHA256 geprüft.
Nur anonyme temporäre Prüfdaten auf der NVMe, automatisch verworfen.
Keine Nutzdatei wird am Ursprung oder auf den Schutzmedien beschrieben.
"""
import argparse
from collections import Counter
from datetime import datetime,timezone
import fcntl
import html
import json
import os
from pathlib import Path
import sqlite3
import time

import backup_verify as bv
import triple_live as triple
import protection

BASE=Path(__file__).resolve().parent
REPORTS=BASE/"berichte"
LOCK=REPORTS/"bestands_restore.lock"
GUARD="THREE_MEDIA_VERIFIED_BEFORE_ANONYMOUS_RESTORE_NO_RELEASE"
MAX_FILES=2
MAX_SECONDS=65
MAX_TOTAL_BYTES=48*1024*1024
COPY_ROLES=("SanDisk_RO","WD1003")
SUCCESS="TEMPORARY_FILE_RESTORED_AND_REHASHED"


def now():
    return datetime.now(timezone.utc).isoformat()


def audit(*, db, reports=REPORTS, media=None,
          max_files=MAX_FILES, seconds=MAX_SECONDS, budget=MAX_TOTAL_BYTES):
    if not 1<=max_files<=2 or not 1<=seconds<=90 or not 4*1024*1024<=budget<=64*1024*1024:
        raise ValueError("Invalid restored-copy budget")
    media=bv.verify_media() if media is None else media
    deadline=time.monotonic()+seconds
    triplet=triple.audit(db=db,media=media,max_files=max_files,
                        seconds=min(seconds,65),budget=budget)
    remaining=budget-triplet["bytes_read_upper_bound"]
    previous=triple.historical_candidates(media=media,catalog=db)[0]
    by_source={entry["paths"]["NVMe_OS"]:entry for entry in previous}
    entries=[]
    for item in triplet["results"]:
        if item["status"]!=triple.GOOD:
            entries.append({"source":item["source"],"size_bytes":item["size_bytes"],
                "status":"NOT_ATTEMPTED_NO_CURRENT_THREE_MEDIA_PROOF",
                "restore_by_copy":{}})
            continue
        candidate=by_source.get(item["source"])
        if candidate is None or candidate["sha256"]!=item["sha256"]:
            entries.append({"source":item["source"],"size_bytes":item["size_bytes"],
                "status":"NOT_ATTEMPTED_MANIFEST_MISMATCH","restore_by_copy":{}})
            continue
        current={"source":item["source"],"size_bytes":item["size_bytes"],
                 "status":"NOT_VERIFIED","restore_by_copy":{},
                 "copy_restore_evidence":{}}
        for role in COPY_ROLES:
            if role not in media or role not in candidate["paths"]:
                current["restore_by_copy"][role]="MISSING_MEDIA"
                continue
            if 2*candidate["size"]>remaining or time.monotonic()>deadline:
                current["restore_by_copy"][role]="BUDGET_SKIPPED"
                continue
            manifest={"bytes":candidate["size"],
                      "sha256":candidate["sha256"],
                      "destinations":{role:candidate["paths"][role]}}
            try:
                proof=bv.temp_restore_from_toshiba(
                    manifest,media,deadline,reports=reports,source_role=role,
                    max_size_bytes=triple.MAX_SINGLE)
                remaining-=2*proof.get("bytes",0)
                current["restore_by_copy"][role]=proof["status"]
                fp=item.get("copy_fingerprints",{}).get(role,{})
                expected=[fp.get(k) for k in ("device","inode","size","mtime_ns","ctime_ns")]
                if (proof["status"]==SUCCESS and all(type(v) is int for v in expected)
                        and proof.get("copy_fingerprint")==expected
                        and proof.get("copy_path")==candidate["paths"][role]
                        and proof.get("copy_uuid")==media[role]["uuid"]==item.get("media_uuids",{}).get(role)
                        and proof.get("copy_sha256")==candidate["sha256"]
                        and proof.get("bytes")==candidate["size"]
                        and proof.get("restored_persistently") is False
                        and proof.get("source_unchanged") is True
                        and isinstance(proof.get("at"),str)):
                    current["copy_restore_evidence"][role]={
                        "path":proof["copy_path"],"uuid":proof["copy_uuid"],
                        "sha256":proof["copy_sha256"],"fingerprint":expected,
                        "verified_utc":proof["at"],"status":SUCCESS}
            except (OSError,ValueError,TimeoutError):
                current["restore_by_copy"][role]="RESTORE_NOT_VERIFIED"
        current["status"]=(
            "BOTH_EXISTING_COPIES_TEMP_RESTORED_AND_REHASHED"
            if all(current["restore_by_copy"].get(r)==SUCCESS for r in COPY_ROLES)
            else "NOT_ALL_EXISTING_COPIES_RESTORED"
        )
        entries.append(current)
    return {"created_utc":now(),"policy":GUARD,
        "original_three_media_proof_counts":triplet["counts"],
        "current_restore_entries":entries,
        "counts":dict(Counter(x["status"] for x in entries)),
        "source_media":"NVMe_OS",
        "backup_copy_roles":["SanDisk_RO","WD1003"],
        "bytes_read_write_budget_estimate":budget-remaining,
        "backup_approved":False,"delete_approved":False,
        "migration_approved":False,
        "restore_guarantee_for_all_files":False,
        "notes":[
            "Nur zwei bereits belegte kleine Dateien, keine allgemeine Backupabnahme",
            "Schutzmedien nur gelesen, Restore im anonymen NVMe-Temp-Objekt",
            "Original-NVMe-Dateien bleiben ebenfalls unverändert",
            "Keine Aussage ueber Dateirechte, Verzeichnisstruktur oder Gesamt-Notfall-Restore"
        ]}


def write(report, *, reports=REPORTS):
    root=Path(reports)
    protection.atomic_private(root/"bestands_restore.json",
        json.dumps(report,ensure_ascii=False,indent=2))
    rows="".join(
       "<tr><td>"+f'{x["size_bytes"]/1024**2:.2f} MiB'+"</td><td>"+
       html.escape(x["status"])+"</td><td>"+
       html.escape(x["restore_by_copy"].get("SanDisk_RO","–"))+"</td><td>"+
       html.escape(x["restore_by_copy"].get("WD1003","–"))+"</td></tr>"
       for x in report["current_restore_entries"])
    page=("""<!doctype html><html lang="de"><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>JoData – Testwiederherstellung vorhandener Kopien</title>
    <style>body{font:15px/1.5 system-ui;max-width:1000px;margin:2em auto;padding:0 1em}
    td,th{padding:9px;text-align:left;border-bottom:1px solid #8886}
    table{width:100%;border-collapse:collapse}</style>
    <h1>JoData – Testwiederherstellung vorhandener Kopien</h1>
    <p>Je Datei zuerst SHA256 der Original-NVMe, SanDisk und WD1003.
    Nur danach Kopien in anonyme NVMe-Prüfdatei zurückgelesen und erneut gehasht.
    <strong>Keine neuen dauerhaften Backups, keine Löschfreigabe.</strong></p>"""+
    "<p>UTC "+html.escape(report["created_utc"])+
    "</p><table><tr><th>Größe</th><th>Gesamtstatus</th><th>SanDisk</th>"+
    "<th>WD1003</th></tr>"+rows+"</table>"+
    "<p><a href='zentrale.html'>Zur Datenzentrale</a></p></html>")
    protection.atomic_private(root/"bestands_restore.html",page)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--files",type=int,default=2)
    p.add_argument("--mib",type=int,default=48)
    p.add_argument("--seconds",type=int,default=65)
    options=p.parse_args(argv)
    if not 1<=options.files<=2 or not 4<=options.mib<=64 or not 1<=options.seconds<=90:
        p.error("Outside safety limits")
    REPORTS.mkdir(mode=0o700,exist_ok=True,parents=True)
    with LOCK.open("a+") as handle:
        os.fchmod(handle.fileno(),0o600)
        try:
            fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            print(json.dumps({"state":"ALREADY_RUNNING"}))
            return 0
        with sqlite3.connect("file:"+str(REPORTS/"autopilot.sqlite3")+"?mode=ro",
                             uri=True) as db:
            result=audit(db=db,max_files=options.files,
                seconds=options.seconds,budget=options.mib*1024*1024)
        write(result)
    print(json.dumps({"state":"OK","counts":result["counts"],
        "source_copies_unchanged":True,"backup_approved":False}))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
