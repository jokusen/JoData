#!/usr/bin/env python3
"""JoData v0.7: schonende, fortsetzbare SHA256-Prüfung größerer P0-Dateien.

Die Dateien werden nie kopiert, verändert, gelöscht oder umsortiert.
Ein Treffer in einem alten Manifest ist keine aktuelle Backup-/Restore-Bestätigung.
"""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta
import fcntl
import json
import os
from pathlib import Path
import sqlite3
import stat
import time
import html

import backup_verify as backup
import protection

from jodata_core.site_config import local as _site_config
_SITE = _site_config()
_WORKER = _SITE["worker"]

REPORTS=Path(__file__).resolve().parent/"berichte"
REPORT=REPORTS/"grosse_p0_pruefung.json"
HTML=REPORTS/"grosse_p0_pruefung.html"
LOCK=REPORTS/"grosse_p0_pruefung.lock"
MIN_BYTES=backup.MAX_SINGLE
MAX_BYTES=48*1024*1024
GUARD="READ_ONLY_LARGE_P0_NO_COPY_NO_DELETE_NO_BACKUP_APPROVAL"
ALLOWED_SCOPES=(
    (_SITE["source_roots"]["NVMe_OS"][-1]),
    (_WORKER["private_origin"]),
)


def st_fields(st):
    return {"device":st.st_dev,"inode":st.st_ino,"size":st.st_size,
            "mtime_ns":st.st_mtime_ns,"ctime_ns":st.st_ctime_ns}


def date_is_stale(value, days=7):
    try:
        date=datetime.fromisoformat(value)
        return date.tzinfo is None or (datetime.now(timezone.utc)-date)>=timedelta(days=days)
    except (ValueError,TypeError):
        return True


def load_previous(path=REPORT):
    try:
        previous=json.loads(Path(path).read_text(encoding="utf-8"))
        if previous.get("policy")!=GUARD: return {}
        return {r["source"]:r for r in previous.get("files",[]) if
                isinstance(r,dict) and isinstance(r.get("source"),str)}
    except (OSError,ValueError,TypeError,KeyError):
        return {}


def candidates(db):
    out=[]
    for path,root,size,cat,device in db.execute("""
       SELECT f.path,f.root,f.size,f.category,s.device
       FROM files f JOIN scopes s ON f.root=s.root
                    AND f.generation=s.generation
       WHERE f.size>? AND f.size<=?
       ORDER BY f.size ASC,f.path ASC""",(MIN_BYTES,MAX_BYTES)):
        if root not in ALLOWED_SCOPES or not backup.within(path,root):
            continue
        if protection.classify(path,root,cat)[0]!="P0":
            continue
        out.append({"source":path,"root":root,"bytes":size,"device":device})
    return out


def run(db, *, previous=None, media=None, max_files=1, total_mib=48, seconds=50):
    if not 1<=max_files<=5 or not 4<=total_mib<=96 or not 1<=seconds<=100:
        raise ValueError("Strict large P0 budget exceeded")
    media=backup.verify_media() if media is None else media
    previous=load_previous() if previous is None else previous
    remaining=total_mib*1024*1024
    deadline=time.monotonic()+seconds
    large=candidates(db)
    known=defaultdict(list)
    if "WD30_RO" in media and "Toshiba_SATA" in media and "WD20EARX_USB" in media:
        for entry in backup.manifest_records(verified=media,max_single=MAX_BYTES):
            known[(entry["bytes"],entry["sha256"])].append(entry)
    result=[]
    fresh=0
    cached=0
    for entry in large:
        path,root,size,device=(
            entry["source"],entry["root"],entry["bytes"],entry["device"])
        row={"source":path,"size_bytes":size,"priority":"P0",
             "status":"NOT_VERIFIED",
             "backup_approved":False,"deletion_approved":False}
        old=previous.get(path,{})
        # Weder ein alter SHA noch ein Dateiname ersetzt den erneuten
        # frischen Hash nach Ablauf der Prüfzeit oder Dateiaenderung.
        try:
            if "NVMe_OS" not in media or media["NVMe_OS"]["device"]!=device:
                row["status"]="SOURCE_DEVICE_IDENTITY_UNVERIFIED"
                result.append(row)
                continue
            if not backup.no_link_dir(root):
                row["status"]="SOURCE_SCOPE_UNAVAILABLE"
                result.append(row)
                continue
            info=os.lstat(path)
            if not stat.S_ISREG(info.st_mode) or info.st_dev!=device or info.st_size!=size:
                row["status"]="SOURCE_CHANGED_OR_NOT_REGULAR"
                result.append(row)
                continue
            fp=st_fields(info)
            if (old.get("fingerprint")==fp and old.get("sha256") and
                not date_is_stale(old.get("checked_utc"))):
                row.update(old)
                row["status"]="LAST_CHECK_VALID_METADATA_UNCHANGED_NO_NEW_HASH"
                cached+=1
                result.append(row)
                continue
            if fresh>=max_files:
                row["status"]="WAITING_FOR_BOUNDED_NEXT_RUN"
            elif size>remaining or time.monotonic()>=deadline:
                row["status"]="WAITING_FOR_BUDGET_OR_NEXT_RUN"
            else:
                sha,measured=backup.checked_digest(path,root,size,deadline,device,
                    max_single_bytes=MAX_BYTES)
                remaining-=size
                fresh+=1
                matches=known.get((size,sha),[])
                row.update({"sha256":sha,"fingerprint":measured,
                    "checked_utc":datetime.now(timezone.utc).isoformat(),
                    "status":("SOURCE_HASH_MATCHES_SELECTED_HISTORICAL_MANIFEST_ONLY"
                              if matches else "FRESH_SOURCE_HASH_NO_MATCH_IN_SELECTED_MANIFESTS"),
                    "historical_manifest_matches":[x["manifest"] for x in matches[:2]],
                    "backup_approved":False,"deletion_approved":False})
        except (OSError,ValueError,TimeoutError) as exc:
            row["status"]="NOT_VERIFIED_"+type(exc).__name__
        result.append(row)
    hash_sets=defaultdict(list)
    for row in result:
        if row.get("sha256") and row.get("fingerprint"):
            hash_sets[(row["size_bytes"],row["sha256"])].append(row["source"])
    equal_content_groups=sum(len(items)>1 for items in hash_sets.values())
    return {"generated_utc":datetime.now(timezone.utc).isoformat(),
        "policy":GUARD,"files":result,
        "hash_matching_groups_not_delete_proof":equal_content_groups,
        "counts":dict(Counter(x["status"] for x in result)),
        "fresh_sha256_this_run":fresh,"cached_metadata_unchanged":cached,
        "selected_total":len(large),
        "bytes_hashed_this_run":total_mib*1024*1024-remaining,
        "max_files_this_run":max_files,
        "total_budget_bytes":total_mib*1024*1024,
        "backup_approved":False,"deletion_approved":False,"migration_approved":False,
        "notes":[
            "Aktuelle SHA256 belegt Quellinhalt nur zum Prüfzeitpunkt",
            "Künftige Metadaten-Gleichheit bedeutet keine laufende Byte-Integritaetsgarantie",
            "Kein altes Manifest wurde automatisch als aktiver Backup-Beleg akzeptiert",
            "Aktuelle Daten nur gelesen, keine Nutzdaten kopiert, geloescht oder verschoben",
        ]}


def write(result, reports=REPORTS):
    root=Path(reports)
    protection.atomic_private(root/"grosse_p0_pruefung.json",
        json.dumps(result,ensure_ascii=False,indent=2))
    rows="".join(
        "<tr><td>"+html.escape(Path(x["source"]).name)+
        "</td><td>"+str(round(x["size_bytes"]/1024**2,2))+
        " MiB</td><td>"+html.escape(x["status"])+
        "</td></tr>" for x in result["files"])
    page=("""<!doctype html><html lang="de"><meta charset="utf-8">
    <title>JoData - Groessere P0 Dateipruefung</title>
    <style>body{max-width:1050px;margin:2em auto;padding:0 1em;font:15px/1.5 system-ui}
    td,th{text-align:left;padding:8px;border-bottom:1px solid #aaa;word-break:break-word}
    table{border-collapse:collapse;width:100%}</style>
    <h1>JoData – größere P0-Dateien</h1><p>Vollständige SHA256-Prüfwerte der Quelle,
    keine Freigabe für Backup, Verschieben oder Löschen. Historische
    Manifesttreffer wären keine aktuelle Wiederherstellung.</p>"""
    "<p>Stand (UTC): "+html.escape(result["generated_utc"])+
    " · Dateien in dieser Charge: "+str(result["selected_total"])+
    " · frisch gehasht: "+str(result["fresh_sha256_this_run"])+
    ". Übereinstimmende Hashgruppen im lokalen Prüfstand: "+
    str(result["hash_matching_groups_not_delete_proof"])+
    ". <strong>Keine Löschfreigabe.</strong></p>"+
    "<table><tr><th>Dateiname</th><th>Größe</th><th>Status</th></tr>"+
    rows+"</table><p><a href='schutzkopien_stichprobe.html'>Sicherungsprüfungen</a> · "+
    "<a href='autopilot.html'>Hauptansicht</a></p></html>")
    protection.atomic_private(root/"grosse_p0_pruefung.html",page)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--files",type=int,default=1)
    parser.add_argument("--mib",type=int,default=48)
    parser.add_argument("--seconds",type=int,default=50)
    args=parser.parse_args(argv)
    # Keine I/O, wenn User-Budgets ungültig sind.
    if not 1<=args.files<=5 or not 4<=args.mib<=96 or not 1<=args.seconds<=100:
        parser.error("large P0 bounded limits exceeded")
    REPORTS.mkdir(mode=0o700,parents=True,exist_ok=True)
    with LOCK.open("a+") as lock:
        os.fchmod(lock.fileno(),0o600)
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            print(json.dumps({"state":"ALREADY_RUNNING"}))
            return 0
        db_path=REPORTS/"autopilot.sqlite3"
        with sqlite3.connect("file:"+str(db_path)+"?mode=ro",uri=True) as db:
            result=run(db,max_files=args.files,total_mib=args.mib,
                        seconds=args.seconds)
        write(result)
    print(json.dumps({"state":"OK","policy":GUARD,
         "counts":result["counts"],"fresh":result["fresh_sha256_this_run"],
         "bytes_hashed":result["bytes_hashed_this_run"],
         "backup_approved":False},ensure_ascii=False))
    return 0

if __name__=="__main__":
    raise SystemExit(main())
