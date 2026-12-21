#!/usr/bin/env python3
"""JoData v0.9: Quellinhalt NVMe gegen physisch getrennte Bestandskopien prüfen.

Weder historische Manifeste noch ein gleicher Dateiname sind Freigaben.
Es werden nur Quellen aus den bestehenden AutoPilot-Scopes gelesen.
Wird eine exakte Manifest-SHA256 gefunden, werden WD30/Toshiba/USB
frisch gehasht und kleine Toshiba-Kopien anonym test-restauriert.
Keine Dateien bewegen, überschreiben oder löschen.
"""
import argparse
from collections import Counter,defaultdict
from datetime import datetime,timezone,timedelta
import fcntl
import html
import json
import os
from pathlib import Path
import sqlite3
import stat
import time

import autopilot
import backup_verify as backup
import protection

from jodata_core.site_config import local as _site_config
_SITE = _site_config()
_WORKER = _SITE["worker"]

BASE=Path(__file__).resolve().parent
REPORTS=BASE/"berichte"
DBFILE=REPORTS/"autopilot.sqlite3"
LOCK=REPORTS/"nvme_kopiencheck.lock"
POLICY="CURRENT_NVME_SOURCE_READ_ONLY_INDEPENDENT_COPIES_NO_RELEASE"
ALLOWED_ROOTS=((_SITE["source_roots"]["NVMe_OS"][-1]),
               (_WORKER["private_origin"]))
MAX_FILE=2*1024*1024
DEFAULT_FILES=12
DEFAULT_MIB=48
DEFAULT_SECONDS=65
MAX_RESTORES=2
FRESH_DAYS=7
GOOD="FRESH_NVME_WD30_TOSHIBA_USB_SHA256_MATCH"
RESTORED="TEMPORARY_FILE_RESTORED_AND_REHASHED"


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def setup(db):
    db.execute("""CREATE TABLE IF NOT EXISTS nvme_copy_checks (
        path TEXT PRIMARY KEY, root TEXT NOT NULL, scan_generation INTEGER NOT NULL,
        device INTEGER NOT NULL, inode INTEGER NOT NULL, size INTEGER NOT NULL,
        mtime_ns INTEGER NOT NULL, ctime_ns INTEGER NOT NULL,
        source_sha256 TEXT NOT NULL, checked_utc TEXT NOT NULL, status TEXT NOT NULL,
        manifest TEXT, restore_status TEXT, archive_media_uuids TEXT,
        deletion_approved INTEGER NOT NULL DEFAULT 0 CHECK(deletion_approved = 0)
    )""")
    db.execute("CREATE INDEX IF NOT EXISTS nvme_copy_status ON nvme_copy_checks(status)")
    db.commit()


def current_rows(db):
    return db.execute("""
      SELECT f.path,f.root,f.generation,f.size,f.mtime_ns,f.category,s.device
      FROM files f JOIN scopes s
      ON s.root=f.root AND s.generation=f.generation
      WHERE f.size BETWEEN 1 AND ? AND f.root IN (?,?)
      ORDER BY f.root,f.path
    """,(MAX_FILE,*ALLOWED_ROOTS)).fetchall()


def indexed_candidates(db, media, *, reports=REPORTS):
    """Größen-Vorauswahl kostet kein Hashen; kein Treffer bedeutet NICHT ungesichert."""
    if not all(role in media for role in
               ("NVMe_OS","WD30_RO","Toshiba_SATA","WD20EARX_USB")):
        return [],{"status":"MEDIA_UNAVAILABLE_OR_UUID_CHANGED","eligible_files":0}
    if len({media[k]["device"] for k in
           ("NVMe_OS","WD30_RO","Toshiba_SATA","WD20EARX_USB")})!=4:
        return [],{"status":"MEDIA_NOT_PHYSICALLY_DISTINCT","eligible_files":0}
    manifests=backup.manifest_records(verified=media,reports=reports,
                                     max_single=MAX_FILE)
    groups=defaultdict(list)
    for e in manifests:
        groups[e["bytes"]].append(e)
    counts=Counter()
    eligible=[]
    for path,root,generation,size,mtime,category,device in current_rows(db):
        priority,reason=protection.classify(path,root,category)
        counts["indexed_files_under_2mib"]+=1
        if priority in ("P0","P1"):
            counts["high_priority_under_2mib"]+=1
        if size not in groups:
            counts["no_size_match_in_selected_manifests"]+=1
            continue
        counts["size_candidate_no_hash_proof"]+=1
        counts["priority_"+priority]+=1
        eligible.append({"path":path,"root":root,"generation":generation,
                         "size":size,"mtime_ns":mtime,"category":category,
                         "priority":priority,"reason":reason,
                         "device":device,"possibles":groups[size]})
    eligible.sort(key=lambda r:(
        int(r["priority"][-1]),0 if r["root"]==ALLOWED_ROOTS[1] else 1,
        r["size"],r["path"]))
    counts["manifest_file_entries_in_size_range"]=len(manifests)
    counts["different_manifest_sizes"]=len(groups)
    counts["eligible_files"]=len(eligible)
    counts["status"]="SIZE_PREFILTER_ONLY"
    return eligible,dict(counts)


def fingerprint(st):
    return {"device":st.st_dev,"inode":st.st_ino,"size":st.st_size,
            "mtime_ns":st.st_mtime_ns,"ctime_ns":st.st_ctime_ns}


def cached_valid(old, row, current_st):
    if not old:
        return False
    gen,device,inode,size,mtime,ctime,checked=old
    if (gen,device,inode,size,mtime,ctime)!=(
        row["generation"],current_st.st_dev,current_st.st_ino,
        current_st.st_size,current_st.st_mtime_ns,current_st.st_ctime_ns):
        return False
    try:
        date=datetime.fromisoformat(checked)
        return date.tzinfo is not None and (datetime.now(timezone.utc)-date)<timedelta(days=FRESH_DAYS)
    except (ValueError,TypeError):
        return False


def save(db,row,source_sha,fp,status,manifest,restore,media):
    db.execute("""INSERT INTO nvme_copy_checks
        (path,root,scan_generation,device,inode,size,mtime_ns,ctime_ns,
         source_sha256,checked_utc,status,manifest,restore_status,
         archive_media_uuids,deletion_approved)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,0)
        ON CONFLICT(path) DO UPDATE SET
            root=excluded.root,scan_generation=excluded.scan_generation,
            device=excluded.device,inode=excluded.inode,size=excluded.size,
            mtime_ns=excluded.mtime_ns,ctime_ns=excluded.ctime_ns,
            source_sha256=excluded.source_sha256,checked_utc=excluded.checked_utc,
            status=excluded.status,manifest=excluded.manifest,
            restore_status=excluded.restore_status,
            archive_media_uuids=excluded.archive_media_uuids,
            deletion_approved=0""",
        (row["path"],row["root"],row["generation"],
         fp["device"],fp["inode"],fp["size"],fp["mtime_ns"],fp["ctime_ns"],
         source_sha,utc_now(),status,manifest,restore,
         json.dumps({k:media[k]["uuid"] for k in
                     ("NVMe_OS","WD30_RO","Toshiba_SATA","WD20EARX_USB")})))
    db.commit()


def analyze(db, *, media=None, reports=REPORTS,
            max_files=DEFAULT_FILES, budget_mib=DEFAULT_MIB,
            max_seconds=DEFAULT_SECONDS, max_restores=MAX_RESTORES):
    if not (1<=max_files<=40 and 4<=budget_mib<=96 and
            1<=max_seconds<=100 and 0<=max_restores<=3):
        raise ValueError("Invalid bounded NVMe verification limits")
    setup(db)
    media=backup.verify_media() if media is None else media
    choices,prefilter=indexed_candidates(db,media,reports=reports)
    # Während die Erstinventur wächst, erhalten NEUE Dateipfade Vorrang,
    # statt die ältesten P0-Einträge ständig erneut zu hashen.
    seen={r[0] for r in db.execute("SELECT path FROM nvme_copy_checks")}
    choices.sort(key=lambda r:(r["path"] in seen,int(r["priority"][-1]),
                               r["size"],r["path"]))
    deadline=time.monotonic()+max_seconds
    available=budget_mib*1024*1024
    selected=[]
    new_files=0
    reused=0
    restore_count=0
    counts=Counter()
    for row in choices:
        if time.monotonic()>=deadline:
            break
        try:
            st=os.lstat(row["path"])
            if (not stat.S_ISREG(st.st_mode) or st.st_size!=row["size"] or
                st.st_mtime_ns!=row["mtime_ns"] or
                st.st_dev!=row["device"] or
                st.st_dev!=media["NVMe_OS"]["device"] or
                not backup.within(row["path"],row["root"]) or
                not backup.no_link_dir(row["root"])):
                counts["SOURCE_UNAVAILABLE_OR_CHANGED"]+=1
                continue
            previous=db.execute("""SELECT scan_generation,device,inode,size,
                mtime_ns,ctime_ns,checked_utc,status
                FROM nvme_copy_checks WHERE path=?""",(row["path"],)).fetchone()
            if previous and cached_valid(previous[:7],row,st):
                reused+=1
                counts["CACHED_EVIDENCE_NOT_RECHECKED"]+=1
                continue
            if new_files>=max_files:
                break
            if row["size"]>available or time.monotonic()>=deadline:
                counts["BUDGET_SKIPPED"]+=1
                break
            sha,fp=backup.checked_digest(row["path"],row["root"],
                row["size"],deadline,row["device"],
                max_single_bytes=MAX_FILE)
            available-=row["size"]
            new_files+=1
            candidates=[c for c in row["possibles"] if c["sha256"]==sha]
            status="SOURCE_HASH_NOT_FOUND_IN_SELECTED_HISTORICAL_MANIFESTS"
            restore="NOT_ATTEMPTED_NO_MATCH"
            proof_detail="NOT_ATTEMPTED"
            manifest=None
            if candidates:
                status="SOURCE_HASH_MATCHES_HISTORICAL_MANIFEST_BACKUPS_NOT_YET_VERIFIED"
                restore="NOT_ATTEMPTED_NO_THREE_MEDIA_PROOF"
                for c in candidates[:2]:
                    expected=3*c["bytes"]
                    if expected>available:continue
                    proof=backup.proof_existing(c,media,deadline,available)
                    available-=proof.get("bytes_read",0)
                    proof_detail=proof["status"]
                    manifest=c["manifest"]
                    if proof_detail!= "FRESH_THREE_MEDIA_SHA256_MATCH_USB_UNQUALIFIED":
                        status="MATCHED_MANIFEST_BUT_ARCHIVE_COPIES_NOT_VERIFIED"
                        continue
                    status=GOOD
                    if (restore_count<max_restores and
                        c["bytes"]<=backup.MAX_SINGLE and available>=2*c["bytes"]):
                        restored=backup.temp_restore_from_toshiba(
                            c,media,deadline,reports=reports)
                        available-=2*restored.get("bytes",0)
                        restore=restored["status"]
                        restore_count+=1
                    else:
                        restore="NOT_ATTEMPTED_LIMIT_OR_BUDGET"
                    break
            save(db,row,sha,fp,status,manifest,restore,media)
            counts[status]+=1
            selected.append({
                "path":row["path"],"priority":row["priority"],
                "source_size":row["size"],"source_sha256":sha,
                "checked_utc":utc_now(),"status":status,
                "archive_proof":proof_detail,"restore_status":restore,
                "matched_manifest":manifest,
                "independent_toshiba_freshly_verified":status==GOOD,
                "supplemental_usb_freshly_verified":status==GOOD,
                "deletion_approved":False
            })
        except (OSError,ValueError,TimeoutError,sqlite3.Error) as ex:
            counts["ERROR_"+type(ex).__name__]+=1
            continue
    report={
      "created_utc":utc_now(),"policy":POLICY,
      "current_index_only":True,
      "inventory_may_be_incomplete":any(r[0]!="COMPLETE" for r in
          db.execute("SELECT state FROM scopes").fetchall()),
      "size_prefilter_counts":prefilter,
      "new_source_hashes_this_run":new_files,
      "cached_entries_not_rechecked":reused,
      "fresh_restores_attempted_this_run":restore_count,
      "run_result_counts":dict(counts),
      "newly_checked_files_this_run":selected,
      "bytes_read_and_written_budget_estimate":budget_mib*1024*1024-available,
      "limits":{"max_source_files":max_files,"max_single_file_bytes":MAX_FILE,
                "read_budget_mib":budget_mib,"max_seconds":max_seconds,
                "max_temp_restores":max_restores},
      "historical_archives_are_not_current_nvme_backup_proof":True,
      "wd20earx_usb_unqualified_as_only_permanent_backup":True,
      "global_backup_approved":False,"global_deletion_approved":False,
      "global_migration_approved":False,
      "notes":[
       "Groessenvergleich ist nur eine Vorauswahl, kein Nachweis fehlender Backups",
       "SHA-256 ist ein zeitpunktbezogener Inhaltsnachweis, nicht Datenrettungsgarantie",
       "Toshiba und USB werden nur bei passendem Quellinhalt wirklich neu geprueft",
       "Auch mehrere hashgleiche Dateien geben keine automatische Loeschfreigabe",
       "Quelle, Archive und USB werden nie durch dieses Modul beschrieben"
      ]
    }
    return report


def history_summary(db):
    rows=db.execute("""SELECT status,count(*) FROM nvme_copy_checks
        GROUP BY status""").fetchall()
    return {
        "ever_checked_status_counts":dict(rows),
        "ever_checked_paths":sum(count for status,count in rows),
        "warnings":"Historische Prüfergebnisse sind nicht automatisch aktuelle Backupzusagen",
        "no_file_delete_approved":True
    }


def write_reports(report,db,reports=REPORTS):
    reports=Path(reports)
    report=dict(report)
    report["previous_checks_not_rechecked"]=history_summary(db)
    protection.atomic_private(reports/"nvme_schutzabgleich.json",
        json.dumps(report,ensure_ascii=False,indent=2))
    candidates=report["size_prefilter_counts"]
    def row(v):
        return ("<tr><td>"+html.escape(v["priority"])+"</td><td>"+
                html.escape(Path(v["path"]).name)+"</td><td>"+
                str(round(v["source_size"]/1024,1))+" KiB</td><td>"+
                html.escape(v["status"])+"</td><td>"+
                html.escape(v["restore_status"])+"</td></tr>")
    items="".join(row(v) for v in report["newly_checked_files_this_run"])
    copy_counts=report["previous_checks_not_rechecked"]["ever_checked_status_counts"]
    stats="".join("<li>"+html.escape(k)+": "+str(v)+"</li>" for k,v in
                  sorted(copy_counts.items()))
    page=("""<!doctype html><html lang="de"><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>JoData: NVMe-Originale und Bestandskopien</title>
    <style>body{max-width:1100px;margin:2em auto;padding:0 1em;font:15px/1.5 system-ui}
    table{border-collapse:collapse;width:100%}th,td{padding:8px;text-align:left;
    word-break:break-word;border-bottom:1px solid #aaa}</style>
    <h1>NVMe-Originale gegen bestehende Sicherungskopien</h1>
    <p><strong>Keine Backup-, Umzugs-, Formatier- oder Löschfreigabe.</strong>
    Fehlende Manifest-Treffer beweisen nicht, dass keine anderen Backups existieren.
    Die USB-Kopie ist kein qualifiziertes alleiniges Langzeitbackup.</p>"""
    "<p>Die private Archiv-Inventur ist noch unvollständig: "+
    ("Ja" if report["inventory_may_be_incomplete"] else "Nein")+
    ". Dieser Bericht ist nur ein momentaner Abgleich gegen bekannte Manifeste.</p>"+
    "<p>Letzter begrenzter Lauf (UTC): "+html.escape(report["created_utc"])+
    "</p><p>Indexierte kleinere Dateien: "+
    str(candidates.get("indexed_files_under_2mib",0))+
    "; nur Dateigrößen-Kandidaten in ausgewählten Manifesten: "+
    str(candidates.get("size_candidate_no_hash_proof",0))+
    "; diesmal neu mit SHA-256 geprüfte NVMe-Dateien: "+
    str(report["new_source_hashes_this_run"])+".</p>"+
    "<h2>Gespeicherte Prüfergebnisse (zeitlich begrenzte Momentaufnahmen)</h2>"+
    "<ul>"+stats+"</ul><h2>Neue Prüfdetails aus diesem Lauf</h2>"+
    "<table><tr><th>Prio</th><th>NVMe-Datei</th><th>Größe</th>"+
    "<th>Live-Backupbeleg</th><th>Temp-Restore</th></tr>"+items+"</table>"+
    "<p><a href='autopilot.html'>Zurück zu JoData</a> · "+
    "<a href='originale_schutzprüfung.html'>WD30-Archiv-Stichproben</a></p></html>")
    protection.atomic_private(reports/"nvme_schutzabgleich.html",page)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--files",type=int,default=DEFAULT_FILES)
    parser.add_argument("--mib",type=int,default=DEFAULT_MIB)
    parser.add_argument("--seconds",type=int,default=DEFAULT_SECONDS)
    parser.add_argument("--restores",type=int,default=MAX_RESTORES)
    args=parser.parse_args(argv)
    if not (1<=args.files<=40 and 4<=args.mib<=96 and
            1<=args.seconds<=100 and 0<=args.restores<=3):
        parser.error("Invalid bounded verification budget")
    REPORTS.mkdir(mode=0o700,exist_ok=True,parents=True)
    with LOCK.open("a+") as lock:
        os.fchmod(lock.fileno(),0o600)
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            print(json.dumps({"state":"ALREADY_RUNNING"}))
            return 0
        # Same existing JoData SQLite. Source data are read-only; only
        # local test evidence rows and private HTML/JSON are saved.
        db=autopilot.database(DBFILE)
        try:
            result=analyze(db,max_files=args.files,budget_mib=args.mib,
                           max_seconds=args.seconds,max_restores=args.restores)
            write_reports(result,db)
        finally:
            db.close()
    print(json.dumps({
        "state":"OK","source_files_sha256_this_run":result["new_source_hashes_this_run"],
        "status_counts":result["run_result_counts"],
        "cached":result["cached_entries_not_rechecked"],
        "source_size_candidates":result["size_prefilter_counts"].get("eligible_files",0),
        "global_backup_approved":False},ensure_ascii=False))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
