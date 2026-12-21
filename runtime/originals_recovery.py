#!/usr/bin/env python3
"""JoData v0.8 – dateigenaue Schutz-/Restore-Stichproben für Alt-Originale.

Nur Quellen aus dem WD30EZRX-Archiv und dessen dokumentierten, bereits
bestehenden Kopien. Keine Nutzdatenbewegung außer anonymen, kurzlebigen
Restore-Testobjekten im privaten NVMe-Berichtsverzeichnis.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import fcntl
import html
import json
import os
from pathlib import Path
import sqlite3
import time

import backup_verify as bv
import protection

BASE = Path(__file__).resolve().parent
REPORTS = BASE / "berichte"
LOCK = REPORTS / "originale_restore.lock"
NAME = "originale_schutzprüfung"
POLICY = "SOURCE_AND_TWO_COPIES_READ_ONLY_TEMP_RESTORE_NO_GLOBAL_APPROVAL"
MAX_BYTES = 1024 * 1024
MAX_READ_BYTES = 28 * 1024 * 1024
MAX_SECONDS = 55

# Quelle/Backuprolle stammt aus vorhandenen, namentlich gebundenen Manifestsätzen.
SOURCES = (
    ("Fotos_Bilder", "wd30_fotos_bilder_verifizierter_rsync_2026-11-14.json",
     "COMPLETE_TWO_INDEPENDENT_HASH_VERIFIED_COPIES",
     (".jpg",".jpeg",".png",".tif",".tiff",".heic",".dng")),
    ("Fotos_Pictures", "wd30_fotos_pictures_verifizierter_rsync_2026-11-14.json",
     "COMPLETE_TWO_INDEPENDENT_HASH_VERIFIED_COPIES",
     (".jpg",".jpeg",".png",".tif",".tiff",".heic",".dng")),
    ("Wichtige_Dokumente", "wd30_privat_wichtig_verifizierter_rsync_2026-11-14.json",
     "COMPLETE_TWO_INDEPENDENT_HASH_VERIFIED_COPIES", (".doc",".docx",".pdf")),
    ("Wichtige_Datenbanken", "wd30_privat_wichtig_verifizierter_rsync_2026-11-14.json",
     "COMPLETE_TWO_INDEPENDENT_HASH_VERIFIED_COPIES", (".db",".sqlite",".sqlite3",".qxw",".qxf")),
    ("Alte_Office_Dokumente", "wd30ezrx_dokumente_schutzkopien_2026-11-14.json",
     "COMPLETE_TWO_EXTRA_HASH_VERIFIED_COPIES", (".docx",".doc",".odt",".pdf")),
)


def valid_sha(value):
    return isinstance(value,str) and len(value)==64 and all(
        c in "0123456789abcdef" for c in value.lower())


def eligible(report, label, file_name, expected_state, extensions, media):
    """Whitelist-Herkunft und Pfadgrenzen pro sicherem Einzelbeleg."""
    if report.get("state")!=expected_state:
        return [],0
    if not all(role in media for role in ("WD30_RO","Toshiba_SATA","WD20EARX_USB")):
        return [],0
    devices=[media[r]["device"] for r in ("WD30_RO","Toshiba_SATA","WD20EARX_USB")]
    if len(set(devices))!=3:
        return [],0
    try:
        source=Path(report["source"])
        dest=report["destinations"]
        if not bv.within(source,media["WD30_RO"]["root"]):
            return [],0
        for role in ("Toshiba_SATA","WD20EARX_USB"):
            if role not in dest or not bv.within(dest[role],media[role]["root"]):
                return [],0
        items=report.get("manifest",report.get("sha256_manifest",[]))
        if not isinstance(items,list):
            return [],0
        rows=[]
        all_matching=0
        for e in items:
            rel=e.get("relative_path")
            size=e.get("bytes")
            sha=e.get("sha256")
            if not isinstance(rel,str) or not bv.rel_safe(rel) or (
                Path(rel).suffix.casefold() not in extensions
            ):
                continue
            all_matching+=1
            if not isinstance(size,int) or not 0<size<=MAX_BYTES or not valid_sha(sha):
                continue
            rows.append({
                "category":label,"manifest":file_name,
                "source":str(source/rel),"source_root":str(source),
                "bytes":size,"sha256":sha.lower(),
                "destinations":{role:str(Path(dest[role])/rel) for role
                                in ("Toshiba_SATA","WD20EARX_USB")}
            })
        return rows,all_matching
    except (ValueError,KeyError,TypeError):
        return [],0


def candidate_pools(media, reports=REPORTS):
    pools={}
    for label,filename,expected_state,extensions in SOURCES:
        try:
            item=json.loads((Path(reports)/filename).read_text(encoding="utf-8"))
            rows,all_matching=eligible(item,label,filename,expected_state,extensions,media)
            # Larger originals remain outside the small restore sample,
            # but are accounted for rather than silently considered protected.
            pools[label]={"files":rows,"matching_manifest_entries":all_matching,
                          "eligible_small_entries":len(rows),
                          "status":"ELIGIBLE_SOURCE_SET" if rows else "NO_ELIGIBLE_SOURCE_SET"}
        except (OSError,ValueError,TypeError):
            pools[label]={"files":[],"matching_manifest_entries":0,
                          "eligible_small_entries":0,"status":"MANIFEST_UNAVAILABLE"}
    return pools


def audit(*, reports=REPORTS, media=None, max_samples=4,
          read_budget=MAX_READ_BYTES, seconds=MAX_SECONDS, week=None):
    if not 1<=max_samples<=5 or not 1<=seconds<=70 or not (
        1*1024*1024<=read_budget<=32*1024*1024
    ):
        raise ValueError("Unsafe sample budget")
    media=bv.verify_media() if media is None else media
    deadline=time.monotonic()+seconds
    pool=candidate_pools(media,reports=reports)
    week=int(datetime.now(timezone.utc).strftime("%G%V")) if week is None else week
    remaining=read_budget
    results=[]
    # One weekly sample from each high-value category, with photo roots
    # alternating to avoid presenting two near-identical photo archives as
    # two independent contents. Retest only samples actually selected.
    categories=(("Fotos_Bilder","Fotos_Pictures") if week%2==0
                else ("Fotos_Pictures","Fotos_Bilder"))
    order=[categories[0],"Wichtige_Dokumente","Wichtige_Datenbanken",
           "Alte_Office_Dokumente",categories[1]]
    for category in order:
        if len(results)>=max_samples or time.monotonic()>=deadline:
            break
        candidates=pool[category]["files"]
        if not candidates:continue
        candidates=sorted(candidates,key=lambda e:(e["bytes"],e["source"]))
        # Pick a different item from this category next week.
        choice=candidates[(week+sum(map(ord,category)))%len(candidates)]
        result={"category":category,"manifest":choice["manifest"],
                "source":choice["source"],"size":choice["bytes"],
                "backup_status":"NOT_VERIFIED","restore_status":"NOT_ATTEMPTED",
                "deletion_approved":False}
        required=5*choice["bytes"] # source+2 copies, temporary write+read
        if required>remaining:
            result["backup_status"]="BUDGET_SKIPPED"
            results.append(result)
            continue
        proof=bv.proof_existing(choice,media,deadline,remaining)
        remaining-=proof.get("bytes_read",0)
        result["backup_status"]=proof["status"]
        result["three_media_proof"]=proof
        if (proof["status"]=="FRESH_THREE_MEDIA_SHA256_MATCH_USB_UNQUALIFIED"
                and remaining>=2*choice["bytes"]):
            restored=bv.temp_restore_from_toshiba(choice,media,deadline,reports=reports)
            remaining-=2*restored.get("bytes",0)
            result["restore_status"]=restored["status"]
            result["restore_evidence"]=restored
        elif proof["status"]!="FRESH_THREE_MEDIA_SHA256_MATCH_USB_UNQUALIFIED":
            result["restore_status"]="NOT_ATTEMPTED_NO_FRESH_THREE_MEDIA_PROOF"
        else:
            result["restore_status"]="NOT_ATTEMPTED_BUDGET"
        results.append(result)
    coverage={key:{
        "matching_manifest_entries":record["matching_manifest_entries"],
        "eligible_small_entries":record["eligible_small_entries"],
        "source_set_status":record["status"]
    } for key,record in pool.items()}
    counts=dict(Counter(x["restore_status"] for x in results))
    return {
        "created_utc":datetime.now(timezone.utc).isoformat(),
        "policy":POLICY,
        "source_set":"historical WD30EZRX source paths only; not current NVMe inventory",
        "manifest_coverage":coverage,
        "samples":results,
        "attempted_count":len(results),
        "temp_restore_passed":counts.get("TEMPORARY_FILE_RESTORED_AND_REHASHED",0),
        "restore_status_counts":counts,
        "bytes_read_or_written_budget_estimate":read_budget-remaining,
        "budget_bytes":read_budget,
        "sample_week":week,
        "global_backup_approved":False,
        "global_deletion_approved":False,
        "global_migration_approved":False,
        "limitations":[
            "Nur einzelne manifestierte Alt-Originale auf WD30EZRX erneut geprüft",
            "Keine vollständige Bestands- oder heutige NVMe-Kopie-Bewertung",
            "Drei frisch übereinstimmende Prüfsummen und temporärer Datei-Restore sind kein vollständiger Restore",
            "USB WD20EARX bleibt zusätzlich, nicht als alleinige zuverlässige Langzeitsicherung qualifiziert",
            "Datei-Originale wurden nicht bewegt oder verändert; temporäre NVMe-Prüfobjekte wurden verworfen",
            "Keine automatische Lösch-, Formatier-, Migrations- oder Backupfreigabe"
        ]
    }


def write(result,reports=REPORTS):
    reports=Path(reports)
    protection.atomic_private(reports/"originale_schutzprüfung.json",
                              json.dumps(result,ensure_ascii=False,indent=2))
    records="".join(
       "<tr><td>"+html.escape(x["category"])+"</td><td>"+
       html.escape(Path(x["source"]).name)+"</td><td>"+
       str(round(x["size"]/1024,1))+" KiB</td><td>"+
       html.escape(x["backup_status"])+"</td><td>"+
       html.escape(x["restore_status"])+"</td></tr>"
       for x in result["samples"])
    scopes="".join("<tr><td>"+html.escape(k)+"</td><td>"+
                   str(v["matching_manifest_entries"])+"</td><td>"+
                   str(v["eligible_small_entries"])+"</td></tr>"
                   for k,v in result["manifest_coverage"].items())
    page=("""<!doctype html><html lang="de"><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>JoData – Originale und Wiederherstellung</title>
    <style>body{max-width:1100px;margin:2em auto;padding:0 1em;font:15px/1.5 system-ui}
    table{border-collapse:collapse;width:100%}th,td{text-align:left;
    border-bottom:1px solid #aaa;padding:8px;word-break:break-word}</style>
    <h1>Wichtige Originale – unabhängige Sicherungs-Stichproben</h1>
    <p><strong>Keine Freigabe zum Löschen, Verschieben oder Formatieren.</strong>
    Diese Prüfung betrifft ausdrücklich das ältere WD30EZRX-Archiv, nicht
    automatisch alle Dateien der aktuellen JoData-NVMe-Inventur.</p>"""
    "<p>Stand (UTC): "+html.escape(result["created_utc"])+
    " · Temporäre Inhalt-Restores erfolgreich: "+str(result["temp_restore_passed"])+
    " von "+str(result["attempted_count"])+" ausgewählten Stichproben.</p>"+
    "<h2>Quelle und bestehende Kopien neu geprüft</h2>"+
    "<table><tr><th>Bereich</th><th>Originaldatei</th><th>Größe</th>"
    "<th>3-Medien-SHA256</th><th>Temporärer Restore</th></tr>"+
    records+"</table><h2>Abdeckung in historischen Manifesten (KEIN aktueller Bestandstest)</h2>"+
    "<table><tr><th>Bereich</th><th>Manifesteinträge mit Dateityp</th>"
    "<th>Davon klein genug für Stichprobe</th></tr>"+scopes+"</table>"+
    "<p><a href='schutzprioritaeten.html'>Schutzprioritäten</a> · "+
    "<a href='autopilot.html'>JoData-Hauptansicht</a></p></html>")
    protection.atomic_private(reports/"originale_schutzprüfung.html",page)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples",type=int,default=4)
    parser.add_argument("--mib",type=int,default=28)
    parser.add_argument("--seconds",type=int,default=55)
    args=parser.parse_args(argv)
    if not (1<=args.samples<=5 and 1<=args.mib<=32 and 1<=args.seconds<=70):
        parser.error("unsafe samples/read/time limit")
    REPORTS.mkdir(mode=0o700,parents=True,exist_ok=True)
    with LOCK.open("a+") as lock:
        os.fchmod(lock.fileno(),0o600)
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            print(json.dumps({"state":"ALREADY_RUNNING"}))
            return 0
        result=audit(max_samples=args.samples,
                     read_budget=args.mib*1024*1024,seconds=args.seconds)
        write(result)
    print(json.dumps({"state":"OK","policy":POLICY,
        "samples":result["attempted_count"],
        "restores":result["temp_restore_passed"],
        "statuses":result["restore_status_counts"],
        "global_backup_approved":False},ensure_ascii=False))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
