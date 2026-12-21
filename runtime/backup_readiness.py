#!/usr/bin/env python3
"""JoData v1.1 – ehrlicher Sicherungsplan ohne Schreib-/Löschaktionen.

Inventar und Medienrollen nur lesen. Keine Medien werden für Backups
freigegeben, solange die Gesundheit, Reserve, Unabhängigkeit und der
Wiederherstellungsweg nicht gesondert nachgewiesen sind.
"""
from collections import Counter,defaultdict
from datetime import datetime,timezone
import html
import json
import os
from pathlib import Path
import sqlite3
import stat
import time

import backup_verify as bv
import protection

from jodata_core.site_config import local as _site_config
_SITE = _site_config()
_WORKER = _SITE["worker"]

BASE=Path(__file__).resolve().parent
REPORTS=BASE/"berichte"
GIB=1024**3
MIB=1024**2
POLICY="READ_ONLY_BACKUP_READINESS_NO_WRITES_NO_TARGET_AUTHORIZATION"
PROJECT_ROOT_NAMES=("JoStage","JoTasks","JoHome","JoLightAI","JoData")
EXCLUDE=(".git",".venv","venv","node_modules","__pycache__", ".cache",
         "build","dist",".next","target",".tox","_build")
CRITICAL_SUFFIXES=(".qxw",".qxf",".sqlite",".sqlite3",".db",".kdbx",".stp",
                   ".step",".fcstd",".scad",".ino",".blend",".py",".yaml",
                   ".yml",".md",".sql",".json")
IMPORTANT_GROUPS={
    "projektdatenbanken_und_shows":(".qxw",".qxf",".sqlite",".sqlite3",".db",
                                  ".kdbx",".stp",".step",".fcstd",".blend",
                                  ".scad",".ino",".sql"),
    "persoenliche_dokumente":(".pdf",".docx",".doc",".odt",".xlsx",".ods",
                              ".csv",".xml",".eml",".msg"),
    "projektquelltexte":(".py",".yml",".yaml",".md"),
    "persoenliche_fotos":(".jpg",".jpeg",".png",".heic",".dng",".tif",".tiff"),
}


def now():
    return datetime.now(timezone.utc).isoformat()


def assess_target(role, media, *, reserve_ratio=0.15):
    """Rohfreiraum niemals zu automatischer Backup-Freigabe erheben."""
    fixed_roles={
        "NVMe_OS":"QUELLE_KEIN_UNABHAENGIGES_ZIEL",
        "WD30_RO":"QUELLE_SCHREIBGESCHUETZT",
        "SanDisk_RO":"SCHREIBGESCHUETZTE_BESTANDSKOPIEN",
        "WD1003":"GESCHUETZTER_RETTUNGSBESTAND",
        "SEAGATE_RETTUNG":"GESCHUETZTER_RETTUNGSBESTAND",
        "WD20EARX_USB":"USB_RESET_VORGESCHICHTE_KEIN_ALLEINIGES_BACKUP",
        "Toshiba_SATA":"INTERNE_BESTANDSSICHERUNG_VOLL_UND_GESUNDHEIT_UNBELEGT"
    }
    row={"role":role,"state":"MEDIA_MISSING_OR_UUID_NOT_CONFIRMED",
         "reason":fixed_roles.get(role,"NICHT_QUALIFIZIERT"),
         "new_backup_target_approved":False,
         "approved_write_bytes":0,"write_probe_performed":False,
         "smart_polled":False}
    entry=media.get(role)
    if entry is None:return row
    try:
        fs=os.statvfs(entry["root"])
        available=fs.f_bavail*fs.f_frsize
        total=fs.f_blocks*fs.f_frsize
        # Existing disks need headroom before any hypothetical new backup.
        reserve=max(20*GIB,int(total*reserve_ratio))
        usable=max(0,available-reserve)
        row.update({
            "state":"IDENTIFIED_ONLY_NOT_QUALIFIED",
            "uuid":entry["uuid"],"read_only":entry["read_only"],
            "raw_available_bytes":available,"raw_total_bytes":total,
            "minimum_reserve_bytes":reserve,
            "hypothetical_available_after_reserve_bytes":usable,
            "new_backup_target_approved":False,"approved_write_bytes":0,
            "health_checked_now":False,
            "filesystem_consistency_checked_now":False,
            "independent_restore_test_for_new_backups":False,
        })
    except OSError:
        row["state"]="STATVFS_FAILED"
    return row


def project_inventory(*, home=Path(_WORKER["home"]), source_dev=None,
                      max_files=8000, seconds_per_root=4):
    """Read-only shallow-bounded metadata listing of ACTIVE projects.

    Excludes git internals, caches and generated dependency directories;
    do not claim that all real project data were scanned.
    """
    if not 1<=max_files<=30000 or not 1<=seconds_per_root<=10:
        raise ValueError("Bound exceeded")
    root=Path(home)
    if source_dev is None:
        source_dev=root.stat().st_dev
    answer=[]
    for name in PROJECT_ROOT_NAMES:
        path=root/name
        row={"project":name,"root":str(path),"status":"NOT_INSTALLED",
             "indexed_by_existing_four_scopes":False,
             "file_count_in_bounded_probe":0,"logical_bytes_in_bounded_probe":0,
             "critical_type_count_in_probe":0,"incomplete":True,
             "excluded_folders":list(EXCLUDE),
             "backup_verified":False}
        if not bv.no_link_dir(str(path)):
            answer.append(row)
            continue
        try:
            root_st=os.lstat(path)
            if not stat.S_ISDIR(root_st.st_mode) or root_st.st_dev!=source_dev:
                row["status"]="UNEXPECTED_SOURCE_DEVICE"
                answer.append(row);continue
        except OSError:
            answer.append(row);continue
        deadline=time.monotonic()+seconds_per_root
        queue=[path]
        files=0;size=0;critical=0
        errors=0;excluded_dirs=0
        while queue and files<max_files and time.monotonic()<deadline:
            directory=queue.pop()
            try:
                with os.scandir(directory) as it:
                    for item in it:
                        try:
                            if item.name in EXCLUDE or item.is_symlink():
                                if item.name in EXCLUDE:excluded_dirs+=1
                                continue
                            st=item.stat(follow_symlinks=False)
                            if st.st_dev!=source_dev:continue
                            if stat.S_ISDIR(st.st_mode):
                                queue.append(Path(item.path))
                            elif stat.S_ISREG(st.st_mode):
                                files+=1;size+=st.st_size
                                if Path(item.name).suffix.casefold() in CRITICAL_SUFFIXES:
                                    critical+=1
                                if files>=max_files:break
                        except OSError:errors+=1
            except OSError:errors+=1
        row.update({"status":"METADATA_PROBE_ONLY","file_count_in_bounded_probe":files,
                    "logical_bytes_in_bounded_probe":size,
                    "critical_type_count_in_probe":critical,
                    "excluded_folder_count":excluded_dirs,
                    "read_errors":errors,"incomplete":bool(queue or errors or files>=max_files),
                    "backup_verified":False})
        answer.append(row)
    return answer


def protect_worklist(db, *, max_examples=35, scope_roots=None):
    totals=Counter()
    bytes_count=Counter()
    categories=Counter()
    candidates=[]
    roots=defaultdict(lambda:{"count":0,"bytes":0})
    scope_sql = "" if scope_roots is None else (
        " WHERE f.root IN (" + ",".join("?" for _ in scope_roots) + ")")
    for path,root,size,cat in db.execute("""
        SELECT f.path,f.root,f.size,f.category FROM files f
        JOIN scopes s ON s.root=f.root AND s.generation=f.generation
    """ + scope_sql + " ORDER BY f.root,f.path",
        () if scope_roots is None else tuple(scope_roots)):
        priority,why=protection.classify(path,root,cat)
        if priority!="P0":continue
        ext=Path(path).suffix.casefold()
        family=next((name for name,exts in IMPORTANT_GROUPS.items() if ext in exts),
                    "typ_oder_pfad_nur_heuristisch_wichtig")
        totals[family]+=1
        bytes_count[family]+=size
        roots[root]["count"]+=1;roots[root]["bytes"]+=size
        categories[why]+=1
        # No file is eligible for automatic copying based on this guess.
        if family!="typ_oder_pfad_nur_heuristisch_wichtig":
            candidates.append({
                "path":path,"source_root":root,"size_bytes":size,
                "family":family,"evidence":"SCANNED_METADATA_PRIORITY_ONLY",
                "source_content_hash_verified_by_this_module":False,
                "backup_proven_by_this_module":False,
                "copy_approved":False,"delete_approved":False
            })
    order={"projektdatenbanken_und_shows":0,"persoenliche_dokumente":1,
           "projektquelltexte":2,"persoenliche_fotos":3}
    candidates.sort(key=lambda r:(order.get(r["family"],9),-r["size_bytes"],r["path"]))
    return {
        "total_p0_entries":sum(totals.values()),
        "p0_bytes":sum(bytes_count.values()),
        "families":{k:{"files":totals[k],"logical_bytes":bytes_count[k]} for k in
                    sorted(totals)},
        "path_reason_counts":dict(categories),
        "by_source":dict(roots),
        "priority_examples_only":candidates[:max_examples],
        "candidate_rows_not_complete":len(candidates)>max_examples,
        "prioritization_only_metadata_not_semantics":True,
    }


def build(db, *, home=Path(_WORKER["home"]), media=None, scope_roots=None):
    media=bv.verify_media() if media is None else media
    scope_sql = "" if scope_roots is None else (
        " WHERE root IN (" + ",".join("?" for _ in scope_roots) + ")")
    roots=db.execute("SELECT root,state FROM scopes" + scope_sql,
        () if scope_roots is None else tuple(scope_roots)).fetchall()
    sources_ready=("NVMe_OS" in media and
        (scope_roots is None or len(roots)==len(set(scope_roots))) and all(
        state=="COMPLETE" for root,state in roots))
    targets=[assess_target(key,media) for key in bv.MEDIA]
    priorities=protect_worklist(db,scope_roots=scope_roots)
    projects=project_inventory(home=home,
        source_dev=media["NVMe_OS"]["device"] if "NVMe_OS" in media else -1,
        max_files=30000,seconds_per_root=8)
    # Reserves are a PLANNING heuristic, never an authorization.
    raw=priorities["p0_bytes"]
    return {"created_utc":now(),"policy":POLICY,"version":"JoData v1.1",
        "scope_status":{"existing_four_scopes_complete":sources_ready,
                        "requested_metadata_roots":None if scope_roots is None else list(scope_roots),
                        "scopes":[{"root":r,"state":state} for r,state in roots],
                        "other_locations_not_in_this_report":True},
        "target_readiness":targets,
        "target_preconditions":{
            "source_and_target_on_distinct_physical_devices":True,
            "known_volume_UUID_and_mount_required":True,
            "health_and_stability_evidence_missing":True,
            "independent_restore_proof_required":True,
            "fresh_free_space_check_and_reserve_required":True,
            "explicit_exact_target_and_scope_release_required":True,
            "backup_destinations_currently_authorized":0,
            "approved_total_new_backup_bytes":0
        },
        "priority_worklist":priorities,
        "unindexed_active_project_roots":projects,
        "staged_capacity_scenarios":{
            "current_index_p0_gross_bytes":raw,
            "one_additional_copy_gross_bytes":raw,
            "two_additional_copies_gross_bytes":2*raw,
            "one_copy_with_20pct_headroom_bytes":int(raw*1.2),
            "two_copies_with_20pct_headroom_bytes":int(raw*2*1.2),
            "not_an_unprotected_unique_content_measurement":True,
            "project_roots_and_other_scopes_not_all_included":True
        },
        "execution_plan":[
            "Bestehende wirkliche Quell-/Sicherungspfade zuerst schreibgeschuetzt identifizieren und per SHA256 vergleichen",
            "Aktive Projektarbeitsverzeichnisse und nicht versionierte Inhalte gesondert priorisieren",
            "Gesundheitsdaten geeigneter physisch unabhaengiger Medien mit autorisiertem Zugriff pruefen",
            "Geraete mit ungenuegender Reserve, unbekannter Gesundheit, Rettungsrolle oder USB-Instabilitaet NICHT automatisch beschreiben",
            "Erst nach expliziter Ziel-/Umfangsfreigabe atomare neue Kopien mit O_EXCL plus Ruecklese-SHA256 und Restoreproben",
            "Originale und bisherige Kopien unangetastet lassen"
        ],
        "new_files_copied":0,"source_files_modified":0,"backups_overwritten":0,
        "new_backup_approved":False,"deletion_approved":False,
        "migration_approved":False,"format_approved":False}


def write(report, reports=REPORTS):
    reports=Path(reports)
    protection.atomic_private(reports/"backup_bereitschaft.json",
        json.dumps(report,ensure_ascii=False,indent=2))
    media_rows="".join(
        "<tr><td>"+html.escape(x["role"])+"</td><td>"+
        (f'{x.get("raw_available_bytes",0)/GIB:.1f} GiB'
         if "raw_available_bytes" in x else "–")+
        "</td><td>"+(f'{x.get("hypothetical_available_after_reserve_bytes",0)/GIB:.1f} GiB'
        if "hypothetical_available_after_reserve_bytes" in x else "–")+
        "</td><td>"+html.escape(x["reason"])+
        "</td></tr>" for x in report["target_readiness"])
    class_rows="".join(
        "<tr><td>"+html.escape(family)+"</td><td>"+str(info["files"])+
        "</td><td>"+f'{info["logical_bytes"]/MIB:.2f} MiB'+
        "</td></tr>" for family,info in report["priority_worklist"]["families"].items())
    project_rows="".join(
        "<tr><td>"+html.escape(x["project"])+"</td><td>"+
        html.escape(x["status"])+"</td><td>"+
        str(x["file_count_in_bounded_probe"])+"</td><td>"+
        ("Ja" if x["incomplete"] else "Nein")+"</td></tr>"
        for x in report["unindexed_active_project_roots"])
    items="".join(
        "<tr><td>"+html.escape(x["family"])+"</td><td>"+
        html.escape(x["path"])+"</td><td>"+
        f'{x["size_bytes"]/MIB:.2f} MiB'+"</td></tr>"
        for x in report["priority_worklist"]["priority_examples_only"])
    page=("""<!doctype html><html lang="de"><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>JoData – Sicherungsbereitschaft und Freigabesperren</title>
    <style>body{font:15px/1.55 system-ui;max-width:1200px;margin:2em auto;padding:0 1em}
    table{width:100%;border-collapse:collapse}th,td{padding:9px;text-align:left;
    word-break:break-word;border-bottom:1px solid #8886}</style>
    <h1>JoData v1.1 – Sicherungsbereitschaft</h1>
    <p><strong>Noch keine neuen Sicherungskopien freigegeben.</strong>
    Freier Speicherplatz ist keine Festplatten-Gesundheits- oder Restore-Freigabe.
    Originale und bestehende Kopien wurden nicht veraendert.</p>"""+
    "<p>Prüfstand UTC: "+html.escape(report["created_utc"])+
    " · Im aktuellen Index als P0 klassifiziert: "+
    str(report["priority_worklist"]["total_p0_entries"])+
    " Dateien, nicht dedupliziert "+
    f'{report["priority_worklist"]["p0_bytes"]/MIB:.1f} MiB'+
    ".</p><h2>Vorhandene Medien – nur lesend geprüft</h2>"+
    "<table><tr><th>Rolle</th><th>Roh frei</th><th>Abzüglich Planreserve</th>"+
    "<th>Warum nicht frei zum Beschreiben?</th></tr>"+media_rows+"</table>"+
    "<h2>Aktuelle P0-Prüfklassen (KEIN automatischer Kopierauftrag)</h2>"+
    "<table><tr><th>Typ</th><th>Dateien</th><th>Logische Größe</th></tr>"+
    class_rows+"</table><h2>Aktive Projektverzeichnisse außerhalb der bestehenden vier Scopes</h2>"+
    "<p>Nur begrenzte Metadatenprüfung, ohne .git/venv/build-Verzeichnisse. "+
    "Eine fehlende Projekt-Backupfreigabe wird nicht mit einem Git-Status gleichgesetzt.</p>"+
    "<table><tr><th>Projekt</th><th>Status</th><th>Gefundene Dateien</th>"+
    "<th>Prüfung unvollständig?</th></tr>"+project_rows+"</table>"+
    "<h2>Beispiele für die erste manuelle Schutzprüfung</h2>"+
    "<table><tr><th>Klasse</th><th>Lokaler Pfad</th><th>Größe</th></tr>"+
    items+"</table>"+
    "<p>Hypothetische Bruttokapazität für zwei zusätzliche P0-Kopien "+
    "mit 20 % Reserve: "+
    f'{report["staged_capacity_scenarios"]["two_copies_with_20pct_headroom_bytes"]/MIB:.1f} MiB'+
    ". Nicht mit bereits gesicherten Inhalten verrechnet, ohne noch unindexierte "+
    "Projektverzeichnisse.</p><p><a href='zentrale.html'>Zur Datenzentrale</a></p>"+
    "</html>")
    protection.atomic_private(reports/"backup_bereitschaft.html",page)


def main():
    from autopilot import DEFAULT_ROOTS
    from argparse import ArgumentParser
    p=ArgumentParser(description=__doc__)
    p.parse_args()
    with sqlite3.connect("file:"+str(REPORTS/"autopilot.sqlite3")+"?mode=ro",
                         uri=True) as db:
        # The four-scope report must not silently expand with the media catalog.
        data=build(db,scope_roots=DEFAULT_ROOTS)
    write(data)
    print(json.dumps({
       "state":"OK","p0_files":data["priority_worklist"]["total_p0_entries"],
       "p0_bytes":data["priority_worklist"]["p0_bytes"],
       "projects_checked":len(data["unindexed_active_project_roots"]),
       "approved_new_backup_targets":data["target_preconditions"]["backup_destinations_currently_authorized"],
       "new_files_copied":0,"deletion_approved":False
    },ensure_ascii=False))


if __name__=="__main__":
    main()
