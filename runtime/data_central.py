#!/usr/bin/env python3
"""JoData v1.0 – eine zentrale, vorsichtige Schutz- und Speicherübersicht.

Alle Originale und existierenden Sicherungsmedien bleiben unangetastet.
Die Seite unterscheidet streng: vollständige Metadateninventur,
historische Kopierberichte, aktuelle geprüfte Einzeldateien und nicht
nachgewiesene aktuelle Backups. Kein Vorgang erteilt Löschfreigaben.
"""
from bisect import insort
from collections import Counter,defaultdict
from contextlib import contextmanager
from datetime import datetime,timezone,timedelta
from pathlib import Path
import csv
import html
import json
import os
import sqlite3
import stat

import backup_verify as bv
import protection
import jodata_export

BASE=Path(__file__).resolve().parent
REPORTS=BASE/"berichte"
POLICY="READ_ONLY_UNIFIED_EVIDENCE_NO_COPY_NO_MOVE_NO_DELETE"
GIB=1024**3
FRESH_DAYS=7
MEDIA_NAMES={
    "NVMe_OS":"NVMe (aktive Daten)",
    "WD30_RO":"WD30EZRX (nur lesend)",
    "Toshiba_SATA":"Toshiba SATA",
    "WD20EARX_USB":"WD20EARX USB (nicht qualifiziert)",
    "SanDisk_RO":"SanDisk (nur lesend)",
    "WD1003":"WD1003 – Rettungskopien",
    "SEAGATE_RETTUNG":"Seagate-Rettungsplatte",
}
STATUS_FRESH="FRISCH_GEPRUEFTE_NVME_UND_ZWEI_BESTANDSKOPIEN"
STATUS_OLD="NUR_HISTORISCHER_DREIFACHBELEG"
STATUS_WD30="WD30_MANIFEST_OHNE_INHALTSTREFFER"
STATUS_UNKNOWN="KEIN_AKTUELLER_UNABHAENGIGER_BACKUPBELEG_IM_JODATA_KATALOG"


def now():
    return datetime.now(timezone.utc).isoformat()


def private_json(name, *, reports=REPORTS):
    try:
        data=json.loads((Path(reports)/name).read_text(encoding="utf-8"))
        return data if isinstance(data,dict) else {}
    except (OSError,ValueError,TypeError):
        return {}


def recent(iso,days=FRESH_DAYS):
    try:
        date=datetime.fromisoformat(iso)
        if date.tzinfo is None:return False
        delta=datetime.now(timezone.utc)-date
        return timedelta(0)<=delta<timedelta(days=days)
    except (ValueError,TypeError):
        return False


from jodata_core.site_config import local as _site_config
_SITE = _site_config()
_WORKER = _SITE["worker"]

def valid_fresh_triple(data,media):
    """Auch ein frischer SHA-Beleg wird nach einem Medien- oder Dateitausch ungültig.

    Zur Anzeige werden keine Bytes erneut gelesen; nur lstat-Fingerprints.
    Der angezeigte Inhalt ist die belegte SHA-Prüfung zum Prüfzeitpunkt,
    ausdrücklich keine fortwährende Integritätszusage.
    """
    verified={}
    if data.get("policy") != "BOUND_HISTORICAL_NVME_THREE_MEDIA_HASH_RECHECK_NO_RELEASE":
        return verified
    for row in data.get("results",[])[:10]:
        if not isinstance(row,dict) or row.get("status")!="CURRENT_THREE_MEDIA_FULL_SHA256_MATCH":
            continue
        if not recent(row.get("verified_utc")):
            continue
        fp=row.get("copy_fingerprints",{})
        role_uuids=row.get("media_uuids",{})
        keys=("NVMe_OS","SanDisk_RO","WD1003")
        if any(k not in media or
               role_uuids.get(k)!=media[k].get("uuid") or
               k not in fp for k in keys):
            continue
        source=row.get("source")
        if not isinstance(source,str) or not bv.within(
                source,_WORKER["private_origin"]):
            continue
        # Die Sicherungspfade werden nur aus dem historischen *lokalen*
        # eindeutig gebundenen Dreifachbericht übernommen.
        try:
            good=all(isinstance(fp[k],dict) and
                     all(isinstance(fp[k].get(key),int) for key in
                         ("device","inode","size","mtime_ns","ctime_ns"))
                     for k in keys)
        except (AttributeError,TypeError):
            good=False
        if not good:continue
        verified[source]=row
    return verified


def fresh_proofs_with_live_metadata(*, reports=REPORTS, media=None):
    """Gleichzeitig Quell- und Zielpath-/Medien-Fingerprints prüfen."""
    media=bv.verify_media() if media is None else media
    roles=("NVMe_OS","SanDisk_RO","WD1003")
    if (any(k not in media for k in roles)
            or len({media[k]["device"] for k in roles})!=3
            or not media["SanDisk_RO"].get("read_only")):
        return {},{}
    raw=valid_fresh_triple(private_json("triple_live_belege.json",reports=reports),media)
    historical=private_json("triple_copy_proofs.json",reports=reports)
    historical_paths={}
    if historical.get("status")=="READ_ONLY_VERIFIED_SAMPLES_NOT_A_DELETION_APPROVAL":
        for row in historical.get("files",[])[:50]:
            if (isinstance(row,dict) and row.get("all_three_identical") is True
                    and row.get("safe_to_delete") is False):
                source=row.get("NVMe")
                if isinstance(source,str):
                    historical_paths[source]=row
    verified={}
    for src,row in raw.items():
        past=historical_paths.get(src)
        digests=past.get("sha256") if isinstance(past,dict) else None
        if (not past or past.get("bytes")!=row.get("size_bytes")
                or not isinstance(digests,list) or len(digests)!=3
                or len(set(digests))!=1 or row.get("sha256")!=digests[0]):
            continue
        paths={"NVMe_OS":past.get("NVMe"),"SanDisk_RO":past.get("SanDisk"),
               "WD1003":past.get("WD1003")}
        old=row.get("copy_fingerprints",{})
        complete=True
        for key,path in paths.items():
            if (not isinstance(path,str) or key not in media or
                    not bv.within(path,media[key]["root"]) or
                    not bv.no_link_dir(str(Path(path).parent))):
                complete=False;break
            try:
                st=os.lstat(path)
            except OSError:
                complete=False;break
            if not stat.S_ISREG(st.st_mode) or st.st_dev!=media[key]["device"]:
                complete=False;break
            keys=("device","inode","size","mtime_ns","ctime_ns")
            live=(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
            historic=tuple(old.get(key,{}).get(k) for k in keys)
            if live!=historic:
                complete=False;break
        if complete:
            verified[src]={"verified_utc":row["verified_utc"],
                           "size_bytes":row["size_bytes"],
                           "evidence":"FULL_SHA256_NVME_SANDISK_WD1003",
                           "restore_tested":False}
    return verified,historical_paths


def volume_snapshot(media=None):
    media=bv.verify_media() if media is None else media
    output=[]
    for key,name in MEDIA_NAMES.items():
        m=media.get(key)
        row={"role":key,"name":name,"mount_known_and_identified":bool(m),
             "qualified_new_backup_target":False,
             "authorized_new_backup_bytes":0,
             "protected_existing_data":True}
        if m:
            try:
                fs=os.statvfs(m["root"])
                row.update({"uuid":m["uuid"],"read_only":m["read_only"],
                            "raw_available_bytes":fs.f_bavail*fs.f_frsize,
                            "raw_total_bytes":fs.f_blocks*fs.f_frsize})
            except OSError:
                row["mount_known_and_identified"]=False
        output.append(row)
    return output


def build(db, *, reports=REPORTS, media=None, row_sink=None):
    media=bv.verify_media() if media is None else media
    verified,historical_paths=fresh_proofs_with_live_metadata(reports=reports,media=media)
    wd30_hist=private_json("joData_manifeste_ohne_neue_hardware_2026-11-14.json",reports=reports)
    triple_hist=private_json("triple_copy_proofs.json",reports=reports)
    restored=private_json("originale_schutzprüfung.json",reports=reports)
    nvme_report=private_json("nvme_schutzabgleich.json",reports=reports)
    readiness=private_json("backup_bereitschaft.json",reports=reports)
    if readiness.get("policy")!="READ_ONLY_BACKUP_READINESS_NO_WRITES_NO_TARGET_AUTHORIZATION":
        readiness={}
    cache_cleanup=private_json("cache_bereinigung_2026-11-16.json",reports=reports)
    if cache_cleanup.get("policy")!="ONE_TIME_EXPLICIT_APPROVAL_OLD_REBUILDABLE_CACHE_ONLY" or not cache_cleanup.get("executed"):
        cache_cleanup={}
    optimizer=private_json("aufraeum_analyse.json",reports=reports)
    if optimizer.get("policy")!="READ_ONLY_DUPLICATE_CONTENT_PROOF_NO_DELETE_OR_MOVE":
        optimizer={}
    new_restores=private_json("bestands_restore.json",reports=reports)
    if new_restores.get("policy")!="THREE_MEDIA_VERIFIED_BEFORE_ANONYMOUS_RESTORE_NO_RELEASE":
        new_restores={}
    scopes=[]
    live_scopes=set()
    for root,generation,state in db.execute(
            """SELECT root,generation,
                CASE WHEN errors>0 AND state='COMPLETE' THEN 'PARTIAL' ELSE state END
                FROM scopes ORDER BY root"""):
        n,total=db.execute("""SELECT COUNT(*),COALESCE(SUM(size),0)
            FROM files WHERE root=? AND generation=?""",(root,generation)).fetchone()
        scopes.append({"root":root,"generation":generation,
                       "state":state,"files":n,"logical_bytes":total})
        if state=="COMPLETE":live_scopes.add(root)
    checks={}
    try:
        for row in db.execute("SELECT path,status FROM nvme_copy_checks"):
            checks[row[0]]=row[1]
    except sqlite3.Error:
        pass
    pri=Counter()
    pri_bytes=Counter()
    stats=Counter()
    stats_bytes=Counter()
    per_scope=defaultdict(lambda:{"files":0,"bytes":0,"high_priority_bytes":0})
    review=[]
    file_rows=[] if row_sink is None else None
    export_row=file_rows.append if file_rows is not None else row_sink
    live_count=0
    historic_count=0
    for path,root,generation,size,category in db.execute("""
        SELECT f.path,f.root,f.generation,f.size,f.category
        FROM files f JOIN scopes s ON s.root=f.root AND f.generation=s.generation
        ORDER BY f.root,f.path"""):
        p,reason=protection.classify(path,root,category)
        pri[p]+=1;pri_bytes[p]+=size
        per_scope[root]["files"]+=1
        per_scope[root]["bytes"]+=size
        if p in ("P0","P1"):
            per_scope[root]["high_priority_bytes"]+=size
        if path in verified and root in live_scopes:
            status=STATUS_FRESH;live_count+=1
        elif path in historical_paths:
            status=STATUS_OLD;historic_count+=1
        elif path in checks and checks[path]=="SOURCE_HASH_NOT_FOUND_IN_SELECTED_HISTORICAL_MANIFESTS":
            status=STATUS_WD30
        else:
            status=STATUS_UNKNOWN
        stats[status]+=1;stats_bytes[status]+=size
        export_row((path,root,p,reason,size,status))
        if p in ("P0","P1") and status!=STATUS_FRESH:
            rank=(p,-size,path)
            if len(review)<45 or rank<review[-1][0]:
                insort(review,(rank,{"path":path,"priority":p,"bytes":size,
                                    "reason":reason,"status":status}))
                if len(review)>45:
                    review.pop()
    volumes=volume_snapshot(media)
    high_bytes=pri_bytes["P0"]+pri_bytes["P1"]
    historical_summary=wd30_hist.get("summary",{}) if wd30_hist.get(
        "state")=="TWO_INDEPENDENT_MANIFEST_PACKAGES_HASH_VERIFIED" else {}
    safe_old_count=sum(int(v.get("temp_restore_passed",0)) for v in (restored,)
                       if v.get("policy")=="SOURCE_AND_TWO_COPIES_READ_ONLY_TEMP_RESTORE_NO_GLOBAL_APPROVAL")
    return {"created_utc":now(),"policy":POLICY,"project_version":"JoData v1.0",
        "inventory":{"scopes":scopes,"files":sum(pri.values()),
                     "logical_bytes":sum(pri_bytes.values()),
                     "all_known_scopes_complete":all(x["state"]=="COMPLETE" for x in scopes),
                     "not_a_whole_machine_scan":True},
        "priority":{"file_counts":dict(pri),"logical_bytes":dict(pri_bytes),
                    "scopes":dict(per_scope)},
        "evidence":{"current_source_and_2_copy_sha256_confirmed":live_count,
                    "historic_3_copy_source_paths_not_fresh":historic_count,
                    "status_counts":dict(stats),
                    "status_logical_bytes":dict(stats_bytes),
                    "source_checks_old_WD30_manifest_without_match":
                        stats.get(STATUS_WD30,0),
                    "historical_WD30_manifest_entries_not_current_verification":
                        historical_summary.get("files",0),
                    "historical_WD30_unique_hash_objects_not_current":
                        historical_summary.get("unique_sha256_content_objects",0),
                    "historical_nvme_3_copy_hashed_samples_not_current":
                        triple_hist.get("equal_samples_count",0),
                    "old_WD30_temporary_restore_samples_last_report":
                        safe_old_count,
                    "current_restore_of_NVMe_3_copies_confirmed":0,
                    "these_evidence_sources_not_exhaustive":True},
        "capacity":{"volumes":volumes,
                    "high_priority_logical_bytes_unadjusted":high_bytes,
                    "one_additional_copy_scenario_bytes":high_bytes,
                    "two_independent_additional_copies_scenario_bytes":2*high_bytes,
                    "scenario_assumes_no_existing_backups_or_deduplication":True,
                    "confirmed_authorized_safe_new_backup_bytes":0,
                    "new_backup_plan_approved":False,
                    "reason_no_new_backup_target":
                        "Keine Schreibziele/Reserven als sichere neue Backup-Datenträger freigegeben"},
        "realized_cache_cleanup":{"executed":bool(cache_cleanup),
            "created_utc":cache_cleanup.get("created_utc"),
            "files_removed":int(cache_cleanup.get("total_removed_file_count",0)),
            "measured_new_free_bytes":int(cache_cleanup.get("actually_newly_available_bytes",0)),
            "one_time_only_not_automated":True},
        "cleanup_audit":{"available":bool(optimizer),
            "created_utc":optimizer.get("created_utc"),
            "proven_same_fs_hash_groups":int(optimizer.get("analysis",{}).get(
                "groups_verified_exact_content_same_filesystem",0)),
            "technical_max_savings_bytes_not_delete_approved":int(optimizer.get(
                "analysis",{}).get("same_filesystem_technical_max_savings_bytes",0)),
            "approved_to_delete_bytes":0,
            "analysis_is_partial":not bool(optimizer.get("analysis",{}).get("scan_complete",False))},
        "backup_readiness":{"available":bool(readiness),
            "last_checked_utc":readiness.get("created_utc"),
            "qualified_new_backup_targets":int(readiness.get("target_preconditions",{}).get(
                "backup_destinations_currently_authorized",0)),
            "unindexed_project_roots_checked":len(readiness.get(
                "unindexed_active_project_roots",[])),
            "summary_only_not_write_approval":True},
        "existing_copy_restore_pilot":{"available":bool(new_restores),
            "created_utc":new_restores.get("created_utc"),
            "file_pairs_successful_in_last_report":int(new_restores.get("counts",{}).get(
                "BOTH_EXISTING_COPIES_TEMP_RESTORED_AND_REHASHED",0)),
            "temporary_only_no_global_backup_approval":True},
        "top_review_examples_only":True,"top_review":[record for _,record in review],
        **({"file_level_rows":file_rows} if file_rows is not None else {}),
        "actions":[
            "Bestehende Kopien auf WD1003/SanDisk sowie andere exakte Quellpfade durch begrenzte SHA256-Stichproben belegen",
            "Speicherbedarf nach tatsächlich nachgewiesenem Schutzstatus und Inhaltsdubletten neu berechnen",
            "Vor jedem neuen Backup freies Volumen, Rolle, Stabilität und unabhängiges Wiederherstellungsziel ausdrücklich prüfen",
            "Keine automatische Verschiebung, Formatierung oder Löschung"
        ],
        "no_auto_copy":True,"global_backup_approved":False,
        "global_move_approved":False,"global_delete_approved":False,
        "global_format_approved":False,
        "cautions":[
           "Kein Nachweis im JoData-Katalog ist nicht gleichbedeutend mit nicht vorhandener Sicherung",
           "Echte Live-SHA256-Nachweise gelten nur für konkret gelistete Dateien und Zeitpunkte",
           "Für SanDisk-Bestandsbelege ist ein bestätigter Lesemount erforderlich. WD20EARX bleibt wegen USB-Resets als alleiniges Backup ungeeignet.",
           "Rettungsplatten werden nicht als zusätzliche Schreibziele benutzt",
           "Historische Manifest-Zählungen sind kein aktueller per-Datei-Live-Nachweis",
           "Größen und P0/P1-Klassen sind konservative Planungswerte, nicht eindeutige ungesicherte Unikate"
        ]}


@contextmanager
def atomic_csv(target):
    target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    os.chmod(target.parent,0o700)
    with jodata_export.export_lock(target.parent) as parent:
        # An incomplete stream has no directory entry, even after SIGKILL.
        fd = os.open(".",os.O_TMPFILE|os.O_RDWR|os.O_CLOEXEC,0o600,dir_fd=parent)
        with os.fdopen(fd,"w",encoding="utf-8",newline="") as stream:
            writer=csv.writer(stream)
            writer.writerow(jodata_export.HEADER.decode().split(","))
            yield writer
            stream.flush()
            os.fsync(stream.fileno())
            jodata_export.publish(stream,parent,target.name)


def write(result,reports=REPORTS):
    reports=Path(reports)
    with atomic_csv(reports/"schutzstatus_dateien.csv") as writer:
        writer.writerows(result["file_level_rows"])
    write_summary(result,reports)


def write_summary(result,reports):
    reports=Path(reports)
    # JSON excludes the large private per-file index, which has its own CSV.
    out={k:v for k,v in result.items() if k!="file_level_rows"}
    protection.atomic_private(reports/"zentrale_status.json",
        json.dumps(out,ensure_ascii=False,indent=2))
    volume_rows="".join("<tr><td>"+html.escape(v["name"])+
        "</td><td>"+("Erkannt" if v["mount_known_and_identified"] else "Offline / nicht verifiziert")+
        "</td><td>"+(f'{v.get("raw_available_bytes",0)/GIB:.1f} GiB' if v.get("mount_known_and_identified") else "–")+
        "</td><td>"+("Nur lesen" if v.get("read_only") else "Nicht als Backup freigegeben")+
        "</td></tr>" for v in result["capacity"]["volumes"])
    files="".join("<tr><td>"+html.escape(v["priority"])+
        "</td><td>"+html.escape(v["path"])+
        "</td><td>"+f'{v["bytes"]/1024**2:.2f} MiB'+
        "</td><td>"+html.escape(v["status"])+
        "</td></tr>" for v in result["top_review"])
    summaries="".join("<tr><td>"+html.escape(k)+
        "</td><td>"+str(v)+"</td></tr>"
        for k,v in sorted(result["evidence"]["status_counts"].items()))
    groups="".join("<tr><td>"+html.escape(k)+
        "</td><td>"+str(v)+"</td><td>"+
        f'{result["priority"]["logical_bytes"].get(k,0)/GIB:.2f} GiB'+
        "</td></tr>" for k,v in sorted(result["priority"]["file_counts"].items()))
    state=result["inventory"]
    e=result["evidence"]
    cap=result["capacity"]
    readiness=result.get("backup_readiness",{})
    restore=result.get("existing_copy_restore_pilot",{})
    cleanup=result.get("cleanup_audit",{})
    cache_cleanup=result.get("realized_cache_cleanup",{})
    links=[("#schutz", "Schutzstatus"), ("#speicher", "Datenträger"),
           ("#pruefberichte", "Prüfberichte")]
    operations=reports/"Betriebszentrale_2026-11-27.html"
    if operations.is_file() and not operations.is_symlink():
        links.insert(0,(operations.name,"Speicher, Rettung und Migration"))
    queue_page=reports/"dauerbetrieb.html"
    if queue_page.is_file() and not queue_page.is_symlink():
        links.insert(0,(queue_page.name,"Dauerbetrieb und Aufgaben"))
    search_page=reports/"katalogsuche.html"
    if search_page.is_file() and not search_page.is_symlink():
        links.insert(0,(search_page.name,"Katalogsuche"))
    pilots=sorted(p for p in reports.glob("Analysepilot_*.json") if p.is_file() and not p.is_symlink())
    if pilots:
        links.append((pilots[-1].name,"Inhalts- und Duplikatpilot"))
    nav="<nav aria-label='JoData-Bereiche'>"+"".join(
        f'<a href="{html.escape(href,quote=True)}">{html.escape(label)}</a>' for href,label in links
    )+"</nav>"
    page=("""<!doctype html><html lang="de"><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>JoData v1.0 – Datenzentrale und Schutzstatus</title>
    <style>
    :root{font-family:system-ui,Arial,sans-serif;color-scheme:light dark}
    body{max-width:1240px;margin:auto;padding:24px;line-height:1.55}
    .metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px}
    .item{padding:16px;border:1px solid #8885;border-radius:10px}
    .item b{display:block;font-size:25px}
    .muted{opacity:.72;font-size:13px}
    .warn{font-weight:600}
    table{width:100%;border-collapse:collapse;margin:12px 0}
    td,th{border-bottom:1px solid #8886;text-align:left;padding:9px;word-break:break-word}
    .scroll{overflow-x:auto}
    a{color:inherit;text-decoration:underline}
    nav{display:flex;flex-wrap:wrap;gap:.6rem;margin:1rem 0 1.4rem}
    nav a{padding:.4rem .7rem;border:1px solid #8888;border-radius:.45rem}
    </style>
    <h1>JoData v1.0 – Datenzentrale</h1>
    <p><strong>Nur Nachweise und Planungen. Keine automatischen Kopien,
    Löschungen, Formatierungen oder Dateiumzüge.</strong></p>
    """)
    page+=(nav+"<p class='muted'>Stand: "+html.escape(result["created_utc"])+
        " · Momentaufnahme der konfigurierten Scanbereiche</p>"+
        "<div class='metrics'>"+
        f'<div class="item"><b>{state["files"]:,}</b><span>Erfasste Dateien</span></div>'+
        f'<div class="item"><b>{sum(x["state"]=="COMPLETE" for x in state["scopes"])}/{len(state["scopes"])}</b><span>Abgeschlossene Bereiche</span></div>'+
        f'<div class="item"><b>{e["current_source_and_2_copy_sha256_confirmed"]}</b><span>Frisch bestätigte NVMe-Dateien mit zwei Kopien</span></div>'+
        f'<div class="item"><b>{e["source_checks_old_WD30_manifest_without_match"]:,}</b><span>Alte WD30-Manifeste: kein Quellinhalt-Treffer</span></div>'+
        "</div><h2 id='schutz'>Schutzstatus der erfassten Pfade</h2>"+
        "<p>Eine Datei ohne aktuellen unabhängigen Nachweis ist <strong>nicht automatisch ungesichert</strong>."+
        " Bestehende Kopien können außerhalb dieser ausdrücklich geprüften Quellen liegen.</p>"+
        "<div class='scroll'><table><tr><th>Status</th><th>Dateien</th></tr>"+summaries+"</table></div>"+
        "<h2>Wertigkeit und Planungsvolumen</h2>"+
        "<p>P0/P1 sind nur typ- und pfadbasierte Prüfkategorien, keine Aussage über den realen Wert.</p>"+
        "<div class='scroll'><table><tr><th>Priorität</th><th>Dateien</th><th>Logische Größe</th></tr>"+groups+"</table></div>"+
        "<p>Nicht dedupliziertes P0/P1-Bruttovolumen im aktuellen Katalog: "+
        f'{cap["high_priority_logical_bytes_unadjusted"]/GIB:.1f} GiB'+
        ". Wenn dafür hypothetisch noch <em>keine</em> Kopien existierten, wären "+
        f'{cap["two_independent_additional_copies_scenario_bytes"]/GIB:.1f} GiB'+
        " logische Zielkapazität für zwei zusätzliche Kopien nötig. Das ist "+
        "<strong>keine tatsächliche Bedarfsmessung</strong>: bestehende Kopien,"+
        " Inhaltsdubletten und Medienreserven sind noch abzuziehen.</p>"+
        "<h2 id='speicher'>Vorhandene Datenträger</h2>"+
        "<p class='warn'>Aktuell freigegebene neue Sicherungskapazität: 0 GiB."+
        " Roh freier Platz ist nicht automatisch eine geeignete Sicherung.</p>"+
        "<div class='scroll'><table><tr><th>Medium</th><th>Identität</th>"+
        "<th>Roh frei</th><th>Rolle</th></tr>"+volume_rows+"</table></div>"+
        "<h2>Historische und aktuelle Prüfungen unterscheiden</h2>"+
        "<p>Historische WD30-Manifestdateieinträge: "+
        str(e["historical_WD30_manifest_entries_not_current_verification"])+
        "; unterschiedliche historische Inhalts-Hashes: "+
        str(e["historical_WD30_unique_hash_objects_not_current"])+
        "; ältere NVMe-Dreifachbelege: "+
        str(e["historical_nvme_3_copy_hashed_samples_not_current"])+
        "; temporäre Einzeldatei-Restoreproben im WD30-Archiv (letzter Bericht): "+
        str(e["old_WD30_temporary_restore_samples_last_report"])+
        ". Keiner dieser Gesamtwerte wird zu den aktuellen NVMe-Sicherungsnachweisen addiert.</p>"+
        "<h2>Erste reale Cachebereinigung abgeschlossen</h2>"+
        "<p>Einmalig entfernte ältere, neuerzeugbare Cache-Dateien: "+
        str(cache_cleanup.get("files_removed",0))+"; danach zusätzlich frei auf der NVMe: "+
        f'{cache_cleanup.get("measured_new_free_bytes",0)/1048576:.1f} MiB'+
        ". <a href='cache_bereinigung_2026-11-16.html'>Prüfbericht zur Bereinigung</a>. "
        "Codex-, Puppeteer- und Chrome-Cache blieben geschützt; keine automatische Wiederholung.</p>"+
        "<h2>Speicherplatz endlich gezielt zurückgewinnen</h2>"+
        "<p>Letzte Duplikatprüfung: "+
        str(cleanup.get("proven_same_fs_hash_groups",0))+" SHA256-identische "+
        "Gruppen auf demselben Dateisystem; mögliche technische Blockeinsparung " +
        f'{cleanup.get("technical_max_savings_bytes_not_delete_approved",0)/GIB:.2f} GiB'+
        ". Aktuell sicher zur automatischen Löschung freigegeben: <strong>0 GiB</strong>. "+
        "<a href='aufraeum_analyse.html'>20 Platzfresser und bestätigte Dubletten ansehen</a>. "+
        "Größen-, Pfad- und Hashbelege ersetzen keine Freigabe zur Löschung.</p>"+
        "<h2>Aktuelle Sicherungsbereitschaft und Wiederherstellung</h2>"+
        "<p>Vorhandene Medien für neue Sicherungskopien freigegeben: "+
        str(readiness.get("qualified_new_backup_targets",0))+
        ". Aktive Projektordner außerhalb der vier regulären Scopes gesichtet: "+
        str(readiness.get("unindexed_project_roots_checked",0))+
        ". Letzter begrenzter Restore-Prüfstand: "+
        str(restore.get("file_pairs_successful_in_last_report",0))+
        " Dateien jeweils aus zwei Bestandskopien testweise wiederhergestellt. "+
        "Die Berichte sind zeitgebunden und keine pauschale Backup-Freigabe.</p>"+
        "<p><a href='backup_bereitschaft.html'>Speicher-/Sicherungsplan und Projektlücken</a>"+
        " · <a href='bestands_restore.html'>Temporäre Restore-Prüfungen</a></p>"+
        "<h2>Priorisierte Beispiele zur weiteren Prüfung</h2>"+
        "<p>Auswahl, keine vollständige Prüfliste. Keine Ausführungsvorschläge zum Löschen.</p>"+
        "<div class='scroll'><table><tr><th>Prio</th><th>Dateipfad</th>"+
        "<th>Größe</th><th>Schutzstatus</th></tr>"+files+"</table></div>"+
        "<h2 id='pruefberichte'>Prüfberichte und Dateien</h2>"+
        "<p><a href='schutzstatus_dateien.csv'>Dateigenauer Schutzstatus (CSV, privat)</a>"+
        " · <a href='triple_live_belege.html'>NVMe-Dreifachbelege</a>"+
        " · <a href='nvme_schutzabgleich.html'>NVMe gegen WD30-Manifeste</a>"+
        " · <a href='originale_schutzprüfung.html'>WD30-Archiv-Restoreproben</a>"+
        " · <a href='schutzprioritaeten.html'>Schutzprioritäten</a>"+
        " · <a href='autopilot.html'>AutoPilot-Details</a></p>"+
        "<p class='muted'>WD20EARX-SMART nicht abgefragt, Schutzgeräte nicht beschrieben."+
        " Keine qualifizierte Backup- oder Löschfreigabe erteilt.</p>")
    protection.atomic_private(reports/"zentrale.html",page+"</html>")


def refresh(db, *, reports=REPORTS, media=None):
    reports=Path(reports)
    with atomic_csv(reports/"schutzstatus_dateien.csv") as writer:
        report=build(db,reports=reports,media=media,row_sink=writer.writerow)
    write_summary(report,reports)
    return {"created_utc":report["created_utc"],
        "file_count":report["inventory"]["files"],
        "fresh_nvme_two_copy_files":report["evidence"][
            "current_source_and_2_copy_sha256_confirmed"],
        "backups_not_globally_approved":True}


def refresh_overview(db, *, reports=REPORTS, media=None):
    """Update catalog facts without rebuilding file-level classifications or CSV."""
    reports = Path(reports)
    previous = private_json("zentrale_live.json", reports=reports)
    cached = {row["root"]: row for row in previous.get("inventory", {}).get("scopes", [])}
    scopes = []
    reused = 0
    try:
        with db:
            db.execute("BEGIN")
            for root, generation, state, finished, device, errors in db.execute(
                    "SELECT root,generation,state,finished,device,errors FROM scopes ORDER BY root"):
                key = [generation, state, finished, device, errors]
                old = cached.get(root)
                if (finished and state in {"COMPLETE", "PARTIAL"} and old and old.get("key")==key
                        and isinstance(old.get("files"),int) and isinstance(old.get("logical_bytes"),int)):
                    count, size = old["files"], old["logical_bytes"]
                    reused += 1
                else:
                    count, size = db.execute(
                        "SELECT count(*),COALESCE(sum(size),0) FROM files WHERE root=? AND generation=?",
                        (root,generation)).fetchone()
                scopes.append({"root":root,"generation":generation,"state":state,
                               "files":count,"logical_bytes":size,"key":key})
        detailed = private_json("zentrale_status.json", reports=reports)
        observed = now()
        out = {"created_utc":observed,"policy":POLICY,
               "inventory":{"files":sum(row["files"] for row in scopes),
                            "logical_bytes":sum(row["logical_bytes"] for row in scopes),
                            "scopes":scopes,
                            "all_known_scopes_complete":bool(scopes) and all(row["state"]=="COMPLETE" for row in scopes),
                            "not_a_whole_machine_scan":True},
               "capacity":{"volumes":volume_snapshot(media),"confirmed_authorized_safe_new_backup_bytes":0},
               "detail_snapshot_utc":detailed.get("created_utc"),
               "closed_scopes_reused":reused}
        protection.atomic_private(reports/"zentrale_live.json",json.dumps(out,ensure_ascii=False,indent=2))
    except (OSError, sqlite3.Error) as error:
        overview_error(reports, type(error).__name__)
        raise
    return {"created_utc":observed,"file_count":out["inventory"]["files"],"closed_scopes_reused":reused}


def overview_error(reports, kind):
    protection.atomic_private(Path(reports)/"zentrale_live_fehler.json",json.dumps(
        {"utc":now(),"error":kind},ensure_ascii=False))


if __name__=="__main__":
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=["refresh","overview"],nargs="?",default="refresh")
    args=p.parse_args()
    from pathlib import Path
    dbpath=REPORTS/"autopilot.sqlite3"
    with sqlite3.connect("file:"+str(dbpath)+"?mode=ro",uri=True) as db:
        result=refresh_overview(db) if args.action=="overview" else refresh(db)
    print(json.dumps(result,ensure_ascii=False))
