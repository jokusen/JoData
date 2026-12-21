#!/usr/bin/env python3
"""JoData: sichere Prioritätenliste für ungeklärte Schutz-/Backupnachweise.

Nutzt ausschließlich den lokalen Metadatenindex und vorhandene historische
Prüfberichte; liest keine Originalinhalte, prüft keine USB-SMART-Werte,
kopiert/verschiebt/löscht keinerlei Nutzdaten.
"""
from collections import Counter, defaultdict
from datetime import datetime, timezone
import html
import json
import os
from pathlib import Path
import stat

import enrich

BASE = Path(__file__).resolve().parent
REPORTS = BASE / "berichte"
PREVIOUS_AUDIT = "joData_manifeste_ohne_neue_hardware_2026-11-14.json"
POLICY = "REVIEW_ONLY_NO_DELETE_NO_MOVE_NO_COPY_NO_BACKUP_APPROVAL"
MAX_EXAMPLES = 35

CRITICAL_SUFFIXES = {
    ".qxw", ".qxf", ".db", ".sqlite", ".sqlite3", ".kdbx", ".key",
    ".pem", ".stp", ".step", ".fcstd", ".blend", ".blend1", ".scad",
    ".ino", ".gcode", ".3mf", ".py", ".yml", ".yaml", ".sql", ".bak"
}
DOCUMENT_SUFFIXES = {
    ".pdf", ".doc", ".docx", ".odt", ".xlsx", ".xls", ".ods", ".pptx",
    ".csv", ".txt", ".md", ".rtf", ".eml", ".msg", ".xml"
}
PICTURE_SUFFIXES = {
    ".jpg", ".jpeg", ".png", ".gif", ".heic", ".heif", ".tif", ".tiff",
    ".dng", ".cr2", ".cr3", ".nef", ".arw", ".raf", ".rw2", ".webp"
}
VIDEO_SUFFIXES = {".mp4", ".mov", ".mkv", ".avi", ".webm", ".mts", ".m2ts"}
AUDIO_SUFFIXES = {".flac", ".mp3", ".wav", ".aiff", ".m4a", ".ogg"}
ARCHIVE_SUFFIXES = {".zip", ".7z", ".rar", ".tar", ".gz", ".tgz"}
PROJECT_WORDS = (
    "jostage", "jolight", "johome", "jocontrol", "joenergy",
    "jodata", "visionlab", "jocam", "calcam", "qlc", "mixxx"
)
PERSONAL_WORDS = (
    "vertrag", "rechnung", "bescheid", "finanz", "steuer",
    "versicherung", "perso", "ausweis", "wichtig", "urkunde", "bank"
)
TRANSIENT_WORDS = ("cache", "thumbnail", "tmp", "temp", "node_modules", ".git")
PRIORITY = {"P0":0, "P1":1, "P2":2, "P3":3}


def now():
    return datetime.now(timezone.utc).isoformat()


def atomic_private(target, data):
    target = Path(target)
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(target.parent, 0o700)
    temp = target.with_name(target.name+".tmp")
    with temp.open("w",encoding="utf-8") as fh:
        os.fchmod(fh.fileno(),0o600)
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(temp,target)


def local_scope_state(root, expected_device):
    """Einzelner lstat pro Wurzel; kein Traversal, keine I/O auf USB-Volumes."""
    try:
        st = os.lstat(root)
    except OSError:
        return "NICHT_PRUEFBAR"
    if not stat.S_ISDIR(st.st_mode) or st.st_dev != expected_device:
        return "GERAETEIDENTITAET_UNKLAR"
    return "NUR_METADATENINDEX"


def classify(path, root, category):
    relative = Path(path).relative_to(Path(root))
    label = str(relative).casefold()
    suffix = Path(path).suffix.casefold()
    is_private = root.endswith("/Privat/dings-Originalstruktur")
    if any(word in label for word in PERSONAL_WORDS):
        return "P0", "VERTRAEGE_FINANZEN_PERSOENLICHES"
    if any(word in label for word in PROJECT_WORDS):
        return "P0", "PROJEKT_ODER_AKTIVE_PROGRAMMDATEN"
    if suffix in CRITICAL_SUFFIXES:
        return "P0", "NICHT_LEICHT_WIEDERHERSTELLBARES_FORMAT"
    if suffix in DOCUMENT_SUFFIXES:
        return "P1", "DOKUMENT"
    if suffix in PICTURE_SUFFIXES or category == "Bilder":
        return ("P1","PERSOENLICHE_BILDER") if is_private else ("P2","BILD_ODER_DOWNLOAD")
    if suffix in VIDEO_SUFFIXES or category == "Videos":
        return ("P1","PERSOENLICHES_VIDEO") if is_private else ("P2","VIDEO")
    if suffix in AUDIO_SUFFIXES or category == "Musik":
        return "P2", "AUDIOARCHIV"
    if suffix in ARCHIVE_SUFFIXES:
        return "P2", "ARCHIV_UNGEKLAERTER_INHALT"
    if any(word in label for word in TRANSIENT_WORDS):
        return "P3", "MOEGLICHER_ZWISCHENSPEICHER_NICHT_LOESCHBAR"
    return "P3", "DATEITYP_UNGEKLAERT"


def historical_context(reports=REPORTS):
    """Historische SHA-Belege nie als aktuellen Backupstatus übernehmen."""
    file = Path(reports)/PREVIOUS_AUDIT
    try:
        report = json.loads(file.read_text(encoding="utf-8"))
        summary = report["summary"]
        if (report.get("state") != "TWO_INDEPENDENT_MANIFEST_PACKAGES_HASH_VERIFIED"
                or report.get("all_verified_file_copies_from_existing_storage") is not True
                or not isinstance(summary.get("files"),int)):
            raise ValueError("historical report not recognized")
        return {"state":"HISTORISCH_VERIFIZIERT_NICHT_ERNEUT_GEPRUEFT",
                "audit_report":PREVIOUS_AUDIT,
                "audit_date":"2026-11-14",
                "historical_file_entries":summary["files"],
                "historical_unique_hash_objects":summary.get("unique_sha256_content_objects"),
                "full_wd30_backup_verified_now":False,
                "included_in_current_inventory_count":False}
    except (OSError, ValueError, KeyError, TypeError):
        return {"state":"HISTORISCHE_BELEGE_NICHT_PRUEFBAR",
                "full_wd30_backup_verified_now":False,
                "included_in_current_inventory_count":False}


def build(db, *, reports=REPORTS, max_examples=MAX_EXAMPLES):
    if not 1 <= max_examples <= 100:
        raise ValueError("sample limit 1..100")
    enrich.setup(db)
    # Sicherheitsgates gelten auch für Dateien mit Hash: SHA ist kein Backup.
    rows = db.execute("""
        SELECT f.path, f.root, f.size, f.category, s.state, s.device,
               e.hash_sha256
        FROM files f JOIN scopes s ON s.root=f.root AND s.generation=f.generation
        LEFT JOIN file_evidence e ON e.path=f.path
            AND e.device=s.device AND e.size=f.size AND e.mtime_ns=f.mtime_ns
        ORDER BY f.root,f.path
    """)
    by_priority=Counter()
    by_category=Counter()
    scope_states={}
    score_count=Counter()
    samples=[]
    folders=defaultdict(lambda: {"files":0,"bytes":0})
    total=0
    estimated_bytes=0
    for path,root,size,category,scan_state,device,hashval in rows:
        if root not in scope_states:
            scope_states[root]={
                "scan_state":scan_state,
                "mount_status":local_scope_state(root,device),
                "inventory_incomplete":scan_state!="COMPLETE",
            }
        priority,reason=classify(path,root,category)
        status=("NICHT_PRUEFBAR" if scope_states[root]["mount_status"]!="NUR_METADATENINDEX"
                else "BACKUP_NACHWEIS_FEHLT")
        by_priority[priority]+=1
        by_category[reason]+=1
        score_count[status]+=1
        total+=1
        estimated_bytes+=size
        if priority in ("P0","P1"):
            rel_parent=Path(path).relative_to(Path(root)).parts[:-1]
            group_path=str(Path(root).joinpath(*rel_parent[:2]))
            g=folders[(priority,group_path)]
            g["files"]+=1
            g["bytes"]+=size
            # Keine Datei darf ohne aktuellen unabhängigen Verifikationsbeleg
            # als geschützt markiert werden. Ein lokaler Hash ist KEIN Backup.
            item={"source":path,"priority":priority,"reason":reason,
                  "size_bytes":size,"evidence_status":status,
                  "sha256_in_local_catalog":bool(hashval),
                  "can_delete":False,"can_move":False,
                  "needs_independent_backup_check":True}
            if len(samples)<max_examples:
                samples.append(item)
            else:
                # deterministische P0-vor-P1-Auswahl; nicht als Vollliste deuten.
                worst=max(range(len(samples)),key=lambda k:
                    (PRIORITY[samples[k]["priority"]],samples[k]["size_bytes"],
                     samples[k]["source"]))
                if (PRIORITY[priority],size,path)<(
                    PRIORITY[samples[worst]["priority"]],
                    samples[worst]["size_bytes"],samples[worst]["source"]):
                    samples[worst]=item
    samples.sort(key=lambda x:(PRIORITY[x["priority"]],x["size_bytes"],x["source"]))
    folder_groups=sorted(
        ({"priority":prio,"folder":folder,"files":v["files"],
          "logical_bytes":v["bytes"],"status":"BACKUP_NACHWEIS_FEHLT"}
         for (prio,folder),v in folders.items()),
        key=lambda x:(PRIORITY[x["priority"]],-x["logical_bytes"],
                      -x["files"],x["folder"]))[:20]
    historical=historical_context(reports)
    return {"generated_utc":now(),"policy":POLICY,
            "sources_from":"JoData current indexed metadata; NO source-content reads",
            "current_inventory_files":total,
            "current_inventory_logical_bytes":estimated_bytes,
            "current_inventory_only_partial_if_any_scan_incomplete":any(
                v["inventory_incomplete"] for v in scope_states.values()),
            "scopes":scope_states,
            "priority_file_counts":dict(sorted(by_priority.items())),
            "reason_counts":dict(by_category.most_common()),
            "backup_evidence_status_counts":dict(score_count),
            "top_examples_are_not_all_files":True,
            "top_examples":samples,
            "top_folder_batches_are_not_all_folders":True,
            "top_folder_batches":folder_groups,
            "historical_audit_separate":historical,
            "current_verified_backup_files_by_this_module":0,
            "backup_approved":False,"deletion_approved":False,
            "migration_approved":False,
            "limitations":[
                "Wichtigkeits-Prioritaet beruht nur auf Namen, Pfaden und Typen; keine Inhalts- oder Unikatgarantie",
                "Fehlender Nachweis bedeutet NICHT, dass tatsaechlich keine Sicherung existiert",
                "Auch frischer SHA-256 eines einzelnen Quellpfads ist KEIN Sicherungsbeleg",
                "Historische SHA-Manifeste werden nur getrennt dargestellt, ohne aktuelle Kopierfreigabe",
                "Bei laufender Inventur fehlen noch nicht besuchte Dateien",
                "Keine Quelldatei, kein USB-Geraet und keine SMART-Funktion wird durch diesen Bericht gelesen",
            ]}


def write(result, *, reports=REPORTS):
    root=Path(reports)
    atomic_private(root/"schutzprioritaeten.json",
                   json.dumps(result,ensure_ascii=False,indent=2))
    table="".join(
        "<tr><td>"+html.escape(e["priority"])+"</td><td>"+
        html.escape(e["reason"])+"</td><td>"+
        html.escape(e["source"])+"</td><td>"+
        html.escape(e["evidence_status"])+"</td></tr>"
        for e in result["top_examples"])
    folder_rows="".join(
        "<tr><td>"+html.escape(e["priority"])+"</td><td>"+
        html.escape(e["folder"])+"</td><td>"+str(e["files"])+
        "</td><td>"+str(round(e["logical_bytes"]/(1024**3),3))+" GiB</td></tr>"
        for e in result["top_folder_batches"])
    counts="".join("<li>"+html.escape(k)+": "+str(v)+" Dateien</li>"
                   for k,v in result["priority_file_counts"].items())
    scopes="".join("<li>"+html.escape(k)+": "+
                   html.escape(v["scan_state"])+" / "+html.escape(v["mount_status"])+
                   "</li>" for k,v in result["scopes"].items())
    history=result["historical_audit_separate"]
    page=("""<!doctype html><html lang="de"><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>JoData – Schutzprioritäten</title>
    <style>body{max-width:1100px;margin:2em auto;padding:0 1em;font:15px/1.5 system-ui}
    table{width:100%;border-collapse:collapse}td,th{padding:8px;border-bottom:1px solid #aaa;text-align:left}
    td{word-break:break-word}a{color:inherit}</style>
    <h1>JoData – Schutzprioritäten</h1>
    <p><strong>Nur Prüfbedarf, keine Lösch- oder Migrationsfreigabe.</strong>
    Fehlende aktuelle Backupbelege bedeuten nicht, dass keine Sicherung besteht.</p>"""
    "<p>Stand (UTC): "+html.escape(result["generated_utc"])+
    " · inventarisierte Dateien: "+str(result["current_inventory_files"])+
    "</p><h2>Prioritätsgruppen</h2><ul>"+counts+
    "</ul><h2>Quellen und Scanstatus</h2><ul>"+scopes+
    "</ul><p>Historischer Beleg vom 14.11.2026: "+
    html.escape(history["state"])+
    "; historische Einträge: "+str(history.get("historical_file_entries","unbekannt"))+
    ". Dieser Nachweis gilt <strong>nicht</strong> als heutige Backupbestätigung.</p>"+
    "<h2>Priorisierte Ordnerchargen</h2><p>Nur eine Auswahl; keine Kopier- oder Freigabeaufträge.</p>"
    "<table><tr><th>Priorität</th><th>Ordner</th><th>Dateien</th><th>Logische Größe</th></tr>"+
    folder_rows+"</table>"+
    "<h2>Beispiele mit hohem Prüfbedarf</h2><p>Nur eine priorisierte Auswahl; keine vollständige Liste.</p>"
    "<table><tr><th>Priorität</th><th>Grund</th><th>Quelle</th><th>Nachweisstatus</th></tr>"+
    table+"</table><p><a href='nvme_schutzabgleich.html'>Aktuelle NVMe-Schutzabgleiche</a> · "
    "<a href='originale_schutzprüfung.html'>Wichtige Originale und Restore-Proben</a> · "
    "<a href='grosse_p0_pruefung.html'>Größere P0-Dateien</a> · "
    "<a href='schutzkopien_stichprobe.html'>Gezielte SHA256-Wiederleseproben</a> · "
    "<a href='autopilot.html'>Zurück zu JoData</a></p></html>")
    atomic_private(root/"schutzprioritaeten.html",page)
