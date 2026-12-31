#!/usr/bin/env python3
"""JoData AutoPilot: begrenzte lokale Metadaten-Inventur mit Wiederaufnahme.

Keine Nutzdaten kopieren, verschieben, löschen, hashen oder automatisch freigeben.
Nur ausdrücklich konfigurierte lokale Pfade, kein Symlink-/Mount-Übertritt.
"""
import argparse
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
import fcntl
import html
import json
import os
from pathlib import Path
import sqlite3
import stat
import time

from jodata import kind, suggestion
import enrich
import protection
import data_central

BASE = Path(__file__).resolve().parent
REPORTS = BASE / "berichte"
DATABASE = REPORTS / "autopilot.sqlite3"
LOCK = REPORTS / "autopilot.lock"
from jodata_core.site_config import local as _site_config
_SITE = _site_config()
DEFAULT_ROOTS = tuple(_SITE["default_roots"])
TOOL_FILES = {
    "Czkawka": BASE / "werkzeuge/czkawka/czkawka_cli",
    "organize": Path(_SITE["organize_tool"]),
    "QDirStat": BASE / "werkzeuge/qdirstat/unpack",
    "Recoll": BASE / "werkzeuge/recoll/recoll-search.sh",
    "Tesseract": Path("/usr/bin/tesseract"),
}
GUARD = "READ_ONLY_NO_COPY_NO_MOVE_NO_DELETE_NO_FORMAT_NO_SMART"
GIB = 1024 ** 3


def stamp():
    return datetime.now(timezone.utc).isoformat()


def private_reports():
    REPORTS.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(REPORTS, 0o700)


def atomic_private(path, contents):
    path = Path(path)
    temp = path.with_name(path.name + ".tmp")
    with temp.open("w", encoding="utf-8") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(contents)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temp, path)


def database(path=DATABASE):
    connection = sqlite3.connect(path, timeout=10)
    os.chmod(path, 0o600)
    connection.execute("PRAGMA busy_timeout=10000")
    connection.execute("""CREATE TABLE IF NOT EXISTS scopes (
        root TEXT PRIMARY KEY, device INTEGER NOT NULL, generation INTEGER NOT NULL,
        started TEXT NOT NULL, finished TEXT, state TEXT NOT NULL, errors INTEGER NOT NULL DEFAULT 0
    )""")
    connection.execute("""CREATE TABLE IF NOT EXISTS dirs (
        root TEXT NOT NULL, folder TEXT NOT NULL, cursor TEXT NOT NULL DEFAULT '',
        PRIMARY KEY (root, folder)
    )""")
    connection.execute("""CREATE TABLE IF NOT EXISTS files (
        path TEXT PRIMARY KEY, root TEXT NOT NULL, generation INTEGER NOT NULL,
        size INTEGER NOT NULL, mtime_ns INTEGER NOT NULL, name_fold TEXT NOT NULL,
        category TEXT NOT NULL
    )""")
    # Direct-file scopes are disjoint from all descendant scopes. Existing
    # catalogs implicitly retain their original recursive scope semantics.
    connection.execute("CREATE TABLE IF NOT EXISTS shallow_scopes (root TEXT PRIMARY KEY)")
    connection.execute("CREATE INDEX IF NOT EXISTS files_meta ON files(name_fold,size)")
    connection.execute("CREATE INDEX IF NOT EXISTS files_scope ON files(root,generation)")
    connection.commit()
    return connection


def valid_root(root):
    root = Path(root)
    if not root.is_absolute() or str(root) in tuple(_SITE["forbidden_scan_roots"]):
        raise ValueError("Nur explizite untergeordnete absolute Scan-Wurzeln")
    try:
        info = root.lstat()
    except OSError:
        return None
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise ValueError("Scan-Wurzel darf kein Link sein")
    return info


def scope_is_shallow(db, root):
    return db.execute("SELECT 1 FROM shallow_scopes WHERE root=?",(str(root),)).fetchone() is not None


EARLY_REFRESH_MIN_AGE = timedelta(hours=6)
EARLY_REFRESH_MAX_FILES = 10000


def changed_small_scope(db, root, generation, info, finished, now):
    """A direct directory change is a scheduling hint, not proof of a move."""
    if (finished.tzinfo is None or now-finished < EARLY_REFRESH_MIN_AGE
            or not finished.timestamp() < info.st_mtime <= now.timestamp()):
        return False
    rows=db.execute("""SELECT count(*) FROM (
        SELECT 1 FROM files WHERE root=? AND generation=? LIMIT ?
    )""", (root,generation,EARLY_REFRESH_MAX_FILES+1)).fetchone()[0]
    return rows<=EARLY_REFRESH_MAX_FILES


def ensure_scope(db, root, *, rescan_days=7, shallow=False, refresh_changed=False):
    info = valid_root(root)
    if info is None:
        return "OFFLINE"
    root = str(root)
    previous = db.execute(
        "SELECT device,generation,finished,state FROM scopes WHERE root=?", (root,)
    ).fetchone()
    if previous and previous[0] != info.st_dev:
        return "DEVICE_CHANGED_STOP"
    if (previous or scope_is_shallow(db,root)) and scope_is_shallow(db,root)!=shallow:
        # Never reinterpret a previous recursive scope or its evidence.
        return "SCOPE_MODE_MISMATCH"
    now = datetime.now(timezone.utc)
    fresh = not previous
    if previous and previous[2]:
        try:
            finished = datetime.fromisoformat(previous[2])
            fresh = now - finished >= timedelta(days=rescan_days)
            if not fresh and refresh_changed and previous[3]=="COMPLETE":
                fresh = changed_small_scope(db,root,previous[1],info,finished,now)
        except (ValueError,TypeError,OverflowError,OSError):
            fresh = False
    if fresh:
        generation = previous[1] + 1 if previous else 1
        db.execute("DELETE FROM dirs WHERE root=?", (root,))
        db.execute("DELETE FROM files WHERE root=?", (root,))
        db.execute("""INSERT OR REPLACE INTO scopes
            (root,device,generation,started,finished,state,errors)
            VALUES (?,?,?,?,?,?,0)""",
            (root,info.st_dev,generation,stamp(),None,"SCANNING"))
        if shallow:
            db.execute("INSERT OR IGNORE INTO shallow_scopes(root) VALUES (?)",(root,))
        db.execute("INSERT INTO dirs (root,folder) VALUES (?,?)", (root,root))
        db.commit()
    return "SCANNING" if fresh or not previous[2] else previous[3]


from jodata_core.file_proof import scoped_directory


def process_directory(db, root, device, generation, folder, cursor,
                      deadline, remaining, *, shallow=False):
    """Commit cursor after each handled entry; never follow links."""
    written = 0
    finished = True
    error = None
    try:
        if shallow and folder!=root:
            raise ValueError("Invalid direct-file scope cursor")
        with scoped_directory(root, folder, device) as fd:
            with os.scandir(fd) as stream:
                names = sorted(entry.name for entry in stream if entry.name > cursor)
            for name in names:
                if written >= remaining or time.monotonic() >= deadline:
                    finished = False
                    break
                cursor = name
                path = Path(folder) / name
                try:
                    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    if info.st_dev == device:
                        if stat.S_ISDIR(info.st_mode) and not shallow:
                            db.execute("INSERT OR IGNORE INTO dirs(root,folder) VALUES (?,?)",
                                       (root,str(path)))
                        elif stat.S_ISREG(info.st_mode):
                            category, _ = suggestion(kind(path), name, "")
                            updated=db.execute("""INSERT INTO files
                                (path,root,generation,size,mtime_ns,name_fold,category)
                                VALUES (?,?,?,?,?,?,?)
                                ON CONFLICT(path) DO UPDATE SET
                                generation=excluded.generation,size=excluded.size,
                                mtime_ns=excluded.mtime_ns,
                                name_fold=excluded.name_fold,category=excluded.category
                                WHERE files.root=excluded.root""",
                                (str(path),root,generation,info.st_size,info.st_mtime_ns,
                                 name.casefold(),category))
                            if updated.rowcount!=1:
                                raise ValueError("File belongs to a different scope")
                            written += 1
                except (OSError, ValueError, OverflowError):
                    db.execute("UPDATE scopes SET errors=errors+1 WHERE root=?", (root,))
                db.execute("UPDATE dirs SET cursor=? WHERE root=? AND folder=?",
                           (cursor,root,folder))
        if finished:
            db.execute("DELETE FROM dirs WHERE root=? AND folder=?", (root,folder))
    except (OSError, ValueError) as exc:
        # Invalid/unreadable directory is skipped, never retried indefinitely.
        db.execute("DELETE FROM dirs WHERE root=? AND folder=?", (root,folder))
        db.execute("UPDATE scopes SET errors=errors+1 WHERE root=?", (root,))
        error = type(exc).__name__
    db.commit()
    return written, error


def scan(db, roots=DEFAULT_ROOTS, max_files=2000, max_seconds=20,
         rescan_days=7, *, shallow_roots=(), refresh_changed=False):
    if not 1 <= max_files <= 10000 or not 1 <= max_seconds <= 90:
        raise ValueError("Safety budget exceeded")
    if not 1 <= rescan_days <= 365:
        raise ValueError("Invalid rescan interval")
    roots=tuple(roots)
    shallow_roots=set(map(str,shallow_roots))
    if not shallow_roots<=set(map(str,roots)):
        raise ValueError("Unknown direct-file scan root")
    deadline = time.monotonic() + max_seconds
    scanned = 0
    problems = {}
    for root in roots:
        if time.monotonic() >= deadline or scanned >= max_files:
            break
        shallow=str(root) in shallow_roots
        state = ensure_scope(db, root, rescan_days=rescan_days,shallow=shallow,
                             refresh_changed=refresh_changed)
        if state in ("OFFLINE", "DEVICE_CHANGED_STOP", "SCOPE_MODE_MISMATCH"):
            problems[str(root)] = state
            continue
        if state in ("COMPLETE", "PARTIAL"):
            continue
        device, generation = db.execute(
            "SELECT device,generation FROM scopes WHERE root=?", (str(root),)
        ).fetchone()
        while scanned < max_files and time.monotonic() < deadline:
            pending = db.execute(
                "SELECT folder,cursor FROM dirs WHERE root=? ORDER BY folder LIMIT 1",
                (str(root),)
            ).fetchone()
            if not pending:
                db.execute("""UPDATE scopes SET state=CASE WHEN errors=0 THEN 'COMPLETE'
                    ELSE 'PARTIAL' END, finished=? WHERE root=?""",
                           (stamp(),str(root)))
                db.commit()
                break
            count, err = process_directory(db,str(root),device,generation,*pending,
                                           deadline,max_files-scanned,shallow=shallow)
            scanned += count
            if err:
                problems[pending[0]] = err
    return {"new_metadata_entries": scanned, "warnings": problems}


def volume_status():
    """Only statvfs / mountinfo; NEVER smartctl, fsck, writes or USB wakeups."""
    targets = _SITE["volume_targets"]
    mounted = {}
    try:
        for line in Path("/proc/self/mountinfo").read_text().splitlines():
            parts = line.split(" ")
            mount = parts[4].replace("\\040", " ")
            mounted[mount] = {"options": parts[5]}
    except OSError:
        return [{"name": name, "path": path, "state": "UNKNOWN"}
                for name,path in targets.items()]
    rows = []
    for name,path in targets.items():
        if path not in mounted:
            rows.append({"name":name,"path":path,"state":"OFFLINE"})
            continue
        try:
            fs = os.statvfs(path)
            rows.append({"name":name,"path":path,"state":"MOUNTED",
                         "free_gib":round(fs.f_bavail*fs.f_frsize/GIB,2),
                         "read_only":"ro" in mounted[path]["options"].split(","),
                         "backup_approved":False})
        except OSError:
            rows.append({"name":name,"path":path,"state":"UNREADABLE"})
    return rows


def status(db, run_result=None):
    roots = []
    for root,cycle,started,finished,state,errors in db.execute(
        """SELECT root,generation,started,finished,
            CASE WHEN errors>0 AND state='COMPLETE' THEN 'PARTIAL' ELSE state END, errors
            FROM scopes ORDER BY root"""
    ):
        count,total = db.execute(
            "SELECT COUNT(*),COALESCE(SUM(size),0) FROM files "
            "WHERE root=? AND generation=?", (root,cycle)
        ).fetchone()
        pending = db.execute("SELECT COUNT(*) FROM dirs WHERE root=?", (root,)).fetchone()[0]
        roots.append({"root":root,"scope_kind":"direct_files" if scope_is_shallow(db,root) else "recursive",
                      "state":state,"generation":cycle,"files":count,
                      "logical_gib":round(total/GIB,3),"pending_dirs":pending,
                      "started":started,"finished":finished,"read_errors":errors})
    candidates = db.execute("""SELECT COUNT(*) FROM (
        SELECT name_fold,size FROM files
        GROUP BY name_fold,size HAVING COUNT(*)>1
    )""").fetchone()[0]
    tools = {name:{"present":path.exists(),"path":str(path)}
             for name,path in TOOL_FILES.items()}
    evidence = enrich.summary(db)
    protect = protection.build(db,reports=REPORTS)
    result = {"created":stamp(),"policy":GUARD,"migration_approved":False,
              "deletion_approved":False,"backup_approved":False,
              "roots":roots,"volumes":volume_status(),
              "metadata_duplicate_groups_unverified":candidates,
              "content_evidence":evidence,
              "protection_priorities":protect,
              "tools":tools,"last_run":run_result,
              "limitations":["Name+Größe sind keine echten Duplikatbeweise",
                             "Nur Metadaten, kein Vollhash und keine Backups",
                             "Abgeschlossene Ordner werden frühestens nach 7 Tagen neu inventarisiert",
                             "USB-SMART-Sperren und schreibgeschützte Medien bleiben unverändert"]}
    return result


def write_status(result):
    private_reports()
    protection.write(result["protection_priorities"],reports=REPORTS)
    atomic_private(REPORTS/"autopilot_status.json",
                   json.dumps(result,ensure_ascii=False,indent=2))
    rows = "".join(
        "<tr><td>"+html.escape(r["root"])+"</td><td>"+html.escape(r["state"])+
        "</td><td>"+str(r["files"])+"</td><td>"+str(r["logical_gib"])+
        "</td><td>"+str(r["pending_dirs"])+"</td></tr>"
        for r in result["roots"])
    disks = "".join(
        "<tr><td>"+html.escape(d["name"])+"</td><td>"+html.escape(d["state"])+
        "</td><td>"+str(d.get("free_gib","—"))+
        "</td><td>"+("Ja" if d.get("read_only") else "Nicht bestätigt")+
        "</td></tr>" for d in result["volumes"])
    checks = "".join("<li>"+html.escape(name)+": "+
                     ("vorhanden" if v["present"] else "nicht gefunden")+"</li>"
                     for name,v in result["tools"].items())
    tool_runs = ""
    try:
        x = json.loads((REPORTS/"autopilot_tools.json").read_text(encoding="utf-8"))
        tool_runs = "<h2>Letzte Werkzeugvorschauen</h2><p>Stand (UTC): " + html.escape(x.get("created", "unbekannt")) + "</p><ul>" + "".join(
            "<li>" + html.escape(label) + ": " + html.escape(x[label].get("status", "unbekannt")) + "</li>"
            for label in ("organize", "czkawka", "qdirstat") if label in x
        ) + "</ul><p><a href='autopilot_tools.json'>Werkzeugbericht</a> · " + \
            "<a href='autopilot_organize_preview.txt'>Sortiervorschau</a> · " + \
            "<a href='autopilot_czkawka_duplikate.json'>Czkawka-Kandidaten</a></p>"
    except (OSError, ValueError, TypeError):
        pass
    backup_proof = ""
    try:
        proof=json.loads((REPORTS/"schutzkopien_stichprobe.json").read_text(encoding="utf-8"))
        groups=proof.get("counts",{})
        live=groups.get("archive",{}).get("FRESH_THREE_MEDIA_SHA256_MATCH_USB_UNQUALIFIED",0)
        checked=len(proof.get("current_p0_checked",[]))
        backup_proof=("<h2>Gezielte Nachprüfung bestehender Sicherungen</h2>"
            "<p>Letzte Stichprobe (UTC): "+html.escape(proof.get("generated_utc","unbekannt"))+
            "; frische Dreifach-SHA256-Abgleiche im Altarchiv: "+str(live)+
            "; P0-Dateien aus aktuellem Index geprüft: "+str(checked)+
            ". <strong>Keine pauschale Backup-/Löschfreigabe.</strong> "
            "<a href='schutzkopien_stichprobe.html'>Einzelheiten</a></p>")
    except (OSError,ValueError,TypeError):
        pass
    large_check = ""
    try:
        v=json.loads((REPORTS/"grosse_p0_pruefung.json").read_text(encoding="utf-8"))
        large_check=("<p>Größere P0-Dateien (letzter Prüfbericht UTC "+
            html.escape(v.get("generated_utc","unbekannt"))+
            "): "+str(v.get("selected_total",0))+
            " Kandidaten. <a href='grosse_p0_pruefung.html'>SHA-256-Prüfstand</a>. "
            "Die Prüfung belegt allein den Quellinhalt, kein Backup.</p>")
    except (OSError,ValueError,TypeError):
        pass
    original_checks=""
    try:
        oc=json.loads((REPORTS/"originale_schutzprüfung.json").read_text(encoding="utf-8"))
        original_checks=("<h2>Wichtige Archiv-Originale</h2><p>Letzte gezielte Foto-/Dokument-/"
            "Projektdaten-Prüfung (UTC): "+html.escape(oc.get("created_utc","unbekannt"))+
            "; temporäre Datei-Restores mit SHA256 bestanden: "+
            str(oc.get("temp_restore_passed",0))+" von "+
            str(oc.get("attempted_count",0))+". "
            "<a href='originale_schutzprüfung.html'>Detaillierte Schutz-Stichproben</a>. "
            "Kein Freibrief für andere Dateien oder Datenträger.</p>")
    except (OSError,ValueError,TypeError):
        pass
    nvme_check=""
    try:
        nc=json.loads((REPORTS/"nvme_schutzabgleich.json").read_text(encoding="utf-8"))
        statuses=nc.get("previous_checks_not_rechecked",{}).get("ever_checked_status_counts",{})
        nvme_check=("<h2>Aktuelle NVMe-Originale gegen Bestandskopien</h2><p>"
            "Stand letzter kontrollierter Prüflauf (UTC): "+
            html.escape(nc.get("created_utc","unbekannt"))+
            "; bisher dateigenau geprüft: "+str(sum(statuses.values()))+
            "; frisch per SHA-256 bestätigte historische Quellen UND Kopien: "+
            str(statuses.get("FRESH_NVME_WD30_TOSHIBA_USB_SHA256_MATCH",0))+
            ". <a href='nvme_schutzabgleich.html'>Nachweise und Lücken</a>. "
            "Ein fehlender Treffer beweist nicht, dass die Datei ungesichert ist.</p>")
    except (OSError,ValueError,TypeError):
        pass
    page = ("""<!doctype html><html lang="de"><meta charset="utf-8">
    <title>JoData AutoPilot</title><style>
    body{font:15px system-ui;max-width:1000px;margin:2em auto;padding:0 1em}
    table{border-collapse:collapse;width:100%;margin:1em 0}
    td,th{text-align:left;border-bottom:1px solid #999;padding:9px}
    p{line-height:1.5}td{word-break:break-word}</style>
    <h1>JoData AutoPilot</h1><p><strong>Speicheroptimierung: <a href='aufraeum_analyse.html'>20 Platzfresser und echte Duplikate</a></strong></p>
    <p><a href='zentrale.html'>JoData – zentrale Daten- und Schutzübersicht</a></p>
    <p>Lokale, fortsetzbare Metadaten-Inventur.
    <strong>Keine automatische Löschung, keine Migration, keine Backupfreigabe.</strong></p>"""
    + "<p>Stand (UTC): "+html.escape(result["created"])+
    "</p><h2>Inventur</h2><table><tr><th>Ordner</th><th>Status</th>"
    "<th>Dateien</th><th>GiB logisch</th><th>Offene Unterordner</th></tr>"
    +rows+"</table><p>Unverifizierte Namens-/Größen-Gruppen: "+
    str(result["metadata_duplicate_groups_unverified"])+
    "</p><h2>Schutzbedarf und Sicherungsnachweise</h2>"+
    "<p>Der lokal ermittelte Prüfbedarf ist keine Aussage über tatsächlich fehlende Backups. "
    "Eine vorhandene Hashsumme ist keine unabhängig geprüfte Sicherung.</p>"+
    "<p>Priorität P0: "+str(result["protection_priorities"]["priority_file_counts"].get("P0",0))+
    ", P1: "+str(result["protection_priorities"]["priority_file_counts"].get("P1",0))+
    " Dateien. <a href='schutzprioritaeten.html'>Prioritäten und historische Belege</a></p>"+
    "<h2>Zusätzliche Inhaltsprüfung (ohne Löschfreigabe)</h2><p>"+
    str(result["content_evidence"]["hashed_files_index_fingerprint"])+
    " Dateien mit SHA-256-Prüfwert, "+
    str(result["content_evidence"]["content_classified_files_index_fingerprint"])+
    " mit Themenvorschlag und "+
    str(result["content_evidence"]["historically_sha256_matching_groups_not_backup_proof"])+
    " historisch übereinstimmende Hashgruppen. Alle Angaben sind ein begrenzter Prüfstand; keine aktuelle Backup- oder Löschfreigabe.</p>"+
    "<h2>Datenträger</h2><table><tr><th>Datenträger</th><th>Status</th>"
    "<th>Frei (GiB)</th><th>Schreibschutz</th></tr>"+disks+
    "</table><h2>Werkzeug-Erkennung</h2><ul>"+checks+
    "</ul>"+tool_runs+backup_proof+large_check+original_checks+nvme_check+"<p><a href='uebersicht.html'>Bisherige ausführliche Übersicht</a>"
    " · <a href='letzter_scan.html'>Inhaltsanalyse</a></p></html>")
    atomic_private(REPORTS/"autopilot.html",page)


def search_catalog(path, query, limit, category=None):
    """Search the indexed generations without touching files or the catalog."""
    with closing(sqlite3.connect(Path(path).absolute().as_uri()+"?mode=ro",
                                 uri=True,timeout=2)) as db:
        db.execute("PRAGMA query_only=ON")
        db.row_factory=sqlite3.Row
        rows=db.execute("""SELECT f.path,f.root,f.size,f.category,s.generation,s.finished,
            CASE WHEN s.errors>0 AND s.state='COMPLETE' THEN 'PARTIAL' ELSE s.state END
            AS scope_state,s.errors AS read_errors
            FROM files f JOIN scopes s ON s.root=f.root AND s.generation=f.generation
            WHERE instr(f.name_fold,?)>0 AND (? IS NULL OR f.category=?)
            ORDER BY CASE WHEN f.name_fold=? THEN 0 ELSE 1 END, f.name_fold,f.path LIMIT ?""",
            (query.casefold(),category,category,query.casefold(),limit+1)).fetchall()
    return {"source":"JODATA_CATALOG_SNAPSHOT", "more_matches":len(rows)>limit,
            "matches":[dict(row) for row in rows[:limit]]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("run","status","search"), nargs="?", default="run")
    parser.add_argument("--max-files",type=int,default=2000)
    parser.add_argument("--max-seconds",type=int,default=20)
    parser.add_argument("--rescan-days",type=int,default=7)
    parser.add_argument("--query",help="Dateiname oder wörtlicher Teilausdruck für search")
    parser.add_argument("--category",help="Optionale genaue Katalogkategorie für search")
    parser.add_argument("--limit",type=int,default=50,help="Maximalzahl der Suchtreffer (1–200)")
    options = parser.parse_args(argv)
    if options.action == "search":
        query=(options.query or "").strip()
        if not 1<=len(query)<=200 or not 1<=options.limit<=200:
            parser.error("search braucht --query mit 1–200 Zeichen und --limit von 1 bis 200")
        try:
            print(json.dumps(search_catalog(DATABASE,query,options.limit,options.category),
                             ensure_ascii=False))
        except sqlite3.Error:
            parser.exit(1,"JoData-Katalog derzeit nicht lesbar.\n")
        return 0
    private_reports()
    with LOCK.open("a+") as lock:
        os.fchmod(lock.fileno(),0o600)
        try:
            fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print(json.dumps({"state":"ALREADY_RUNNING","policy":GUARD}))
            return 0
        with database() as db:
            outcome = (scan(db,max_files=options.max_files,
                            max_seconds=options.max_seconds,
                            rescan_days=options.rescan_days)
                       if options.action=="run" else None)
            if outcome is not None:
                try:
                    from media_catalog import scheduled_slice
                    outcome["media_inventory"] = scheduled_slice(db)
                except (OSError, ValueError, sqlite3.Error) as exc:
                    outcome["media_inventory"] = {"state":"FAILED","error_type":type(exc).__name__}
                try:
                    outcome["enrichment"] = enrich.run(db,max_files=12,
                        max_seconds=12,max_mib=48,roots=DEFAULT_ROOTS)
                except Exception as exc:
                    # Selbst eine fehlgeschlagene Inhaltsprüfung darf die sichere
                    # Metadateninventur nicht als verloren erscheinen lassen.
                    outcome["enrichment"]={"state":"FAILED",
                        "error_type":type(exc).__name__}
            report = status(db,outcome)
            try:
                report["v1_central"] = data_central.refresh(db,reports=REPORTS)
            except Exception as exc:
                report["v1_central"]={"state":"REPORT_UNAVAILABLE",
                    "error_type":type(exc).__name__}
            write_status(report)
    print(json.dumps({"state":"OK","policy":GUARD,
                      "new_entries":outcome["new_metadata_entries"] if outcome else 0,
                      "roots":[{"root":r["root"],"files":r["files"],"state":r["state"]}
                               for r in report["roots"]],
                      "report":str(REPORTS/"autopilot.html")},ensure_ascii=False))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
