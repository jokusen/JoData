#!/usr/bin/env python3
"""JoData Tiering v0.2: lokale, nicht-invasive Speicherempfehlungen."""
import argparse
from collections import Counter
from datetime import datetime, timezone, timedelta
import json
import os
from pathlib import Path
import sqlite3
import stat

from jodata_core.site_config import local as _site_config
_SITE = _site_config()
_WORKER = _SITE["worker"]

BASE = Path((_WORKER["home"]))
REPORT = BASE / "JoData" / "berichte"
EVENT_DB = REPORT / "nutzung.sqlite3"
ROLE_ROOTS = {
    "private_archives": (BASE / "Privat", "HDD_KANDIDAT", True),
    "music_archives": (BASE / "flac", "HDD_KANDIDAT", True),
    "spotify_cache": (BASE / "snap/spotify/common/.cache/spotify", "PRUEFEN_OFFLINE_CACHE", True),
    "temp_caches": (BASE / ".cache", "PRUEFEN_CACHE", True),
    "active_jostage": (BASE / "JoStage", "SSD_GESCHUETZT", True),
    "active_jotasks": (BASE / "JoTasks", "SSD_GESCHUETZT", True),
    "jodata": (BASE / "JoData", "SSD_GESCHUETZT", True),
}
FILE_LIMIT = 120000

def walk_stats(root, limit=FILE_LIMIT):
    """Nur Metadaten, nichts lesen oder verändern; keine Symlinks/Mountübertritte."""
    root = Path(root)
    start_dev = root.stat().st_dev
    dirs = [root]
    n = size = 0
    types = Counter()
    errors = 0
    while dirs and n < limit:
        d = dirs.pop()
        try:
            with os.scandir(d) as it:
                items = list(it)
        except OSError:
            errors += 1
            continue
        for entry in items:
            try:
                if entry.is_symlink():
                    continue
                s = entry.stat(follow_symlinks=False)
                if s.st_dev != start_dev:
                    continue
                if stat.S_ISDIR(s.st_mode):
                    dirs.append(Path(entry.path))
                elif stat.S_ISREG(s.st_mode):
                    n += 1
                    size += s.st_size
                    types[Path(entry.name).suffix.lower() or "(ohne)"] += 1
                    if n >= limit:
                        break
            except OSError:
                errors += 1
    return {"files":n, "logical_bytes":size, "incomplete":bool(dirs or n>=limit),
            "access_errors":errors, "most_common_extensions":types.most_common(7)}

def events_db():
    REPORT.mkdir(parents=True,exist_ok=True,mode=0o700)
    connection=sqlite3.connect(EVENT_DB)
    connection.execute("CREATE TABLE IF NOT EXISTS user_open (path TEXT NOT NULL, ts_utc TEXT NOT NULL)")
    connection.commit()
    os.chmod(EVENT_DB,0o600)
    return connection

def record_user_open(path):
    """Nur bei einer echten Benutzeraktion aus der JoData-UI aufrufen."""
    file = Path(path)
    if file.is_symlink() or not file.is_file():
        raise ValueError("Only existing regular files; no symbolic links")
    resolved=file.resolve(strict=True)
    if not resolved.is_relative_to(BASE):
        raise ValueError("Only local user files may be recorded")
    db=events_db()
    try:
        db.execute("INSERT INTO user_open VALUES (?,?)",
                   (str(resolved),datetime.now(timezone.utc).isoformat()))
        db.commit()
    finally:
        db.close()
    return "JoData user_open locally recorded"

def confirmed_uses(prefix, now=None):
    if not EVENT_DB.is_file(): return 0
    since=((now or datetime.now(timezone.utc))-timedelta(days=30)).isoformat()
    db=sqlite3.connect(f"file:{EVENT_DB}?mode=ro",uri=True)
    try:
        prefix_text=str(prefix).rstrip("/")+"/"
        row=db.execute("SELECT COUNT(*) FROM user_open WHERE ts_utc>=? AND substr(path,1,length(?))=?",
                       (since,prefix_text,prefix_text)).fetchone()
        return row[0]
    except sqlite3.Error:
        return 0
    finally:
        db.close()

def advice(role, count, protected):
    if role == "SSD_GESCHUETZT": return "SSD behalten", "Aktives Projekt oder Programm; Pfade schützen"
    if role == "PRUEFEN_OFFLINE_CACHE":
        return "Prüfen – niemals automatisch löschen", "Spotify-Offline-Daten möglich"
    if role == "PRUEFEN_CACHE":
        return "Temporäre Daten prüfen", "Nur sichere, erneuerbare Caches nach Prozessprüfung"
    if count>=8:
        return "Archiv HDD; nur einzelne aktive Dateien auf SSD prüfen", "Ordneröffnungen dürfen keinen ganzen Archivumzug auslösen"
    if count>=2:
        return "Archiv HDD; benutzte Einzeldateien markieren", "Ordnersummen ersetzen keine per-Datei-Klassifizierung"
    return "HDD-Kandidat, nicht freigegeben", "Benutzerzugriffe unbekannt; Sicherung offen"

def plan():
    result=[]
    for name,(root,role,protected) in ROLE_ROOTS.items():
        if not root.is_dir(): continue
        stats=walk_stats(root)
        uses=confirmed_uses(root)
        tier,reason=advice(role,uses,protected)
        result.append({"group":name,"directory":str(root),"policy_role":role,
                       "verified_user_opens_30d":uses,"usage_quality":"Nur JoData-Benutzerereignisse; atime nicht gewertet",
                       "recommendation":tier,"reason":reason,
                       "automatic_move_permitted":False,**stats})
    REPORT.mkdir(parents=True,exist_ok=True,mode=0o700)
    out=REPORT/"nvme_speicherklassen.json"
    temp=REPORT/"nvme_speicherklassen.json.tmp"
    output={"policy":"READ_ONLY_NO_MOVE_NO_DELETE","date":datetime.now(timezone.utc).isoformat(),
            "ssd_minimum_free_gib_target":90,
            "groups":result}
    temp.write_text(json.dumps(output,ensure_ascii=False,indent=2),encoding="utf-8")
    os.chmod(temp,0o600)
    os.replace(temp,out)
    print(json.dumps({"groups":[{"name":x["group"],"files":x["files"],
                 "gib":round(x["logical_bytes"]/1024**3,1),"proposal":x["recommendation"],
                 "incomplete":x["incomplete"],"users_30d":x["verified_user_opens_30d"]} for x in result],
                 "report":str(out),"moved":0},ensure_ascii=False))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=["plan","record-open"])
    p.add_argument("path",nargs="?")
    a=p.parse_args()
    if a.action=="plan":
        if a.path:p.error("plan accepts no filename")
        plan()
    else:
        if not a.path:p.error("record-open requires one path")
        print(record_user_open(a.path))

if __name__=="__main__":
    main()
