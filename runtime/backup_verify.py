#!/usr/bin/env python3
"""JoData: gezielte frische SHA256-Wiederleseprobe bestehender Sicherungen.

KEIN Backupjob: kein Kopieren, keine Löschung, kein Formatieren, kein USB-SMART.
Status ist jeweils zeitgebunden. Physische Medien/UUIDs müssen stimmen.
"""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import fcntl
import hashlib
import html
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import tempfile
import time

import enrich
import protection

BASE = Path(__file__).resolve().parent
REPORTS = BASE / "berichte"
LOCK = REPORTS / "schutzkopien_stichprobe.lock"
JSON_REPORT = REPORTS / "schutzkopien_stichprobe.json"
HTML_REPORT = REPORTS / "schutzkopien_stichprobe.html"
MAX_SINGLE = 2 * 1024 * 1024
DEFAULT_BUDGET = 24 * 1024 * 1024
MAX_CURRENT = 6
MAX_ARCHIVE = 2
GUARD = "READ_ONLY_FRESH_SHA256_NO_COPY_NO_DELETE_NO_BACKUP_APPROVAL"
from jodata_core.site_config import local as _site_config
_SITE = _site_config()
MEDIA = {k:tuple(v) for k,v in _SITE["media"].items()}
MANIFESTS = {
    "wd30_privat_wichtig_verifizierter_rsync_2026-11-14.json":
        "COMPLETE_TWO_INDEPENDENT_HASH_VERIFIED_COPIES",
    "wd30_privat_downloads_verifizierter_rsync_2026-11-14.json":
        "COMPLETE_TWO_INDEPENDENT_HASH_VERIFIED_COPIES",
    "wd30_privat_desktop_verifizierter_rsync_2026-11-14.json":
        "COMPLETE_TWO_INDEPENDENT_HASH_VERIFIED_COPIES",
    "wd30ezrx_dokumente_schutzkopien_2026-11-14.json":
        "COMPLETE_TWO_EXTRA_HASH_VERIFIED_COPIES",
    "wd30_fotos_bilder_verifizierter_rsync_2026-11-14.json":
        "COMPLETE_TWO_INDEPENDENT_HASH_VERIFIED_COPIES",
    "wd30_fotos_pictures_verifizierter_rsync_2026-11-14.json":
        "COMPLETE_TWO_INDEPENDENT_HASH_VERIFIED_COPIES",
}


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def within(child, parent):
    try:
        Path(child).relative_to(Path(parent))
        return True
    except ValueError:
        return False


def no_link_dir(path):
    if not Path(path).is_absolute():
        return False
    current = Path("/")
    for part in Path(path).parts[1:]:
        current = current / part
        try:
            st = current.lstat()
            if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
                return False
        except OSError:
            return False
    return True


def verify_media(media=MEDIA):
    from jodata_core import file_proof
    roles=os.environ.get("JODATA_VERIFIED_ROLES")
    return file_proof.verify_media(media,read_only_roles={"WD30_RO","SanDisk_RO"},worker_roles=None if roles is None else roles.split(","))


def rel_safe(value):
    rel=Path(value)
    return bool(value and not rel.is_absolute()
                and all(p not in ("", ".", "..") for p in rel.parts))


def manifest_records(*, reports=REPORTS, verified=None, max_single=MAX_SINGLE):
    verified=verify_media() if verified is None else verified
    paths=[]
    for filename,state in MANIFESTS.items():
        try:
            data=json.loads((Path(reports)/filename).read_text(encoding="utf-8"))
            if data.get("state")!=state or "WD30_RO" not in verified:
                continue
            src=Path(data["source"])
            dest=data["destinations"]
            if not within(src,verified["WD30_RO"]["root"]):
                continue
            if not all(role in verified and role in dest
                       and within(dest[role],verified[role]["root"])
                       for role in ("Toshiba_SATA","WD20EARX_USB")):
                continue
            manifest=data.get("manifest",data.get("sha256_manifest",[]))
            if not isinstance(manifest,list):
                continue
            for item in manifest:
                rel=item.get("relative_path")
                size=item.get("bytes")
                sha=item.get("sha256","")
                if (not isinstance(rel,str) or not rel_safe(rel) or
                    not isinstance(size,int) or not 0<size<=max_single or
                    not isinstance(sha,str) or len(sha)!=64 or
                    any(x not in "0123456789abcdef" for x in sha.lower())):
                    continue
                paths.append({
                    "source":str(src/rel),
                    "destinations":{k:str(Path(dest[k])/rel) for k in
                        ("Toshiba_SATA","WD20EARX_USB")},
                    "sha256":sha.lower(),"bytes":size,
                    "manifest":filename,"source_root":str(src)
                })
        except (OSError, ValueError, TypeError, KeyError):
            continue
    return paths


def checked_digest(path,media_root,expected_size,deadline,expected_device,*,max_single_bytes=MAX_SINGLE):
    from jodata_core import file_proof
    return file_proof.checked_digest(path,media_root,expected_size,deadline,expected_device,max_single_bytes=max_single_bytes,open_checked=enrich.open_checked)


def proof_existing(entry, media, deadline, bytes_left):
    """Vorhandene Quellkopie plus Toshiba und USB frisch lesen, ohne writes."""
    needed=entry["bytes"]*3
    if entry["bytes"]>MAX_SINGLE or needed>bytes_left:
        return {"status":"BUDGET_SKIPPED","bytes_read":0}
    src=entry["source"]
    target=entry["destinations"]
    read_bytes=0
    try:
        candidates=[
            ("WD30_RO",src),
            ("Toshiba_SATA",target["Toshiba_SATA"]),
            ("WD20EARX_USB",target["WD20EARX_USB"]),
        ]
        if any(k not in media for k,_ in candidates):
            return {"status":"MEDIA_OFFLINE_OR_UUID_CHANGED","bytes_read":0}
        devices=[media[k]["device"] for k,_ in candidates]
        if len(set(devices))!=3:
            return {"status":"NOT_PHYSICALLY_DISTINCT","bytes_read":0}
        hashes={}
        fingerprints={}
        for key,path in candidates:
            sha,st=checked_digest(path,media[key]["root"],entry["bytes"],
                                  deadline,media[key]["device"])
            read_bytes+=entry["bytes"]
            hashes[key]=sha
            fingerprints[key]=st
        equal=all(h==entry["sha256"] for h in hashes.values())
        return {"status":("FRESH_THREE_MEDIA_SHA256_MATCH_USB_UNQUALIFIED"
                          if equal else "CONTENT_MISMATCH_NO_BACKUP_APPROVAL"),
                "bytes_read":read_bytes,
                "at":timestamp(),"sha256_matches_manifest":equal,
                "media_uuid":{k:media[k]["uuid"] for k in hashes},
                "fingerprints":fingerprints,
                "external_usb_not_qualified_as_only_long_term_backup":True}
    except (OSError,ValueError,TimeoutError) as exc:
        return {"status":"NOT_VERIFIED_"+type(exc).__name__,
                "bytes_read":read_bytes, "at":timestamp()}


def temp_restore_from_toshiba(entry, media, deadline, *, reports=REPORTS,
                              source_role="Toshiba_SATA",max_size_bytes=MAX_SINGLE):
    """Sicherungsbytes testweise in anonyme temporäre NVMe-Datei zurückschreiben.

    Kein Produktiv-Restore: keine Zielpfade der Originale, keine persistierte
    Datei, keine Metadaten- oder Programmfunktionsprüfung. Datenträger sind
    ausschließlich die bestehenden, zuvor frisch gehashten Sicherungen.
    """
    expected_size=entry["bytes"]
    allowed_roles=("Toshiba_SATA","SanDisk_RO","WD1003")
    if (not 0<max_size_bytes<=8*1024*1024 or
            not 0<expected_size<=max_size_bytes or
            source_role not in allowed_roles or source_role not in media):
        return {"status":"RESTORE_NOT_ELIGIBLE","bytes":0}
    m=media[source_role]
    if source_role=="SanDisk_RO" and not m.get("read_only"):
        return {"status":"RESTORE_NOT_ELIGIBLE","bytes":0}
    restore_dir=Path(reports)
    if not restore_dir.is_dir() or restore_dir.is_symlink():
        return {"status":"RESTORE_PRIVATE_DIR_UNAVAILABLE","bytes":0}
    try:
        if (restore_dir.stat().st_mode & 0o077)!=0 or             restore_dir.stat().st_dev==m["device"]:
            return {"status":"RESTORE_MEDIA_SEPARATION_FAILED","bytes":0}
    except OSError:
        return {"status":"RESTORE_PRIVATE_DIR_UNAVAILABLE","bytes":0}
    target=entry["destinations"][source_role]
    if not within(target,m["root"]) or not no_link_dir(m["root"]):
        return {"status":"RESTORE_SOURCE_REJECTED","bytes":0}
    src_fd=None
    written=0
    try:
        st=os.lstat(target)
        if not stat.S_ISREG(st.st_mode) or st.st_size!=expected_size:
            raise ValueError("COPY_SIZE_CHANGED")
        src_fd,pre=enrich.open_checked(m["root"],target,m["device"],
                                       expected_size,st.st_mtime_ns)
        identity=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        if identity(st)!=identity(pre):
            raise ValueError("COPY_CHANGED_PRE_READ")
        with tempfile.TemporaryFile(mode="w+b",dir=restore_dir) as restored:
            os.fchmod(restored.fileno(),0o600)
            direct_hash=hashlib.sha256()
            while written<expected_size:
                if time.monotonic()>=deadline:raise TimeoutError("RESTORE_TIME")
                part=os.read(src_fd,min(256*1024,expected_size-written))
                if not part:raise ValueError("COPY_SHORT_READ")
                direct_hash.update(part)
                restored.write(part)
                written+=len(part)
            if os.read(src_fd,1):
                raise ValueError("COPY_GREW")
            if identity(os.fstat(src_fd))!=identity(pre):
                raise ValueError("COPY_CHANGED_DURING_READ")
            restored.flush()
            os.fsync(restored.fileno())
            restored.seek(0)
            final_hash=hashlib.sha256()
            counted=0
            while True:
                if time.monotonic()>=deadline:raise TimeoutError("RESTORE_TIME")
                part=restored.read(256*1024)
                if not part:break
                counted+=len(part)
                final_hash.update(part)
            if (counted!=expected_size or
                direct_hash.hexdigest()!=entry["sha256"] or
                final_hash.hexdigest()!=entry["sha256"]):
                return {"status":"RESTORED_HASH_MISMATCH","bytes":written}
        return {"status":"TEMPORARY_FILE_RESTORED_AND_REHASHED",
                "bytes":written,"at":timestamp(),"source_role":source_role,
                "restored_persistently":False,"source_unchanged":True,
                "copy_path":str(target),"copy_uuid":m.get("uuid"),
                "copy_sha256":entry["sha256"],
                "copy_fingerprint":list(identity(pre))}
    except (OSError,ValueError,TimeoutError) as exc:
        return {"status":"RESTORE_NOT_VERIFIED_"+type(exc).__name__,
                "bytes":written}
    finally:
        if src_fd is not None:os.close(src_fd)


def current_p0(db, *, scope_roots=None):
    scope_sql = "" if scope_roots is None else (
        " AND f.root IN (" + ",".join("?" for _ in scope_roots) + ")")
    rows=db.execute("""
        SELECT f.path,f.root,f.size,f.category,s.device,f.mtime_ns
        FROM files f JOIN scopes s ON f.root=s.root AND
              f.generation=s.generation
        WHERE f.size>0 AND f.size<=?
    """ + scope_sql + " ORDER BY f.size,f.path",
        (MAX_SINGLE,) + (() if scope_roots is None else tuple(scope_roots))).fetchall()
    out=[]
    for path,root,size,category,device,mtime in rows:
        prio,_=protection.classify(path,root,category)
        if prio=="P0":
            out.append({"path":path,"root":root,"bytes":size,
                        "device":device,"mtime_ns":mtime})
    return out


def current_p0_scope(db, *, scope_roots=None):
    """Zähler erklären, warum in kleiner Probe nicht alle P0 drankommen."""
    counts={"total":0,"eligible_within_2mib":0,"empty":0,
            "too_large_for_small_pilot":0}
    scope_sql = "" if scope_roots is None else (
        " WHERE f.root IN (" + ",".join("?" for _ in scope_roots) + ")")
    for path,root,size,category in db.execute("""
            SELECT f.path,f.root,f.size,f.category FROM files f
            JOIN scopes s ON s.root=f.root AND f.generation=s.generation
            """ + scope_sql, () if scope_roots is None else tuple(scope_roots)):
        if protection.classify(path,root,category)[0]!="P0":
            continue
        counts["total"]+=1
        if size==0:counts["empty"]+=1
        elif size>MAX_SINGLE:counts["too_large_for_small_pilot"]+=1
        else:counts["eligible_within_2mib"]+=1
    return counts


def audit(db, *, reports=REPORTS, media=None,
          max_current=MAX_CURRENT, max_archives=MAX_ARCHIVE,
          budget_bytes=DEFAULT_BUDGET, seconds=35, scope_roots=None):
    if not 0<=max_current<=12 or not 0<=max_archives<=4 or not 1<=seconds<=60:
        raise ValueError("Invalid audit bounds")
    if not 1<=budget_bytes<=96*1024*1024:
        raise ValueError("Invalid byte budget")
    media=verify_media() if media is None else media
    deadline=time.monotonic()+seconds
    index=manifest_records(reports=reports,verified=media)
    known=defaultdict(list)
    for item in index:
        known[(item["bytes"],item["sha256"])].append(item)
    current=[]
    archive=[]
    bytes_remaining=budget_bytes
    for item in current_p0(db,scope_roots=scope_roots)[:max_current]:
        out={"source":item["path"],"bytes":item["bytes"],
             "status":"NOT_VERIFIED","confirmed_copies":[]}
        if item["root"] not in tuple(_SITE["audit_roots"]):
            out["status"]="UNRECOGNIZED_SCOPE"
        elif "NVMe_OS" not in media or item["device"]!=media["NVMe_OS"]["device"]:
            out["status"]="SOURCE_MEDIA_IDENTITY_CHANGED"
        elif bytes_remaining<item["bytes"] or time.monotonic()>=deadline:
            out["status"]="BUDGET_SKIPPED"
        else:
            try:
                sha,fp=checked_digest(item["path"],item["root"],
                                      item["bytes"],deadline,item["device"])
                bytes_remaining-=item["bytes"]
                out["source_sha256"]=sha
                out["source_fingerprint"]=fp
                out["at"]=timestamp()
                matches=known.get((item["bytes"],sha),[])
                if not matches:
                    out["status"]="NO_MATCH_IN_ALLOWED_HISTORICAL_MANIFESTS"
                else:
                    # Keine Löschung/Backup-Freigabe selbst bei einem Treffer.
                    item_match=matches[0]
                    proof=proof_existing(item_match,media,deadline,bytes_remaining)
                    bytes_remaining-=proof.get("bytes_read",0)
                    out["status"]=proof["status"]
                    out["archive_proof"]=proof
                    out["archived_manifest"]=item_match["manifest"]
            except (OSError,ValueError,TimeoutError) as exc:
                out["status"]="NOT_VERIFIED_"+type(exc).__name__
        current.append(out)
    # Wöchentlich verschiedene Kandidaten aus den bereits abgelegten
    # Schutzmanifesten auswählen: nicht dieselben zwei Dateien endlos testen.
    manifest_groups=defaultdict(list)
    for item in index:
        prio,_=protection.classify(item["source"],item["source_root"],"Dokumente")
        if prio=="P0":
            manifest_groups[item["manifest"]].append(item)
    week_number=int(datetime.now(timezone.utc).strftime("%G%V"))
    preferred = list(MANIFESTS)
    preferred.sort(key=lambda name: (0 if "wichtig" in name else
                        1 if "dokumente" in name else 2, name))
    for name in preferred:
        if len(archive)>=max_archives or time.monotonic()>=deadline:
            break
        entries=sorted(manifest_groups.get(name,[]),key=lambda x:(x["bytes"],x["source"]))
        if not entries:
            continue
        for offset in range(len(entries)):
            item=entries[(week_number+offset)%len(entries)]
            needed=3*item["bytes"]
            if needed>bytes_remaining:
                continue
            proof=proof_existing(item,media,deadline,bytes_remaining)
            bytes_remaining-=proof.get("bytes_read",0)
            restored={"status":"NOT_ATTEMPTED_NO_FRESH_BACKUP_PROOF","bytes":0}
            if (proof["status"]=="FRESH_THREE_MEDIA_SHA256_MATCH_USB_UNQUALIFIED"
                    and bytes_remaining>=2*item["bytes"]):
                restored=temp_restore_from_toshiba(item,media,deadline,reports=reports)
                bytes_remaining-=2*restored.get("bytes",0)
            archive.append({"source":item["source"],"manifest":item["manifest"],
                            "bytes":item["bytes"],"proof":proof,"temp_restore":restored})
            break
    return {"generated_utc":timestamp(),"policy":GUARD,
        "limits":{"max_current_p0":max_current,"max_archive_p0":max_archives,
                  "max_single_file_bytes":MAX_SINGLE,
                  "total_budget_bytes":budget_bytes,"seconds":seconds},
        "media_roles_checked":{k:{"uuid":v["uuid"],"role":v["role"]}
                                for k,v in media.items()},
        "current_p0_checked":current,"archived_p0_samples":archive,
        "current_p0_scope":current_p0_scope(db,scope_roots=scope_roots),
        "metadata_scope_roots":None if scope_roots is None else list(scope_roots),
        "counts":{"current":dict(Counter(v["status"] for v in current)),
                  "archive":dict(Counter(v["proof"]["status"] for v in archive)),
                  "temp_restore":dict(Counter(v["temp_restore"]["status"] for v in archive))},
        "total_bytes_read_estimate":budget_bytes-bytes_remaining,
        "backup_approved":False,"deletion_approved":False,
        "migration_approved":False,
        "limitations":[
            "Nachweis bezieht sich nur auf exakt genannte Dateien und den Prüfzeitpunkt",
            "USB WD20EARX ist kein qualifiziertes alleiniges Langzeitbackup",
            "Alte Manifeste werden durch neue Quellen-/Ziel-Hashes stichprobenweise überprüft",
            "Keine Übereinstimmung in ausgewählten Manifesten beweist NICHT, dass keine Sicherung existiert",
            "Ungeprüfte P0-Dateien bleiben ungeprüft; kein umfassender WD30-/USB-Scan",
            "Temporäre Inhalt-Restoreproben sind KEIN produktiver Full-Restore oder Backup-Approval"
        ]}


def write_report(result, reports=REPORTS):
    root=Path(reports)
    protection.atomic_private(root/"schutzkopien_stichprobe.json",
        json.dumps(result,ensure_ascii=False,indent=2))
    def rows(collection, key):
        return "".join("<tr><td>"+html.escape(Path(x["source"]).name)+
            "</td><td>"+html.escape(x[key] if key=="status" else
              x["proof"]["status"])+
            "</td></tr>" for x in collection)
    page=("""<!doctype html><html lang="de"><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>JoData - Sicherungs-Stichproben</title>
    <style>body{max-width:950px;margin:2em auto;padding:0 1em;font:15px/1.5 system-ui}
    table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:8px;
    border-bottom:1px solid #aaa;word-break:break-word}</style>
    <h1>JoData - gezielte Wiederlese-Stichproben</h1>
    <p><strong>Keine Backup-, Migrations- oder Löschfreigabe.</strong>
    Ergebnisse gelten nur für die geprüften Dateien am angegebenen Tag.
    Die USB-Kopie ist weiterhin kein qualifiziertes alleiniges Langzeitbackup.</p>"""
    "<p>Prüfzeit (UTC): "+html.escape(result["generated_utc"])+
    "</p><p>Aktuelle P0 insgesamt: "+str(result.get("current_p0_scope",{}).get("total","?"))+
    ", innerhalb dieser Stichprobe: "+str(len(result["current_p0_checked"]))+
    ". Zu große Dateien bleiben für einen gesonderten, freizugebenden Prüflauf vorgemerkt.</p>"+
    "<h2>Aktuelle P0-Dateien</h2><table><tr><th>Datei</th><th>Nachweis</th></tr>"+
    rows(result["current_p0_checked"],"status")+
    "</table><h2>Historische P0-Schutzdateien</h2><table><tr><th>Datei</th>"
    "<th>Frischer Wiederlese-Beleg</th></tr>"+
    rows(result["archived_p0_samples"],"proof")+
    "</table><p>Temporäre Dateiinhalt-Restoreproben erfolgreich: "+str(
    result.get("counts",{}).get("temp_restore",{}).get("TEMPORARY_FILE_RESTORED_AND_REHASHED",0))+
    ". Die zurückgeschriebenen Daten wurden erneut vom temporären NVMe-Prüfobjekt gelesen; "
    "das Prüfobjekt wurde beim Schließen verworfen.</p>"+
    "<p><a href='schutzprioritaeten.html'>Schutzprioritäten</a> · "+
    "<a href='autopilot.html'>JoData-Hauptansicht</a></p></html>")
    protection.atomic_private(root/"schutzkopien_stichprobe.html",page)


def main(argv=None):
    from autopilot import DEFAULT_ROOTS
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--current",type=int,default=MAX_CURRENT)
    parser.add_argument("--archive",type=int,default=MAX_ARCHIVE)
    parser.add_argument("--seconds",type=int,default=35)
    parser.add_argument("--mib",type=int,default=24)
    args=parser.parse_args(argv)
    if args.mib<1 or args.mib>96:
        parser.error("Budget 1..96 MiB")
    REPORTS.mkdir(mode=0o700,exist_ok=True,parents=True)
    with LOCK.open("a+") as handle:
        os.fchmod(handle.fileno(),0o600)
        try:
            fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            print(json.dumps({"state":"ALREADY_RUNNING"}))
            return 0
        # Vorhandenen SQLite-Index nur lesend öffnen, kein neuer Indexlauf.
        path=REPORTS/"autopilot.sqlite3"
        uri="file:"+str(path)+"?mode=ro"
        with sqlite3.connect(uri,uri=True) as db:
            result=audit(db,max_current=args.current,max_archives=args.archive,
                budget_bytes=args.mib*1024*1024,seconds=args.seconds,
                scope_roots=DEFAULT_ROOTS)
        write_report(result)
    print(json.dumps({"state":"OK","policy":GUARD,"counts":result["counts"],
                      "bytes_read_estimate":result["total_bytes_read_estimate"],
                      "backup_approved":False},ensure_ascii=False))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
