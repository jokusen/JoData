#!/usr/bin/env python3
"""JoData v1.3 – einmalige, streng begrenzte Bereinigung ALTER rebuildbarer Caches.

Keine automatischen Löschungen, außer mit --execute und ausschließlich nach
ausdrücklicher Benutzereinwilligung. Weder Codex/Puppeteer/Chrome noch Projekt-
Dateien, Daten oder Sicherungen werden angefasst. Keine Timer-Anbindung.
"""
import argparse
import html
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import stat
import subprocess

import protection

from jodata_core.site_config import local as _site_config
_SITE = _site_config()
_WORKER = _SITE["worker"]

CACHE=Path((_WORKER["cache_root"]))
REPORTS=Path((_WORKER["reports"]))
ALLOWED=("appstream","kio_http","systemsettings","discover","discoverupdate")
MIN_AGE_DAYS=7
POLICY="ONE_TIME_EXPLICIT_APPROVAL_OLD_REBUILDABLE_CACHE_ONLY"
FOLDER_OPEN_FLAGS=os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os,"O_CLOEXEC",0)
FILE_OPEN_FLAGS=os.O_RDONLY | os.O_NOFOLLOW | getattr(os,"O_CLOEXEC",0)


def scan_and_clean(cache_root, names=ALLOWED, *, execute=False,
                   max_files=5000, min_age_days=MIN_AGE_DAYS, now=None):
    """All recursive operations stay beneath validated directory descriptors."""
    if any(n not in ALLOWED for n in names):
        raise ValueError("Not a whitelisted disposable cache")
    if not 1<=max_files<=5000 or not 7<=min_age_days<=365:
        raise ValueError("Unsafe cache bound")
    now=datetime.now(timezone.utc).timestamp() if now is None else now
    if cache_root.is_symlink() or not cache_root.is_dir():
        raise ValueError("Cache root must be a real directory")
    base_dev=os.stat(cache_root,follow_symlinks=False).st_dev
    rootfd=os.open(cache_root,FOLDER_OPEN_FLAGS)
    count=0
    output=[]
    cutoff=now-min_age_days*86400

    def folder_walk(fd,path,device,record):
        nonlocal count
        if count>=max_files:return
        try:
            entries=sorted(os.listdir(fd))
        except OSError:
            record["errors"]+=1;return
        for name in entries:
            if count>=max_files:
                record["cap_reached"]=True
                break
            try:
                before=os.stat(name,dir_fd=fd,follow_symlinks=False)
                if before.st_dev!=device or before.st_uid!=os.getuid():
                    record["not_owned_or_other_device"]+=1
                    continue
                if stat.S_ISDIR(before.st_mode):
                    childfd=os.open(name,FOLDER_OPEN_FLAGS,dir_fd=fd)
                    try:
                        current=os.fstat(childfd)
                        if (current.st_dev,current.st_ino)!=(before.st_dev,before.st_ino):
                            record["errors"]+=1;continue
                        folder_walk(childfd,path/name,device,record)
                    finally:
                        os.close(childfd)
                    if execute:
                        try:
                            # Remove only empty directories after sweeping. Never base cache.
                            os.rmdir(name,dir_fd=fd)
                            record["empty_dirs_removed"]+=1
                        except OSError:
                            pass
                    continue
                if not stat.S_ISREG(before.st_mode):
                    record["symlink_or_special_skipped"]+=1
                    continue
                if before.st_nlink!=1 or before.st_mtime>cutoff:
                    record["newer_or_linked_skipped"]+=1
                    continue
                if execute:
                    # Check file descriptor identity + exact directory entry
                    # immediately before unlink; never follow symlinks.
                    filefd=os.open(name,FILE_OPEN_FLAGS,dir_fd=fd)
                    try:
                        opened=os.fstat(filefd)
                        last=os.stat(name,dir_fd=fd,follow_symlinks=False)
                        fields=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,
                                         s.st_ctime_ns,s.st_nlink,s.st_uid)
                        if (fields(opened)!=fields(before) or fields(last)!=fields(before)
                                or not stat.S_ISREG(last.st_mode)):
                            record["changed_skipped"]+=1
                            continue
                        os.unlink(name,dir_fd=fd)
                    finally:
                        os.close(filefd)
                    record["deleted_file_count"]+=1
                    record["allocated_bytes_removed_estimate"]+=before.st_blocks*512
                else:
                    record["planned_file_count"]+=1
                    record["planned_allocated_bytes"]+=before.st_blocks*512
                count+=1
            except (FileNotFoundError,PermissionError,OSError):
                record["errors"]+=1

    try:
        for name in names:
            record={"cache":name,"planned_file_count":0,"planned_allocated_bytes":0,
                    "deleted_file_count":0,"allocated_bytes_removed_estimate":0,
                    "symlink_or_special_skipped":0,"newer_or_linked_skipped":0,
                    "not_owned_or_other_device":0,"changed_skipped":0,
                    "empty_dirs_removed":0,"errors":0,"cap_reached":False}
            try:
                fd=os.open(name,FOLDER_OPEN_FLAGS,dir_fd=rootfd)
                try:
                    st=os.fstat(fd)
                    if st.st_dev!=base_dev or st.st_uid!=os.getuid():
                        record["not_owned_or_other_device"]+=1
                    else:
                        folder_walk(fd,cache_root/name,base_dev,record)
                finally:
                    os.close(fd)
            except FileNotFoundError:
                record["not_present"]=True
            output.append(record)
    finally:
        os.close(rootfd)
    return output


def files_open_beneath(folder):
    """Fail closed when lsof is unavailable or inspection times out."""
    try:
        p=subprocess.run(["lsof","-nP","+D",str(folder)],capture_output=True,
                         timeout=18,check=False)
        if p.returncode==0:return True,"OPEN_FILES"
        if p.returncode==1 and not p.stdout:return False,"NO_OPEN_FILES"
        return True,"INSPECTION_FAILED"
    except (OSError,subprocess.SubprocessError):
        return True,"INSPECTION_UNAVAILABLE"


def write_html_report(out, reports=REPORTS):
    items="".join("<tr><td>"+html.escape(r["cache"])+"</td><td>"+
       str(r["deleted_file_count"])+"</td><td>"+
       f'{r["allocated_bytes_removed_estimate"]/1048576:.1f} MiB'+"</td></tr>"
       for r in out["sections"])
    page=("""<!doctype html><html lang="de"><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>JoData – einmalige Cachebereinigung</title>
    <style>body{max-width:980px;margin:2em auto;padding:0 1em;
    font:15px/1.5 system-ui}td,th{padding:8px;border-bottom:1px solid #8886;
    text-align:left}table{width:100%;border-collapse:collapse}</style>
    <h1>JoData: Einmalige sichere Cachebereinigung</h1>
    <p>Keine automatische Wiederholung, keine Projektdaten, Originale,
    Sicherungen, Codex-Laufzeiten, Puppeteer oder Chrome-Caches gelöscht.</p>"""+
    "<p>Stand UTC: "+html.escape(out["created_utc"])+
    ". Entfernte Dateien: "+str(out["total_removed_file_count"])+
    ". Tatsächlich zusätzlicher freier NVMe-Speicher: <strong>"+
    f'{out["actually_newly_available_bytes"]/1048576:.1f} MiB'+
    "</strong>.</p><table><tr><th>Neuerzeugbarer Cache</th><th>Dateien</th>"+
    "<th>Freigegebene Blöcke ungefähr</th></tr>"+items+"</table>"+
    "<p><a href='zentrale.html'>JoData-Datenzentrale</a></p></html>")
    protection.atomic_private(Path(reports)/"cache_bereinigung_2026-11-16.html",page)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--execute",action="store_true")
    args=p.parse_args()
    if args.execute and CACHE!=Path((_WORKER["home"]+"/.cache")):
        raise SystemExit("Unexpected cache root")
    if os.getuid()!=1000 or not CACHE.is_dir():
        raise SystemExit("Expected user/cache root not present")
    if args.execute:
        # Active browser automation and Codex are deliberately excluded.
        for name in ALLOWED:
            active,why=files_open_beneath(CACHE/name)
            if active:
                raise SystemExit("Unsafe: "+name+" "+why+"; no files deleted")
    before=os.statvfs(CACHE)
    before_avail=before.f_bavail*before.f_frsize
    report=scan_and_clean(CACHE,execute=args.execute)
    after=os.statvfs(CACHE)
    after_avail=after.f_bavail*after.f_frsize
    out={
        "created_utc":datetime.now(timezone.utc).isoformat(),
        "policy":POLICY,"executed":args.execute,
        "base_root":str(CACHE),"allowed_subtrees":list(ALLOWED),
        "min_age_days":MIN_AGE_DAYS,
        "file_limit":5000,"sections":report,
        "total_removed_file_count":sum(x["deleted_file_count"] for x in report),
        "total_removed_allocated_bytes_estimate":
            sum(x["allocated_bytes_removed_estimate"] for x in report),
        "free_bytes_before":before_avail,
        "free_bytes_after":after_avail,
        "actually_newly_available_bytes":after_avail-before_avail,
        "source_user_projects_untouched":True,
        "codex_runtimes_untouched":True,
        "puppeteer_browsers_untouched":True,
        "chrome_cache_untouched":True,
        "music_photos_originals_and_backups_untouched":True,
        "other_cache_auto_cleanup_enabled":False,
    }
    REPORTS.mkdir(parents=True,exist_ok=True,mode=0o700)
    if args.execute:
        protection.atomic_private(REPORTS/"cache_bereinigung_2026-11-16.json",
                                  json.dumps(out,ensure_ascii=False,indent=2))
        write_html_report(out)
    print(json.dumps({
        "state":"OK","execute":args.execute,
        "affected_files":out["total_removed_file_count"],
        "allocated_bytes":out["total_removed_allocated_bytes_estimate"],
        "delta_available_bytes":out["actually_newly_available_bytes"],
        "sections":[{k:v[k] for k in ("cache","deleted_file_count",
             "planned_file_count","errors","changed_skipped","cap_reached")}
             for v in report]},ensure_ascii=False))


if __name__=="__main__":
    main()
