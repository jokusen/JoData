"""Read-only, conservative peak admission for existing database backup jobs."""
from contextlib import closing
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess

GIB=1024**3
MIB=1024**2
STORE_CEILING=20*GIB-1536*MIB
DISK_RESERVE=15*GIB
OVERHEAD=8*MIB

def integer(value):
    if type(value) is not int or value<0:
        raise ValueError("invalid capacity quantity")
    return value

def plan(used,free,peak):
    used,free,peak=map(integer,(used,free,peak))
    return dict(allowed=used+peak<=STORE_CEILING and free>=DISK_RESERVE+peak,
                store_used_bytes=used,store_ceiling_bytes=STORE_CEILING,
                additional_peak_bytes=peak,
                store_shortfall_bytes=max(0,used+peak-STORE_CEILING),
                disk_shortfall_bytes=max(0,DISK_RESERVE+peak-free))

def admission(store,home,peak):
    store=Path(store);home=Path(home)
    if store.resolve()!=store or home.resolve()!=home:
        raise ValueError("capacity path identity")
    import project_backup_role as role
    if store == role.STORE:
        role.require(store)
        return role.capacity(store, 100*GIB, peak)
    used=int(subprocess.check_output(["du","-s","-B1",str(store)],text=True,timeout=10).split()[0]) if store.exists() else 0
    return plan(used,shutil.disk_usage(home).free,peak)

def logical_size(source):
    source=Path(source)
    if source.resolve()!=source or not stat.S_ISREG(source.lstat().st_mode):
        raise ValueError("SQLite source identity")
    with closing(sqlite3.connect(source.as_uri()+"?mode=ro",uri=True,timeout=1)) as db:
        db.execute("PRAGMA query_only=ON")
        pages=db.execute("PRAGMA page_count").fetchone()[0]
        size=db.execute("PRAGMA page_size").fetchone()[0]
    return max(source.stat().st_size,integer(pages)*integer(size))

def capture_peak(source,target,progress,*,logical=None):
    phase=progress.get("phase")
    if phase in ("check","restore"):
        name=progress.get("file","")
        if not isinstance(name,str) or not re.fullmatch(r"[0-9a-f]{64}\.sqlite3",name) or name[:64]!=progress.get("sha256"):
            raise ValueError("pending export identity")
        snapshot=Path(target)/name
        if snapshot.resolve()!=snapshot or not stat.S_ISREG(snapshot.lstat().st_mode):
            raise ValueError("pending snapshot identity")
        return OVERHEAD if phase=="check" else snapshot.stat().st_size+OVERHEAD
    size=logical_size(source) if logical is None else integer(logical)
    # A newly retained snapshot and its separate verification copy; reserve
    # one extra copy for the small single-tick capture path.
    return size*(3 if size<=128*MIB else 2)+OVERHEAD

def project_peak(max_bytes):
    # Capture and restore share one slice byte counter. Allow for atomic
    # checkpoint replacement, publication and filesystem metadata as well.
    return integer(max_bytes)+96*MIB

def layout_peak(entries,limit=32*MIB):
    # The layout producer chunks each distinct oversized original once.
    # Never assume that unverified chunks are already available.
    limit=integer(limit)
    if not limit:
        raise ValueError('invalid chunk limit')
    sizes={}
    for row in entries:
        sha=row['sha256']
        size=integer(row['size'])
        if not isinstance(sha,str) or not re.fullmatch('[0-9a-f]{64}',sha):
            raise ValueError('invalid object digest')
        if sizes.setdefault(sha,size)!=size:
            raise ValueError('conflicting digest size')
    return sum(size for size in sizes.values() if size>limit)+96*MIB

def archive_peak(size):
    size=integer(size)
    # gzip expansion allowance and a possible full second set of chunks.
    # This is conservative planning, not a measured compression ratio.
    upper=size+(size+99)//100+MIB
    return upper*(2 if upper>128*MIB else 1)+OVERHEAD

def wait_result(progress,result):
    return "WAIT_RESOURCES",{**progress,"reason":"Prognostizierter Spitzenbedarf passt nicht ins Speicherbudget",
                              "capacity_plan":result}
