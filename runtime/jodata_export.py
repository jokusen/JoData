"""Owned CSV staging and bounded housekeeping. Linux only."""
from contextlib import contextmanager
import ctypes
import hashlib
import fcntl
from itertools import islice
import os
from pathlib import Path
import re
import stat
import subprocess
import time
import uuid

STAGING = ".jodata-csv-staging"
NAMES = re.compile(r"export-[0-9a-f]{32}\.ready")
HEADER = b"Quelldatei,Inventarbereich,Prioritaet,Pruefgrund,Groesse_Bytes,Schutzbelegstatus"
MIN_AGE = 86400
MAX_TOTAL = 512 * 1024**2
MAX_FILES = 12
MAX_SCAN = 64
MAX_DIRECTORY_ENTRIES = 4096
PAGE_SECONDS = 15
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

@contextmanager
def export_lock(reports):
    fd = os.open(reports, DIR_FLAGS)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield fd
    finally:
        os.close(fd)

def stage_fd(parent, *, create=False):
    if create:
        try:
            os.mkdir(STAGING,0o700,dir_fd=parent)
        except FileExistsError:
            pass
    fd = os.open(STAGING,DIR_FLAGS,dir_fd=parent)
    st = os.fstat(fd)
    if st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)!=0o700 or st.st_dev!=os.fstat(parent).st_dev:
        os.close(fd)
        raise ValueError("Unexpected staging directory identity")
    return fd

def publish(stream, parent, name):
    """Link only the completed, fsynced anonymous inode, then atomically switch the export."""
    stage = stage_fd(parent,create=True)
    temporary = f"export-{uuid.uuid4().hex}.ready".encode()
    try:
        libc = ctypes.CDLL(None,use_errno=True)
        source = f"/proc/self/fd/{stream.fileno()}".encode()
        if libc.linkat(-100,source,stage,temporary,0x400)!=0:  # AT_FDCWD, AT_SYMLINK_FOLLOW
            error = ctypes.get_errno()
            raise OSError(error,os.strerror(error))
        try:
            os.replace(temporary,name,src_dir_fd=stage,dst_dir_fd=parent)
        finally:
            try:
                os.unlink(temporary,dir_fd=stage)
            except FileNotFoundError:
                pass
        os.fsync(stage)
        os.fsync(parent)
    finally:
        os.close(stage)

def unused(path):
    try:
        proc = subprocess.run(["lsof","-nP","--",str(path)],capture_output=True,timeout=3)
        return proc.returncode==1 and not proc.stdout and not proc.stderr
    except (OSError,subprocess.SubprocessError):
        return False

def identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns, info.st_nlink, info.st_blocks)


def record_intent(queue, name, info):
    binding = hashlib.sha256(repr((name, identity(info))).encode()).hexdigest()
    with queue:
        return queue.execute(
            "INSERT INTO csv_cleanup_log(started_ns,identity,allocated,outcome) "
            "VALUES(?,?,?,'PENDING')",
            (time.time_ns(), binding, info.st_blocks*512)).lastrowid


def record_result(queue, entry, outcome):
    with queue:
        changed = queue.execute(
            "UPDATE csv_cleanup_log SET finished_ns=?,outcome=? "
            "WHERE id=? AND outcome='PENDING'", (time.time_ns(), outcome, entry))
        if changed.rowcount != 1:
            raise RuntimeError("CSV_JOURNAL_CONFLICT")


def cleanup(reports, *, queue, clock=time.time, cursor=None):
    """Bounded sweep of the existing private, producer-owned CSV staging area.

    The scheduler may resume at the last inspected filename. A cursor only
    affects enumeration, never the existing ownership/content/use checks.
    New entries inserted behind the cursor are seen on the next daily sweep.
    """
    result = {"removed":0,"allocated_bytes":0,"reclaimed_bytes":0,
              "scanned":0,"next_cursor":None,"more":False}
    if cursor is not None and (type(cursor) is not str or not NAMES.fullmatch(cursor)):
        raise ValueError("Invalid export cleanup cursor")
    if (queue is None or queue.in_transaction
            or queue.execute("PRAGMA synchronous").fetchone()[0] < 2):
        return {**result, "blocked": "DURABLE_QUEUE_REQUIRED"}
    pending = queue.execute(
        "SELECT id FROM csv_cleanup_log WHERE outcome='PENDING'").fetchone()
    if pending:
        return {**result, "blocked": "CSV_RECONCILIATION_REQUIRED", "intent": pending[0]}
    if not (Path(reports)/STAGING).exists():
        return result
    with export_lock(reports) as parent:
        fd = stage_fd(parent)
        try:
            fs = os.fstatvfs(parent)
            before = fs.f_bavail*fs.f_frsize
            with os.scandir(fd) as entries:
                raw = [entry.name for entry in islice(entries, MAX_DIRECTORY_ENTRIES+1)]
            if len(raw)>MAX_DIRECTORY_ENTRIES:
                return {**result,"blocked":"STAGING_DIRECTORY_LIMIT"}
            names=sorted(n for n in raw if NAMES.fullmatch(n)
                         and (cursor is None or n>cursor))
            deadline=time.monotonic()+PAGE_SECONDS
            for name in names:
                if (result["removed"]>=MAX_FILES or result["scanned"]>=MAX_SCAN
                        or (result["scanned"] and time.monotonic()>=deadline)):
                    result["more"]=True
                    break
                result["scanned"]+=1
                result["next_cursor"]=name
                try:
                    info=os.stat(name,dir_fd=fd,follow_symlinks=False)
                    if (not stat.S_ISREG(info.st_mode) or info.st_dev!=os.fstat(fd).st_dev
                            or info.st_uid!=os.getuid() or info.st_nlink!=1
                            or clock()-info.st_mtime<MIN_AGE
                            or result["allocated_bytes"]+info.st_blocks*512>MAX_TOTAL):
                        continue
                    file=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
                    with os.fdopen(file,"rb") as stream:
                        if os.fstat(stream.fileno())!=info or stream.readline(256).strip()!=HEADER:
                            continue
                    if not unused(Path(reports)/STAGING/name):
                        continue
                    current=os.stat(name,dir_fd=fd,follow_symlinks=False)
                    if identity(current) != identity(info):
                        continue
                except FileNotFoundError:
                    continue
                entry = record_intent(queue, name, info)
                # Recheck use and identity after the durable commit. Any
                # ambiguous failure from unlink onward leaves PENDING intact.
                try:
                    idle = unused(Path(reports)/STAGING/name)
                    current = os.stat(name, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    idle = False
                if not idle or identity(current) != identity(info):
                    record_result(queue, entry, "SKIPPED")
                    continue
                os.unlink(name, dir_fd=fd)
                os.fsync(fd)
                record_result(queue, entry, "REMOVED")
                result["removed"] += 1
                result["allocated_bytes"] += info.st_blocks*512
            if not result["more"]:
                result["next_cursor"]=None
            fs=os.fstatvfs(parent)
            result["reclaimed_bytes"]=min(result["allocated_bytes"],max(0,fs.f_bavail*fs.f_frsize-before))
        finally:
            os.close(fd)
    return result
