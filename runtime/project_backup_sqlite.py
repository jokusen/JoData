"""Large SQLite exports in separately bounded capture/check/restore ticks."""
from contextlib import closing
import hashlib
import os
from pathlib import Path
import re
import sqlite3
import tempfile
import time
import uuid
import project_backup_jobs as jobs
import project_backup_store as cas


def run(source,target,progress,seconds=65,*,max_snapshot_bytes=None):
    source=cas._physical(Path(source));target=cas._private_dir(target)
    deadline=time.monotonic()+seconds
    def bounded():
        if time.monotonic()>deadline:raise TimeoutError('SQLite phase budget')
    if progress.get('phase') not in ('check','restore'):
        initial=source.stat();temp=target/('.capture-'+uuid.uuid4().hex+'.sqlite3')
        try:
            with temp.open('xb') as f:os.chmod(temp,0o600)
            with closing(sqlite3.connect(source.as_uri()+'?mode=ro',uri=True,timeout=2)) as src:
                if max_snapshot_bytes is not None and src.execute('PRAGMA journal_mode').fetchone()[0].lower() == 'wal':
                    raise ValueError('V6_LARGE_WAL_HOST_ADMISSION_REQUIRED')
                page_size = src.execute('PRAGMA page_size').fetchone()[0]
                def check_growth(status, remaining, total):
                    bounded()
                    if max_snapshot_bytes is not None and total*page_size > max_snapshot_bytes:
                        raise ValueError('SQLite snapshot grew past admitted size')
                with closing(sqlite3.connect(temp)) as dst:
                    src.backup(dst,pages=4096 if max_snapshot_bytes is None else 128,progress=check_growth,sleep=0.01)
                if max_snapshot_bytes is not None and src.execute('PRAGMA journal_mode').fetchone()[0].lower() == 'wal':
                    raise ValueError('V6_LARGE_WAL_HOST_ADMISSION_REQUIRED')
            if max_snapshot_bytes is not None and temp.stat().st_size > max_snapshot_bytes:
                raise ValueError('SQLite snapshot exceeded admitted size')
            if (source.stat().st_dev,source.stat().st_ino)!=(initial.st_dev,initial.st_ino):raise ValueError('database identity changed')
            sha=jobs.digest(temp,deadline);final=target/(sha+'.sqlite3')
            if final.exists():
                if jobs.digest(final,deadline)!=sha:raise ValueError('existing copy corrupt')
            else:os.link(temp,final)
            return 'CONTINUE',{'phase':'check','file':final.name,'sha256':sha,'bytes':initial.st_size,
                               'source':str(source),'source_snapshot_unix':time.time(),'local_only':True}
        finally:temp.unlink(missing_ok=True)
    name=progress.get('file','')
    if not re.fullmatch(r'[0-9a-f]{64}\.sqlite3',name) or name[:64]!=progress.get('sha256'):raise ValueError('invalid pending export')
    snapshot=cas._physical(target/name)
    if progress['phase']=='check':
        initial=cas._identity(snapshot.stat())
        with closing(sqlite3.connect(snapshot.as_uri()+'?mode=ro',uri=True)) as db:
            db.set_progress_handler(lambda:int(time.monotonic()>deadline),10000)
            if db.execute('pragma quick_check').fetchall()!=[('ok',)]:raise ValueError('snapshot quick_check failed')
        if initial!=cas._identity(snapshot.stat()):raise ValueError('pending snapshot changed')
        return 'CONTINUE',{**progress,'phase':'restore','sqlite_check_mode':'quick_check'}
    initial=cas._identity(snapshot.stat())
    with tempfile.TemporaryDirectory(prefix='restore-',dir=target) as tmp:
        restored=Path(tmp)/'database.sqlite3';observed=hashlib.sha256();size=0
        with snapshot.open('rb') as src,restored.open('xb') as dst:
            os.chmod(restored,0o600)
            while chunk:=src.read(1024**2):
                bounded();size+=len(chunk)
                if size>initial[2]:raise ValueError('snapshot grew past admitted size')
                observed.update(chunk);dst.write(chunk)
            dst.flush();os.fsync(dst.fileno())
        if observed.hexdigest()!=progress['sha256'] or size!=initial[2] or initial!=cas._identity(snapshot.stat()):raise ValueError('pending export hash mismatch')
        if jobs.digest(restored,deadline)!=progress['sha256']:raise ValueError('restored database hash mismatch')
        with closing(sqlite3.connect(restored.as_uri()+'?mode=ro',uri=True)) as db:db.execute('select count(*) from sqlite_schema').fetchall()
    return 'DONE',{**progress,'phase':'done','bytes':snapshot.stat().st_size,'integrity_verified':True,
                   'restore_verified':True,'verified_unix':time.time()}
