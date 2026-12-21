"""Candidate: independent deterministic gzip members; compatible with legacy concatenation.
No live database reads except through an isolated SQLite snapshot.
No removal of prior backup objects. No production scheduler integration.
"""
import gzip
import hashlib
import io
import os
from pathlib import Path
import re
import sqlite3
import tempfile
import time
from contextlib import closing
import project_backup_store as cas

BLOCK=8*1024**2
MIB=1024**2
MAX_SOURCE=4*1024**3
MAX_MEMBERS=4096

def need(ok,message):
    if not ok:raise ValueError(message)

def sha(raw):return hashlib.sha256(raw).hexdigest()

def member(raw):
    out=io.BytesIO()
    with gzip.GzipFile(fileobj=out,filename="",mode="wb",mtime=0,compresslevel=1) as f:f.write(raw)
    return out.getvalue()

def source_identity(source):
    source=cas._physical(Path(source))
    st=source.lstat()
    need(0<st.st_size<=MAX_SOURCE,"SOURCE_SIZE")
    return cas._identity(st)

def scan(source,*,seconds=65,block=BLOCK,existing=None,emit=None):
    """Hash and verify one block at a time; no complete intermediate gzip."""
    source=cas._physical(Path(source))
    need(type(block) is int and 4096<=block<=BLOCK,"BLOCK_LIMIT")
    ident=source_identity(source);deadline=time.monotonic()+seconds
    original=hashlib.sha256();stream_hash=hashlib.sha256()
    chunks=[];size=0;original_bytes=0;new_bytes=0;seen=set()
    with source.open("rb") as f:
        need(cas._identity(os.fstat(f.fileno()))==ident,"SOURCE_CHANGED")
        while raw:=f.read(block):
            need(time.monotonic()<deadline and len(chunks)<MAX_MEMBERS,"BUDGET")
            packed=member(raw)
            need(gzip.decompress(packed)==raw,"MEMBER_RESTORE")
            h=sha(packed);row=dict(sha256=h,size=len(packed))
            original.update(raw);stream_hash.update(packed)
            original_bytes+=len(raw);size+=len(packed);chunks.append(row)
            if h not in seen:
                if existing is None or not existing(row):new_bytes+=len(packed)
                seen.add(h)
            if emit is not None:emit(row,packed)
        need(cas._identity(os.fstat(f.fileno()))==ident,"SOURCE_CHANGED")
    need(source_identity(source)==ident and original_bytes==ident[2],"SOURCE_CHANGED")
    need(time.monotonic()<deadline,"BUDGET")
    return dict(sha256=stream_hash.hexdigest(),size=size,original_sha256=original.hexdigest(),
                original_bytes=original_bytes,chunks=chunks,new_object_bytes=new_bytes,
                block_bytes=block,source_identity=ident)

def verify_stream(objects,receipt,*,seconds=65):
    """Independent read of immutable members, complete concatenated and raw hashes."""
    deadline=time.monotonic()+seconds;raw_hash=hashlib.sha256();stream_hash=hashlib.sha256()
    size=raw_bytes=0
    need(0<len(receipt["chunks"])<=MAX_MEMBERS,"CHUNK_COUNT")
    for row in receipt["chunks"]:
        need(time.monotonic()<deadline,"BUDGET")
        h,n=row["sha256"],row["size"]
        need(isinstance(h,str) and re.fullmatch("[0-9a-f]{64}",h) is not None
             and type(n) is int and 0<n<=BLOCK+MIB,"MEMBER_ID")
        p=cas._physical(Path(objects)/h);st=p.stat()
        need(st.st_size==n,"MEMBER_SIZE")
        data=p.read_bytes()
        need(len(data)==n and sha(data)==h,"MEMBER_HASH")
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as z:raw=z.read(receipt["block_bytes"]+1)
        need(0<len(raw)<=receipt["block_bytes"],"MEMBER_EXPANSION")
        stream_hash.update(data);raw_hash.update(raw);size+=n;raw_bytes+=len(raw)
    need((stream_hash.hexdigest(),size,raw_hash.hexdigest(),raw_bytes)==
         (receipt["sha256"],receipt["size"],receipt["original_sha256"],receipt["original_bytes"]),"STREAM_RESTORE")
    need(time.monotonic()<deadline,"BUDGET")
    return True

def publish_members(source,objects,expected_sha,*,max_new_bytes,seconds=65,block=BLOCK):
    """Plan first; write only to specified fixture CAS, no receipt until readback.
    Unreferenced immutable objects may remain on interruption; never delete existing data.
    """
    objects=cas._physical(Path(objects))
    deadline=time.monotonic()+seconds
    def exists(row):
        p=objects/row["sha256"]
        if not p.exists():return False
        need(cas._digest(p)==(row["sha256"],row["size"]),"EXISTING_CORRUPT")
        return True
    plan=scan(source,seconds=seconds,block=block,existing=exists)
    need(plan["original_sha256"]==expected_sha,"EXPECTED_EXPORT_HASH")
    need(type(max_new_bytes) is int and max_new_bytes>=0 and plan["new_object_bytes"]<=max_new_bytes,"CAPACITY")
    written=set();total=0
    def emit(row,data):
        nonlocal total
        p=objects/row["sha256"]
        if exists(row):return
        need(row in plan["chunks"] and total+len(data)<=max_new_bytes,"PLAN_CHANGED_OR_CAPACITY")
        cas._write(p,data,immutable=True)
        fd=os.open(objects,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(fd)
        finally:os.close(fd)
        total+=len(data);written.add(row["sha256"])
    observed=scan(source,seconds=deadline-time.monotonic(),block=block,emit=emit)
    need(all(plan[k]==observed[k] for k in ("sha256","size","original_sha256","original_bytes","chunks","source_identity")),"SOURCE_PLAN_CHANGED")
    verify_stream(objects,plan,seconds=deadline-time.monotonic())
    return {k:plan[k] for k in ("sha256","size","original_sha256","original_bytes","chunks","block_bytes")}|dict(restore_verified=True,format="gzip-members-v1",new_object_bytes=total)

def capture_fixture(source,work,objects,*,max_snapshot_bytes,max_new_bytes,seconds=65,block=BLOCK):
    """One consistent SQLite scratch copy, no retained raw or second raw verification copy.
    Prototype only: explicit independent workspace and caps required by future owner.
    """
    source=cas._physical(Path(source));work=cas._physical(Path(work))
    deadline=time.monotonic()+seconds
    ident=source_identity(source)
    need(type(max_snapshot_bytes) is int and 0<max_snapshot_bytes<=MAX_SOURCE,"SNAPSHOT_LIMIT")
    with tempfile.TemporaryDirectory(prefix="sqlite-scratch-",dir=work) as tmp:
        path=Path(tmp)/"snapshot.sqlite3"
        with path.open("xb") as f:os.chmod(path,0o600)
        with closing(sqlite3.connect(source.as_uri()+"?mode=ro",uri=True,timeout=1)) as src:
            pages=src.execute("pragma page_count").fetchone()[0];ps=src.execute("pragma page_size").fetchone()[0]
            need(max(ident[2],pages*ps)<=max_snapshot_bytes,"SNAPSHOT_CAPACITY")
            with closing(sqlite3.connect(path)) as dst:
                def progress(status,remaining,total):
                    need(time.monotonic()<deadline and total*ps<=max_snapshot_bytes and path.stat().st_size<=max_snapshot_bytes,"SNAPSHOT_BUDGET")
                src.backup(dst,pages=128,progress=progress,sleep=.01)
                dst.set_progress_handler(lambda:int(time.monotonic()>deadline),10000)
                need(dst.execute("pragma quick_check").fetchall()==[("ok",)],"SQLITE_CHECK")
        need(cas._identity(source.stat())[:2]==ident[:2],"SOURCE_REPLACED")
        need(path.stat().st_size<=max_snapshot_bytes,"SNAPSHOT_CAPACITY")
        h,n=cas._digest(path)
        result=publish_members(path,objects,h,max_new_bytes=max_new_bytes,seconds=deadline-time.monotonic(),block=block)
        need(result["original_bytes"]==n,"SNAPSHOT_BYTES")
    need(not path.exists(),"SCRATCH_CLEANUP")
    return result|dict(sqlite_check="quick_check",scratch_removed=True)
