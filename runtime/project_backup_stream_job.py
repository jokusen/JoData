"""Resumable archive adapter for the existing JoData SQLite archive job.
The queue owns scheduling and progress. Existing raw exports are never removed.
"""
import gzip
import hashlib
import io
import math
import os
from pathlib import Path
import re
import time
import project_backup_store as cas
import project_backup_stream as stream
import project_backup_budget as budget

BLOCK=stream.BLOCK
SLICE=128*1024**2
LARGE=128*1024**2
HEX=re.compile(r"[0-9a-f]{64}")
def need(ok,message):
    if not ok:raise ValueError(message)
def rounded(n):
    return ((n+4095)//4096)*4096
def select_method(size):
    need(type(size) is int and size>0,"SOURCE_SIZE")
    return "legacy-gzip" if size<=LARGE else "gzip-members-v1"
def source_for(jobs,index,row):
    name=row.get("file");h=row.get("sha256")
    need(type(h) is str and HEX.fullmatch(h) is not None and name==h+".sqlite3"
         and row.get("restore_verified") is True,"EXPORT_RECEIPT")
    import project_backup_role as role
    if jobs.STORE == role.STORE:
        role.require(jobs.STORE)
        device = jobs.STORE.stat().st_dev
    else:
        device = jobs.HOME.stat().st_dev
    source=cas._physical(jobs.STORE/"databases"/str(index)/name)
    need(type(row.get("bytes")) is int and source.stat().st_size==row["bytes"],"EXPORT_BYTES")
    ident=stream.source_identity(source)
    need(source.stat().st_dev==device,"EXPORT_DEVICE")
    return source,ident
def checkpoint(source,ident,row,index,progress,store_generation=None):
    p=progress.get("stream_job")
    binding={"index":index,"source_sha256":row["sha256"],"source_identity":ident,
             "source_bytes":row["bytes"],"block_bytes":BLOCK,"format":"gzip-members-v1"}
    if store_generation is not None:
        binding["store_generation"] = store_generation
    if not isinstance(p,dict) or p.get("binding")!=binding:
        return dict(binding=binding,phase="plan",plan=[],cursor=0)
    need(p.get("phase") in ("plan","write","verify"),"CHECKPOINT_PHASE")
    plan=p.get("plan");cursor=p.get("cursor");count=math.ceil(row["bytes"]/BLOCK)
    need(type(plan) is list and len(plan)<=count and type(cursor) is int and 0<=cursor<=len(plan),"CHECKPOINT_RANGE")
    for e in plan:
        need(type(e) is dict and set(e)=={"sha256","size","raw_sha256"}
             and all(type(e[k]) is str and HEX.fullmatch(e[k]) is not None for k in ("sha256","raw_sha256"))
             and type(e["size"]) is int and 0<e["size"]<=BLOCK+1024**2,"CHECKPOINT_MEMBER")
    need((p["phase"]=="plan" and cursor==len(plan)) or
         (p["phase"]=="write" and len(plan)==count) or
         (p["phase"]=="verify" and cursor==len(plan)==count),"CHECKPOINT_PHASE_RANGE")
    return dict(binding=binding,phase=p["phase"],plan=list(plan),cursor=cursor)
def data_at(f,i,size):
    f.seek(i*BLOCK)
    raw=f.read(min(BLOCK,size-i*BLOCK))
    need(len(raw)==min(BLOCK,size-i*BLOCK),"SOURCE_LENGTH")
    packed=stream.member(raw)
    need(gzip.decompress(packed)==raw,"MEMBER_ROUNDTRIP")
    return dict(sha256=stream.sha(packed),size=len(packed),raw_sha256=stream.sha(raw)),packed
def remaining_peak(objects,plan):
    unique={}
    for e in plan:
        h,n=e["sha256"],e["size"]
        need(h not in unique or unique[h]==n,"DUPLICATE_HASH_SIZE")
        unique[h]=n
    missing=0
    for h,n in unique.items():
        p=cas._physical(objects/h)
        if p.exists():
            need(p.is_file() and p.stat().st_size==n,"EXISTING_MEMBER_SIZE")
        else:missing+=rounded(n)+4096
    return missing+budget.OVERHEAD
def save_progress(p,progress,reason=None,capacity=None):
    out={**progress,"stream_job":p,"backup_method":"gzip-members-v1"}
    if reason is not None:out["reason"]=reason
    else:out.pop("reason",None);out.pop("capacity_plan",None)
    if capacity is not None:out["capacity_plan"]=capacity
    return out
def finalize(objects,p,expected,seconds=60):
    # Independent reread of all immutable members, not a second raw file.
    deadline=time.monotonic()+seconds
    compressed=hashlib.sha256();raw_hash=hashlib.sha256();size=raw_size=0
    chunks=[];source_size=p["binding"]["source_bytes"]
    for i,e in enumerate(p["plan"]):
        need(time.monotonic()<deadline,"VERIFY_BUDGET")
        path=cas._physical(objects/e["sha256"])
        before=path.lstat()
        need(path.is_file() and before.st_size==e["size"],"MEMBER_HASH")
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        with os.fdopen(fd,"rb") as f:
            need(cas._identity(os.fstat(f.fileno()))==cas._identity(before),"MEMBER_IDENTITY")
            data=f.read(e["size"]+1)
            need(cas._identity(os.fstat(f.fileno()))==cas._identity(before),"MEMBER_IDENTITY")
        need(cas._identity(path.lstat())==cas._identity(before),"MEMBER_IDENTITY")
        need(len(data)==e["size"] and stream.sha(data)==e["sha256"],"MEMBER_HASH")
        raw_len=min(BLOCK,source_size-i*BLOCK)
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as z:raw=z.read(raw_len+1)
        need(len(raw)==raw_len and stream.sha(raw)==e["raw_sha256"],"RAW_MEMBER_HASH")
        raw_hash.update(raw);compressed.update(data);size+=len(data);raw_size+=len(raw)
        chunks.append(dict(sha256=e["sha256"],size=e["size"]))
    need(raw_size==source_size and raw_hash.hexdigest()==expected,"RESTORE_HASH")
    need(time.monotonic()<deadline,"VERIFY_BUDGET")
    return dict(sha256=compressed.hexdigest(),size=size,original_sha256=expected,
                original_bytes=raw_size,chunks=chunks,block_bytes=BLOCK,
                format="gzip-members-v1",restore_verified=True)
class VerifiedParts(io.RawIOBase):
    """Streaming read of legacy arbitrary splits or independent gzip members."""
    def __init__(self,objects,receipt):
        super().__init__()
        self.objects=objects;self.rows=receipt["chunks"];self.index=0
        self.f=None;self.total=0;self.sha=hashlib.sha256()
        need(type(self.rows) is list and 0<len(self.rows)<=stream.MAX_MEMBERS,"REUSE_PART_COUNT")
        for r in self.rows:
            need(type(r) is dict and type(r.get("sha256")) is str
                 and HEX.fullmatch(r["sha256"]) is not None
                 and type(r.get("size")) is int and 0<r["size"]<=128*1024**2,"REUSE_PART_ID")
        need(sum(r["size"] for r in self.rows)==receipt["size"],"REUSE_COMPRESSED_BYTES")
    def readable(self):return True
    def readinto(self,buf):
        if not len(buf):return 0
        while self.index<len(self.rows):
            row=self.rows[self.index]
            if self.f is None:
                self.path=cas._physical(self.objects/row["sha256"]);self.before=self.path.lstat()
                need(self.path.is_file() and self.before.st_size==row["size"],"REUSE_PART_SIZE")
                fd=os.open(self.path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
                self.f=os.fdopen(fd,"rb",buffering=0)
                need(cas._identity(os.fstat(self.f.fileno()))==cas._identity(self.before),"REUSE_PART_IDENTITY")
                self.remaining=row["size"];self.part_sha=hashlib.sha256()
            if self.remaining:
                n=self.f.readinto(memoryview(buf)[:self.remaining])
                need(type(n) is int and n>0,"REUSE_PART_TRUNCATED")
                data=memoryview(buf)[:n];self.part_sha.update(data);self.sha.update(data)
                self.remaining-=n;self.total+=n
                return n
            need(cas._identity(os.fstat(self.f.fileno()))==cas._identity(self.before)
                 and cas._identity(self.path.lstat())==cas._identity(self.before)
                 and self.part_sha.hexdigest()==row["sha256"],"REUSE_PART_HASH")
            self.f.close();self.f=None;self.index+=1
        return 0
    def close(self):
        if self.f is not None:self.f.close();self.f=None
        super().close()

def reuse_existing(jobs,index,row,source,ident,*,seconds=60):
    import json
    p=jobs.REPORTS/"projektsicherung"/f"compressed-database-{index}.json"
    if not p.exists():return None
    r=json.loads(cas._physical(p).read_text())
    if r.get("source_export_sha256")!=row["sha256"]:return None
    need(r.get("restore_verified") is True and r.get("original_sha256")==row["sha256"]
         and r.get("original_bytes")==row["bytes"] and type(r.get("size")) is int
         and 0<r["size"]<=stream.MAX_SOURCE+64*1024**2
         and type(r.get("sha256")) is str and HEX.fullmatch(r["sha256"]) is not None,"REUSE_RECEIPT")
    deadline=time.monotonic()+seconds
    checked=hashlib.sha256();size=0
    with VerifiedParts(cas._physical(jobs.STORE/"objects"),r) as parts:
        with io.BufferedReader(parts,buffer_size=1024**2) as compressed:
            with gzip.GzipFile(fileobj=compressed) as z:
                while data:=z.read(1024**2):
                    size+=len(data);checked.update(data)
                    need(size<=row["bytes"] and time.monotonic()<deadline,"REUSE_RAW_BUDGET")
            need(parts.index==len(parts.rows) and parts.total==r["size"]
                 and parts.sha.hexdigest()==r["sha256"],"REUSE_COMPRESSED_HASH")
    need(size==row["bytes"] and checked.hexdigest()==row["sha256"],"REUSE_RAW_HASH")
    need(cas._digest(source,expected=ident)==(row["sha256"],row["bytes"]) and time.monotonic()<deadline,"REUSE_EXPORT_HASH")
    need(json.loads(cas._physical(p).read_text())==r,"REUSE_RECEIPT_CHANGED")
    import project_backup_role as role
    if jobs.STORE == role.STORE:
        role.require(jobs.STORE)
    return "DONE",dict(compressed_bytes=r["size"],restore_verified=True,local_only=True,
                       backup_method="existing-verified-archive")


def tick(jobs,index,row,progress,*,seconds=60):
    source,ident=source_for(jobs,index,row);objects=cas._physical(jobs.STORE/"objects")
    import project_backup_role as role
    generation = role.require(jobs.STORE).generation if jobs.STORE == role.STORE else None
    p=checkpoint(source,ident,row,index,progress,generation)
    count=math.ceil(row["bytes"]/BLOCK);deadline=time.monotonic()+seconds
    need(count<=stream.MAX_MEMBERS,"CHUNK_LIMIT")
    # Phase plan is read-only. Source is a previously verified immutable export,
    # never the live database. Revalidate exact hash before the first write.
    if p["phase"]=="plan":
        with source.open("rb") as f:
            need(cas._identity(os.fstat(f.fileno()))==ident,"SOURCE_CHANGED")
            for i in range(p["cursor"],min(count,p["cursor"]+max(1,SLICE//BLOCK))):
                if time.monotonic()>=deadline:break
                e,_=data_at(f,i,row["bytes"]);p["plan"].append(e);p["cursor"]+=1
            need(cas._identity(os.fstat(f.fileno()))==ident,"SOURCE_CHANGED")
        need(stream.source_identity(source)==ident,"SOURCE_CHANGED")
        if p["cursor"]==count:
            need(cas._digest(source,expected=ident)==(row["sha256"],row["bytes"]),"SOURCE_HASH")
            p["phase"]="write";p["cursor"]=0
        return "CONTINUE",save_progress(p,progress)
    if p["phase"]=="write":
        peak=remaining_peak(objects,p["plan"])
        capacity=budget.admission(jobs.STORE,jobs.HOME,peak)
        if not capacity["allowed"]:
            return "WAIT_RESOURCES",save_progress(p,progress,"Blockarchiv passt nicht ins Speicherbudget",capacity)
        cas._private_dir(objects)
        with source.open("rb") as f:
            need(cas._identity(os.fstat(f.fileno()))==ident,"SOURCE_CHANGED")
            for i in range(p["cursor"],min(count,p["cursor"]+max(1,SLICE//BLOCK))):
                if time.monotonic()>=deadline:break
                e,data=data_at(f,i,row["bytes"])
                need(e==p["plan"][i],"PLAN_CHANGED")
                path=cas._physical(objects/e["sha256"])
                if path.exists():need(cas._digest(path)==(e["sha256"],e["size"]),"EXISTING_MEMBER_CORRUPT")
                else:
                    cap=budget.admission(jobs.STORE,jobs.HOME,rounded(e["size"])+4096+budget.OVERHEAD)
                    if not cap["allowed"]:
                        return "WAIT_RESOURCES",save_progress(p,progress,"Blockarchiv wartet auf Speicher",cap)
                    cas._write(path,data,immutable=True)
                    fd=os.open(objects,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
                    try:os.fsync(fd)
                    finally:os.close(fd)
                    need(cas._digest(path)==(e["sha256"],e["size"]),"MEMBER_READBACK")
                p["cursor"]+=1
            need(cas._identity(os.fstat(f.fileno()))==ident,"SOURCE_CHANGED")
        need(stream.source_identity(source)==ident,"SOURCE_CHANGED")
        if p["cursor"]==count:p["phase"]="verify"
        return "CONTINUE",save_progress(p,progress)
    result=finalize(objects,p,row["sha256"],seconds=seconds)
    need(stream.source_identity(source)==ident,"SOURCE_CHANGED")
    receipt=jobs.REPORTS/"projektsicherung"/f"database-{index}.json"
    import json
    current=json.loads(receipt.read_text())
    need(current==row,"EXPORT_RECEIPT_CHANGED")
    if generation is not None:
        need(role.require(jobs.STORE).generation == generation, "ROLE_GENERATION_CHANGED")
    jobs.atomic(jobs.REPORTS/"projektsicherung"/f"compressed-database-{index}.json",
                {**result,"source_export_sha256":row["sha256"]})
    return "DONE",dict(compressed_bytes=result["size"],restore_verified=True,
                       local_only=True,backup_method="gzip-members-v1")
