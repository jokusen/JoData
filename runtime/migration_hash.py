"""Bounded read-only migration coverage, using the existing catalog and worker.

A chunk manifest is a different proof format from whole-file SHA-256. Never
write a manifest digest into space_hash_evidence.full_sha256. Neither proof
type grants deletion, migration or restoration authority.
"""
import hashlib
import json
import os
import re
import time
from pathlib import Path
from jodata_core import file_proof as proof
import space_optimizer as space

BLOCK=16*1024**2
SLICE=128*1024**2
MAX_SLICE=512*1024**2
MAX_FILE=256*1024**3
MAX_ROWS=32
LARGE_PRIORITY=2*1024**3
SCHEME="sha256-blocks-v1"
HEX=re.compile(r"[0-9a-f]{64}")
FIELDS=("dev","inode","size","mtime","ctime","allocated","links")

class PhaseTiming:
    """Bounded current-slot aggregates; never paths, identities or digests."""
    PHASES=frozenset(("owner_lock","workload_guard","load_guard","io_guard","health_guard",
        "media_identity","mount_epoch","pressure_snapshot","own_io_window","catalog_open","catalog_roots",
        "scope","catalog_setup","catalog_rows","file_identity","file_open","whole_hash_cache",
        "whole_read","whole_commit","checkpoint_load","block_read","block_commit"))

    def __init__(self,clock_ns=time.monotonic_ns):
        self.clock_ns=clock_ns
        self.started=clock_ns()
        self.phases={}
        self.read_bytes=0
        self.committed_bytes=0
        self.committed_blocks=0
        self.budget_bytes=0

    def call(self,phase,fn,*args,**kwargs):
        if phase not in self.PHASES:
            raise ValueError("TIMING_PHASE")
        started=self.clock_ns()
        try:
            return fn(*args,**kwargs)
        finally:
            elapsed=max(0,(self.clock_ns()-started)//1000)
            row=self.phases.setdefault(phase,{"calls":0,"total_us":0,"max_us":0})
            row["calls"]+=1
            row["total_us"]+=elapsed
            row["max_us"]=max(row["max_us"],elapsed)

    def snapshot(self):
        return dict(version=1,wall_us=max(0,(self.clock_ns()-self.started)//1000),
                    phases={k:dict(v) for k,v in self.phases.items()},
                    read_bytes=self.read_bytes,committed_bytes=self.committed_bytes,
                    committed_blocks=self.committed_blocks,budget_bytes=self.budget_bytes)


def need(ok,message):
    if not ok:raise ValueError(message)

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)

def setup(db):
    space.setup(db)
    db.execute("""CREATE TABLE IF NOT EXISTS migration_block_evidence(
        path TEXT PRIMARY KEY, binding TEXT NOT NULL, blocks TEXT NOT NULL,
        manifest_sha256 TEXT, checkpoint_sha256 TEXT NOT NULL, checked_utc TEXT NOT NULL)""")
    # Keep one previous valid checkpoint per path, separate from current
    # coverage. Same transaction as replacement; never usable by load().
    db.execute("""CREATE TABLE IF NOT EXISTS migration_previous_evidence(
        path TEXT PRIMARY KEY, binding TEXT NOT NULL, blocks TEXT NOT NULL,
        manifest_sha256 TEXT, checkpoint_sha256 TEXT NOT NULL, checked_utc TEXT NOT NULL)""")
    db.commit()

def file_identity(st):
    return (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns,st.st_blocks*512,st.st_nlink)

def open_file(info):
    fd,st=proof.open_checked(info["root"],info["path"],info["dev"],info["size"],info["mtime"])
    if file_identity(st)!=tuple(info[k] for k in FIELDS):
        os.close(fd);raise ValueError("FILE_CHANGED")
    return fd

def read_block(info,index,deadline,*,clock=time.monotonic):
    size=info["size"]
    offset=index*BLOCK
    need(type(index) is int and index>=0 and 0<=offset<size<=MAX_FILE,"BLOCK_RANGE")
    length=min(BLOCK,size-offset)
    fd=open_file(info)
    try:
        os.lseek(fd,offset,os.SEEK_SET)
        h=hashlib.sha256();left=length
        while left:
            if clock()>=deadline:raise TimeoutError("SLICE_TIME")
            raw=os.read(fd,min(left,256*1024))
            need(bool(raw),"SHORT_READ")
            h.update(raw);left-=len(raw)
        if offset+length==size:need(not os.read(fd,1),"SIZE_CHANGED")
        need(file_identity(os.fstat(fd))==tuple(info[k] for k in FIELDS),"FILE_CHANGED")
        need(file_identity(os.lstat(info["path"]))==tuple(info[k] for k in FIELDS),"PATH_CHANGED")
        return h.hexdigest()
    finally:os.close(fd)

def binding(info,epoch,uuid):
    return dict(scheme=SCHEME,block_bytes=BLOCK,root=info["root"],path=info["path"],
                epoch=epoch,uuid=uuid,identity=[info[k] for k in FIELDS])

def count(size):return (size+BLOCK-1)//BLOCK

def manifest(size,blocks):
    need(type(size) is int and BLOCK<size<=MAX_FILE,"MANIFEST_SIZE")
    need(type(blocks) is list and len(blocks)==count(size) and all(type(h) is str and HEX.fullmatch(h) for h in blocks),"MANIFEST_BLOCKS")
    return hashlib.sha256(canonical(dict(scheme=SCHEME,block_bytes=BLOCK,size=size,blocks=blocks)).encode()).hexdigest()

def checkpoint_digest(bound,blocks):
    return hashlib.sha256(canonical(dict(binding=bound,blocks=blocks)).encode()).hexdigest()

def validated_checkpoint(row,bound):
    """Validate both historical and current receipts without reading a source."""
    need(isinstance(bound,dict) and set(bound)=={"scheme","block_bytes","root","path","epoch","uuid","identity"},"CHECKPOINT_BINDING")
    need(bound["scheme"]==SCHEME and bound["block_bytes"]==BLOCK,"CHECKPOINT_FORMAT")
    need(all(isinstance(bound[k],str) and bound[k] for k in ("root","path","epoch","uuid")),"CHECKPOINT_BINDING")
    identity=bound["identity"]
    need(type(identity) is list and len(identity)==len(FIELDS) and all(type(v) is int for v in identity),"CHECKPOINT_IDENTITY")
    size=identity[2]
    need(BLOCK<size<=MAX_FILE and row[0]==canonical(bound),"CHECKPOINT_BINDING")
    need(type(row[1]) is str and len(row[1])<=count(size)*68+2,"CHECKPOINT_SIZE")
    blocks=json.loads(row[1])
    need(type(blocks) is list and len(blocks)<=count(size) and all(type(h) is str and HEX.fullmatch(h) for h in blocks),"CHECKPOINT_BLOCKS")
    expected=manifest(size,blocks) if len(blocks)==count(size) else None
    need(row[2]==expected and row[3]==checkpoint_digest(bound,blocks),"CHECKPOINT_DIGEST")
    return blocks,expected


def load(db,info,bound):
    row=db.execute("SELECT binding,blocks,manifest_sha256,checkpoint_sha256 FROM migration_block_evidence WHERE path=?",(info["path"],)).fetchone()
    if row is None or row[0]!=canonical(bound):return [],None
    return validated_checkpoint(row,bound)


def save(db,info,bound,blocks):
    complete=manifest(info["size"],blocks) if len(blocks)==count(info["size"]) else None
    encoded=canonical(bound)
    with db:
        # Preserve evidence before replacing a stale binding. A historical
        # receipt is not a current proof, even when its metadata matches.
        old=db.execute("""SELECT binding,blocks,manifest_sha256,checkpoint_sha256,checked_utc
            FROM migration_block_evidence WHERE path=? AND binding!=?""",(info["path"],encoded)).fetchone()
        if old is not None:
            need(type(old[0]) is str and len(old[0])<=16384,"CHECKPOINT_BINDING")
            prior=json.loads(old[0])
            validated_checkpoint(old,prior)
            need(prior["path"]==info["path"],"CHECKPOINT_PATH")
            db.execute("""INSERT INTO migration_previous_evidence(path,binding,blocks,manifest_sha256,checkpoint_sha256,checked_utc)
                VALUES(?,?,?,?,?,?) ON CONFLICT(path) DO UPDATE SET binding=excluded.binding,
                blocks=excluded.blocks,manifest_sha256=excluded.manifest_sha256,
                checkpoint_sha256=excluded.checkpoint_sha256,checked_utc=excluded.checked_utc""",(info["path"],*old))
        db.execute("""INSERT INTO migration_block_evidence(path,binding,blocks,manifest_sha256,checkpoint_sha256,checked_utc)
            VALUES(?,?,?,?,?,?) ON CONFLICT(path) DO UPDATE SET binding=excluded.binding,
            blocks=excluded.blocks,manifest_sha256=excluded.manifest_sha256,checkpoint_sha256=excluded.checkpoint_sha256,checked_utc=excluded.checked_utc""",
            (info["path"],encoded,canonical(blocks),complete,checkpoint_digest(bound,blocks),space.stamp()))
    return complete


def rows(db,roots,device,phase,cursor):
    marks=",".join("?" for _ in roots)
    condition="f.size>?" if phase=="large" else "f.size<=?"
    return db.execute(f"""SELECT f.rowid,f.path,f.root,f.size,f.mtime_ns,f.generation
      FROM files f JOIN scopes s ON s.root=f.root AND s.generation=f.generation
      WHERE f.root IN ({marks}) AND s.device=? AND f.rowid>? AND {condition}
      ORDER BY f.rowid LIMIT ?""",(*roots,device,cursor,LARGE_PRIORITY,MAX_ROWS)).fetchall()

def scope_signature(db,roots,device):
    return [list(db.execute("SELECT root,generation,state,errors FROM scopes WHERE root=? AND device=?",(r,device)).fetchone() or ()) for r in sorted(roots)]

def pressure_avg10(raw, kind):
    """Reject missing, duplicate and non-finite kernel pressure fields."""
    rows=[line.split() for line in raw.splitlines() if line.startswith(kind+" ")]
    need(len(rows)==1,"PRESSURE_ROW")
    values=[item.split("=",1)[1] for item in rows[0][1:] if item.startswith("avg10=")]
    need(len(values)==1,"PRESSURE_FIELD")
    n=float(values[0])
    need(0<=n<=100,"PRESSURE_RANGE")
    return n


def pressure_total(raw, kind):
    """Kernel cumulative stalled microseconds; not device utilization."""
    rows=[line.split() for line in raw.splitlines() if line.startswith(kind+" ")]
    need(len(rows)==1,"PRESSURE_ROW")
    values=[item.split("=",1)[1] for item in rows[0][1:] if item.startswith("total=")]
    need(len(values)==1 and re.fullmatch(r"[0-9]{1,20}",values[0]) is not None,"PRESSURE_TOTAL")
    return int(values[0])


def own_io_sample(*, root=Path("/sys/fs/cgroup"), membership=None, host=None, uid=None):
    """Read an interval baseline for this exact cgroup, not an attribution claim."""
    try:
        uid=os.getuid() if uid is None else uid
        if uid==0:return None
        expected=f"/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/jodata-dauerbetrieb.service"
        membership=Path("/proc/self/cgroup").read_text() if membership is None else membership
        if membership.strip()!="0::"+expected:return None
        own=root/expected.lstrip("/")
        st=own.stat()
        if own.is_symlink() or not own.is_dir():return None
        host=Path("/proc/pressure/io").read_text() if host is None else host
        local=(own/"io.pressure").read_text()
        return (st.st_dev,st.st_ino,pressure_total(host,"some"),pressure_total(local,"some"))
    except (OSError,ValueError,TypeError,AttributeError):
        return None


def own_io_window(*, root=Path("/sys/fs/cgroup"), membership=None, host=None, uid=None, baseline=None):
    """Conservative scheduling hint for this read-only, low-priority worker.

    PSI is stalled time, not device utilization. Cgroup averages are not
    additive and do not prove causality. Require positive local evidence,
    quiet peer subtrees and a bounded host stall signal. Unknown observation
    preserves the ordinary admission rule. Never use for copy/delete.
    """
    try:
        uid=os.getuid() if uid is None else uid
        if uid==0:return False
        expected=f"/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/jodata-dauerbetrieb.service"
        membership=Path("/proc/self/cgroup").read_text() if membership is None else membership
        if membership.strip()!="0::"+expected:return False
        host=Path("/proc/pressure/io").read_text() if host is None else host
        full=pressure_avg10(host,"full")
        some=pressure_avg10(host,"some")
        # Initial pilot: substantial host-wide stalls still stop the slice.
        if not 2<full<=10 or some>10:return False
        own=root/expected.lstrip("/")
        local=pressure_avg10((own/"io.pressure").read_text(),"some")
        if local<full:
            # A short-lived oneshot cgroup may not yet have a representative
            # avg10. Require a same-cgroup interval with positive local stalls
            # accounting for substantially all observed host stalled time.
            # Still a scheduling hint, not proof of causal attribution.
            current=own_io_sample(root=root,membership=membership,host=host,uid=uid)
            if (not isinstance(baseline,tuple) or len(baseline)!=4
                    or any(type(v) is not int or v<0 for v in baseline)
                    or current is None or current[:2]!=baseline[:2]):
                return False
            host_delta=current[2]-baseline[2]
            own_delta=current[3]-baseline[3]
            if host_delta<=0 or own_delta<=0 or own_delta*10<host_delta*9:
                return False
        parent=root
        count=0
        for part in Path(expected).parts[1:]:
            child=parent/part
            if child.is_symlink() or not child.is_dir():return False
            for peer in parent.iterdir():
                if peer==child or not peer.is_dir():continue
                count+=1
                if count>256 or peer.is_symlink():return False
                if pressure_avg10((peer/"io.pressure").read_text(),"some")>2:return False
            parent=child
        return True
    except (OSError,ValueError,TypeError,AttributeError):
        return False


def adaptive_budget(pressure_text):
    """Only choose a larger bounded slice on a known low-pressure snapshot."""
    try:
        full=[line.split() for line in pressure_text.splitlines() if line.startswith("full ")]
        if len(full)!=1 or len(full[0])<3:
            return SLICE
        fields=dict(item.split("=",1) for item in full[0][1:])
        a,b=float(fields["avg10"]),float(fields["avg60"])
        if 0<=a<=0.15 and 0<=b<=0.5:return MAX_SLICE
        if 0<=a<=0.5 and 0<=b<=1:return min(MAX_SLICE,SLICE*2)
    except (ValueError,KeyError,AttributeError):
        pass
    return SLICE


def step(db,role,medium,progress,*,roots,mounted,ready,epoch,clock=time.monotonic,wall=time.time,budget=None,timing=None):
    """One bounded batch, under the established scheduler and catalog locks."""
    measure=timing.call if timing is not None else lambda phase,fn,*args,**kw:fn(*args,**kw)
    result=dict(progress)
    result.update(data_action="NONE",authorizes_deletion=False,authorizes_migration=False,
                  full_backup_verified=False)
    def out(state,reason):return state,{**result,"reason":reason}
    why=ready()
    if why:return out("WAIT_RESOURCES",why)
    if not roots or mounted(role)!=medium:return out("WAIT_MEDIA","MEDIA_OR_SCOPE")
    signature=measure("scope",scope_signature,db,roots,medium[2])
    if not all(signature):return out("WAIT_PROOF","SCOPE_UNKNOWN")
    if any(s[2] not in ("COMPLETE","PARTIAL") for s in signature):
        return out("WAIT_PROOF","INVENTORY_IN_PROGRESS")
    scope_key=hashlib.sha256(canonical(signature).encode()).hexdigest()
    if result.get("scope_key")!=scope_key or result.get("epoch")!=epoch or (
            result.get("cycle_finished") and wall()>=result.get("next_review",0)):
        result=dict(data_action="NONE",authorizes_deletion=False,authorizes_migration=False,
                    full_backup_verified=False,scope_key=scope_key,epoch=epoch,phase="large",
                    cursor=0,whole_sha_files=0,block_manifest_files=0,covered_bytes=0,blocked=0,attempted_read_bytes=0)
    if result.get("cycle_finished"):return out("WAIT_PROOF","COVERAGE_REVIEW_REQUIRED")
    need(result.get("phase") in ("large","remaining") and type(result.get("cursor")) is int and result["cursor"]>=0,"CURSOR")
    measure("catalog_setup",setup,db)
    work=measure("catalog_rows",rows,db,roots,medium[2],result["phase"],result["cursor"])
    deadline=clock()+25
    remaining=SLICE if budget is None else budget
    need(type(remaining) is int and SLICE<=remaining<=MAX_SLICE,"SLICE_BUDGET")
    result["slice_budget_bytes"]=remaining
    if timing is not None:timing.budget_bytes=remaining
    def read_failed(rid):
        # Retry an interrupted file, but do not starve other files forever.
        prior=result.get("read_retry")
        attempts=(prior.get("attempts",0) if isinstance(prior,dict)
                  and prior.get("row")==rid else 0)
        if type(attempts) is not int or not 0<=attempts<3:attempts=0
        attempts+=1
        result["read_retry"]={"row":rid,"attempts":attempts}
        if attempts<3:return out("WAIT_RESOURCES","SOURCE_READ_RETRY")
        result.pop("read_retry",None)
        result["source_read_failed"]=result.get("source_read_failed",0)+1
        result["blocked"]+=1
        result["cursor"]=rid
        return None

    for rid,path,root,size,mtime,generation in work:
        if clock()>=deadline or remaining<=0:return out("CONTINUE","SLICE_LIMIT")
        if mounted(role)!=medium:return out("WAIT_MEDIA","MEDIA_CHANGED")
        why=ready()
        if why:return out("WAIT_RESOURCES",why)
        info=measure("file_identity",space.current_record,db,path,root,size,mtime,medium[2])
        if info is None:
            result["blocked"]+=1;result["cursor"]=rid;continue
        try:
            fd=measure("file_open",open_file,info);os.close(fd)
            sample,full=measure("whole_hash_cache",space.load_cached,db,info)
            if type(full) is str and HEX.fullmatch(full):
                result["whole_sha_files"]+=1
            elif size<=BLOCK:
                if size>remaining:return out("CONTINUE","SLICE_BYTES")
                remaining-=size;result["attempted_read_bytes"]+=size
                try:
                    full=measure("whole_read",space.full_digest,info,deadline,max_size=BLOCK)
                except TimeoutError:
                    raise
                except OSError:
                    retry=read_failed(rid)
                    if retry:return retry
                    continue
                if timing is not None:timing.read_bytes+=size
                if mounted(role)!=medium:return out("WAIT_MEDIA","MEDIA_CHANGED")
                def commit_whole():
                    space.save_cached(db,info,sample,full);db.commit()
                try:
                    measure("whole_commit",commit_whole)
                except OSError:
                    db.rollback()
                    return out("WAIT_RESOURCES","CHECKPOINT_WRITE_FAILED")
                if timing is not None:timing.committed_bytes+=size
                result["whole_sha_files"]+=1
            elif size>MAX_FILE:
                result["blocked"]+=1;result["cursor"]=rid;continue
            else:
                bound=binding(info,epoch,medium[1])
                blocks,complete=measure("checkpoint_load",load,db,info,bound)
                while complete is None:
                    if clock()>=deadline or remaining<min(BLOCK,size-len(blocks)*BLOCK):
                        return out("CONTINUE","SLICE_LIMIT")
                    why=ready()
                    if why:return out("WAIT_RESOURCES",why)
                    n=min(BLOCK,size-len(blocks)*BLOCK)
                    remaining-=n;result["attempted_read_bytes"]+=n
                    try:
                        h=measure("block_read",read_block,info,len(blocks),deadline,clock=clock)
                    except TimeoutError:
                        raise
                    except OSError:
                        retry=read_failed(rid)
                        if retry:return retry
                        break
                    if timing is not None:timing.read_bytes+=n
                    if mounted(role)!=medium:return out("WAIT_MEDIA","MEDIA_CHANGED")
                    blocks.append(h)
                    try:
                        complete=measure("block_commit",save,db,info,bound,blocks)
                    except OSError:
                        db.rollback()
                        return out("WAIT_RESOURCES","CHECKPOINT_WRITE_FAILED")
                    if timing is not None:
                        timing.committed_bytes+=n;timing.committed_blocks+=1
                if complete is None:continue
                result["block_manifest_files"]+=1
            result.pop("read_retry",None)
            result["covered_bytes"]+=size
            result["cursor"]=rid
        except TimeoutError:
            return out("WAIT_RESOURCES","SLICE_TIME")
        except (OSError,ValueError):
            result["blocked"]+=1;result["cursor"]=rid
    if len(work)==MAX_ROWS:return out("CONTINUE","SLICE_ROWS")
    if result["phase"]=="large":
        result.update(phase="remaining",cursor=0)
        return out("CONTINUE","LARGE_PASS_FINISHED")
    result.update(cycle_finished=True,next_review=int(wall())+86400,
                  partial_scope=any(s[2]!="COMPLETE" or s[3] for s in signature))
    return out("WAIT_PROOF","COVERAGE_REVIEW_REQUIRED")
