"""Read-only bounded reference checks with caller-selected scope and budgets.

The caller supplies trusted roots, suffix policy, database path and limits.
Proofs cover this scope only; they neither authorize deletion nor establish
that no references exist outside it. Fresh execution must revalidate identity.
"""
import codecs,hashlib,json,os,sqlite3,stat,time
from pathlib import Path
from contextlib import closing

def need(v,reason):
    if not v:raise ValueError(reason)


def fp(s):return [s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_mode]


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


def digest(value):return hashlib.sha256(json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(",",":")).encode()).hexdigest()


def inventory(rootset,deadline,*,skip_dirs,suffixes,max_files,max_file,small_file):
    found=[];large=0;skipped=0;rootset=list(rootset)
    need(bool(rootset),"NO_REFERENCE_ROOTS")
    # Reject overlapping scope definitions instead of double-counting or
    # accepting conflicting ownership. Do this before any inventory reads.
    normalized=[Path(os.path.abspath(root)) for root in rootset]
    need(not any(a.is_relative_to(b) or b.is_relative_to(a)
                 for i,a in enumerate(normalized) for b in normalized[i+1:]),"REFERENCE_ROOT_OVERLAP")
    def error(e):raise e
    for root in rootset:
        need(no_link_dir(root),"REFERENCE_ROOT_LINK")
        device=root.stat().st_dev
        for parent,dirs,files in os.walk(root,followlinks=False,onerror=error):
            if time.monotonic()>=deadline:raise TimeoutError("INVENTORY_TIME")
            # Same no-follow directory policy, sorted traversal and full
            # lstat fingerprints; avoid constructing several Path objects
            # per entry in this hot loop.
            kept=[]
            for d in dirs:
                if d in skip_dirs:continue
                child=os.path.join(parent,d)
                if os.path.islink(child) or os.stat(child).st_dev!=device:continue
                kept.append(d)
            dirs[:]=sorted(kept)
            for name in sorted(files):
                if Path(name).suffix.lower() not in suffixes:continue
                need(len(found)+skipped<max_files,"INVENTORY_COUNT")
                p=os.path.join(parent,name)
                s=os.lstat(p)
                if not stat.S_ISREG(s.st_mode) or s.st_dev!=device:skipped+=1;continue
                need(s.st_size<=max_file,"REFERENCE_FILE_LIMIT")
                if s.st_size>small_file:large+=1
                found.append([p,fp(s)])
    return dict(files=found,roots=[str(p) for p in rootset],large=large,skipped=skipped)


def match_patterns(entries):
    patterns={}
    for i,e in enumerate(entries):
        for v in (e["source"],Path(e["source"]).name):
            patterns.setdefault(v.casefold(),set()).add(i)
    return patterns


def match_file(row,patterns,deadline=None,*,chunk,max_file):
    path=Path(row[0]);ident=row[1]
    need(no_link_dir(path.parent),"REFERENCE_PARENT_LINK")
    decoder=codecs.getincrementaldecoder("utf-8")(errors="replace")
    overlap=max((len(needle) for needle in patterns),default=1)-1
    tail="";found=set();size=0
    # Raw substring scanning alone misses escaped JSON strings. Bound the
    # additional structured decoding; an unsupported large/invalid escaped
    # JSON document is not a negative reference proof.
    json_file=path.suffix.lower()==".json"
    # Use the already enforced per-file reference budget; never treat an
    # escaped large document as a negative proof merely due to its size.
    json_limit=max_file
    json_bytes=bytearray();escaped=False
    def scan(value):
        nonlocal tail
        text=tail+value.casefold()
        for needle,ids in patterns.items():
            if deadline is not None and time.monotonic()>=deadline:
                raise TimeoutError("REFERENCE_TIME")
            if needle in text:found.update(ids)
        tail=text[-overlap:] if overlap else ""
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC),"rb") as f:
        need(fp(os.fstat(f.fileno()))==ident,"REFERENCE_CHANGED")
        while True:
            if deadline is not None and time.monotonic()>=deadline:
                raise TimeoutError("REFERENCE_TIME")
            raw=f.read(chunk)
            if not raw:break
            size+=len(raw)
            need(size<=ident[2] and size<=max_file,"REFERENCE_CHANGED")
            if json_file:
                escaped=escaped or b"\\" in raw
                if size<=json_limit:json_bytes.extend(raw)
            scan(decoder.decode(raw,final=False))
        scan(decoder.decode(b"",final=True))
        if json_file and escaped:
            need(size<=json_limit,"REFERENCE_JSON_ESCAPE_LIMIT")
            try:value=json.loads(json_bytes.decode("utf-8"), object_pairs_hook=lambda pairs: [item for pair in pairs for item in pair])
            except (ValueError,UnicodeError,RecursionError):raise ValueError("REFERENCE_JSON_ESCAPE_INVALID") from None
            stack=[value]
            while stack:
                if deadline is not None and time.monotonic()>=deadline:raise TimeoutError("REFERENCE_TIME")
                value=stack.pop()
                if isinstance(value,str):
                    # No cross-string matches; the raw scan is kept separately.
                    need(not any(0xd800<=ord(c)<=0xdfff for c in value),"REFERENCE_JSON_ESCAPE_INVALID")
                    tail="";scan(value)
                elif isinstance(value,list):stack.extend(value)
                elif isinstance(value,dict):stack.extend(value.keys());stack.extend(value.values())
        need(size==ident[2] and fp(os.fstat(f.fileno()))==ident,"REFERENCE_CHANGED")
    need(fp(path.lstat())==ident,"REFERENCE_CHANGED")
    return found


def mixxx(p,patterns,deadline):
    p=Path(p)
    need(no_link_dir(p.parent) and stat.S_ISREG(p.lstat().st_mode),"MIXXX_IDENTITY")
    before=db_identity(p);found=set();count=0
    # Immutable read cannot create WAL/SHM sidecars. A database with any
    # active/leftover journal is conservatively unavailable for this proof.
    need(before[1] is None,"MIXXX_WAL_UNSUPPORTED")
    with closing(sqlite3.connect(p.as_uri()+"?mode=ro&immutable=1",uri=True,timeout=1)) as db:
        db.execute("pragma query_only=ON")
        db.set_progress_handler(lambda:int(time.monotonic()>=deadline),1000)
        for (location,) in db.execute("SELECT location FROM track_locations"):
            if time.monotonic()>=deadline:raise TimeoutError("MIXXX_TIME")
            count+=1
            if isinstance(location,str):
                for v in (location.casefold(),Path(location).name.casefold()):
                    found.update(patterns.get(v,()))
    need(db_identity(p)==before,"MIXXX_CHANGED")
    return found,count


def step(entries,state=None,seconds=25,*,inventory,match_file,mixxx,max_files,slice_files,slice_bytes):
    deadline=time.monotonic()+seconds
    inv=inventory(deadline);rows=inv["files"]
    binding=digest(["reference-review-v4",entries]);patterns=match_patterns(entries)
    state=state or dict(binding=binding,proofs={})
    need(state["binding"]==binding,"REFERENCE_CANDIDATES_CHANGED")
    prior=state["proofs"]
    need(type(prior) is dict and len(prior)<=max_files,"CHECKPOINT")
    proofs={};pending=[];used=0;scanned=0;found=set()
    # Key includes full path and physical identity, including ctime.
    # Reconcile the entire current scope; removed/changed files lose old evidence.
    for row in rows:
        key=digest(row)
        if key in prior:
            hits=prior[key]
            need(type(hits) is list and all(type(i) is int and 0<=i<len(entries) for i in hits),"CHECKPOINT_MATCH")
            proofs[key]=hits;found.update(hits)
        else:pending.append((key,row))
    for key,row in pending:
        n=row[1][2]
        if scanned>=slice_files or used+n>slice_bytes or time.monotonic()>=deadline-2:break
        try:
            hits=sorted(match_file(row,patterns,deadline))
        except (FileNotFoundError,ValueError) as exc:
            if not isinstance(exc,FileNotFoundError) and str(exc)!="REFERENCE_CHANGED":raise
            # A volatile file gets no proof. Other stable files may be reviewed.
            scanned+=1;used+=n;continue
        proofs[key]=hits;found.update(hits)
        scanned+=1;used+=n
    result=dict(binding=binding,proofs=proofs)
    info=dict(scanned=len(proofs),total_files=len(rows),read_bytes=sum(row[1][2] for row in rows if digest(row) in proofs),slice_bytes=used,reused_files=sum(1 for row in rows if digest(row) in prior),excluded_large=0,large_files=inv["large"],excluded_nonregular=inv["skipped"],candidate_count=len(entries),referenced_count=len(found),data_action="NONE",authorizes_deletion=False,complete=False,remaining_files=len(rows)-len(proofs))
    if len(proofs)==len(rows):
        extra,count=mixxx(patterns,deadline)
        final=inventory(deadline)
        if digest(final)!=digest(inv):
            info["reason"]="REFERENCE_SCOPE_CHANGED_RECONCILE"
            return result,info
        found.update(extra)
        info.update(complete=True,mixxx_locations=count,referenced_count=len(found),unreferenced_in_bounded_scope=len(entries)-len(found),candidate_allocated_bytes=sum(e["allocated_bytes"] for i,e in enumerate(entries) if i not in found),scope_signature=digest(inv))
        result["found"]=sorted(found)
    return result,info


def db_identity(p):
    p=Path(p)
    need(no_link_dir(p.parent),"MIXXX_PARENT")
    def optional(q):
        try:s=q.lstat()
        except FileNotFoundError:return None
        need(stat.S_ISREG(s.st_mode),"MIXXX_IDENTITY")
        return fp(s)
    # A rollback journal or shared-memory file can indicate a transaction
    # or WAL state that an immutable reader must not silently ignore.
    need(not any(os.path.lexists(Path(str(p)+suffix)) for suffix in ("-journal","-shm")),"MIXXX_SIDECAR_UNSUPPORTED")
    identity=[optional(q) for q in (p,Path(str(p)+"-wal"))]
    need(identity[0] is not None,"MIXXX_MISSING")
    need(identity[1] is None,"MIXXX_WAL_UNSUPPORTED")
    return identity


def fresh(entries,deadline,*,inventory,match_file,mixxx,db_identity,max_files,max_bytes,max_seconds):
    """No checkpoint reuse. Reconcile changed files inside a single bounded scan."""
    deadline=min(deadline,time.monotonic()+max_seconds)
    need(bool(entries),"EMPTY_CANDIDATES")
    patterns=match_patterns(entries)
    proofs={};used=0;attempts=0
    inv=inventory(deadline)
    for round_index in range(3):
        need(not inv["skipped"],"REFERENCE_UNSUPPORTED_ENTRY")
        rows=inv["files"];size=sum(row[1][2] for row in rows)
        if size>max_bytes:raise TimeoutError("REFERENCE_BYTE_BUDGET")
        # Ephemeral keys contain the same complete path and fingerprint as the
        # previous serialized digest; no persistent checkpoint is consulted.
        keys={(row[0],tuple(row[1])):row for row in rows}
        need(len(keys)==len(rows),"REFERENCE_DUPLICATE_ENTRY")
        proofs={key:hit for key,hit in proofs.items() if key in keys}
        for key,row in keys.items():
            if key in proofs:continue
            if time.monotonic()>=deadline:raise TimeoutError("REFERENCE_TIME")
            used+=row[1][2];attempts+=1
            if used>max_bytes or attempts>max_files+1000:raise TimeoutError("REFERENCE_BYTE_BUDGET")
            try:proofs[key]=match_file(row,patterns,deadline)
            except (FileNotFoundError,ValueError) as exc:
                if not isinstance(exc,FileNotFoundError) and str(exc)!="REFERENCE_CHANGED":raise
        if len(proofs)!=len(rows):
            if round_index<2:inv=inventory(deadline)
            continue
        before_db=db_identity()
        try:extra,locations=mixxx(patterns,deadline)
        except ValueError as exc:
            if str(exc)!="MIXXX_CHANGED":raise
            if round_index<2:inv=inventory(deadline)
            continue
        after=inventory(deadline)
        if after!=inv or db_identity()!=before_db:
            # The final full inventory is already the next reconciliation
            # input. Changed/new files still require a fresh content read;
            # removed files lose their proof. A later full inventory and
            # database identity comparison remain mandatory before success.
            inv=after
            continue
        if time.monotonic()>=deadline:raise TimeoutError("REFERENCE_TIME")
        hits=set(extra)
        for h in proofs.values():hits.update(h)
        return {"binding":digest(entries),"scope":digest(inv),"db":before_db,
                "found":{entries[i]["source"] for i in hits},"files":len(rows),
                "large_files":inv["large"],"bytes":size,"read_bytes":used,
                "mixxx_locations":locations,"attempted_files":attempts}
    raise ValueError("REFERENCE_SCOPE_CHANGED")


def current(proof,entries,deadline,*,inventory,db_identity):
    if proof["binding"]!=digest(entries):return False
    inv=inventory(deadline)
    return (not inv["skipped"] and digest(inv)==proof["scope"]
            and db_identity()==proof["db"] and time.monotonic()<deadline)
