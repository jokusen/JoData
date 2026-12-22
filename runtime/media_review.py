"""Bounded review in the existing scheduler. Evidence only, never execution authority."""
from contextlib import closing
import hashlib,json,os,sqlite3,stat,struct,subprocess,time
from pathlib import Path
import genehmigte_dublettencharge as batch
import duplicate_review_cycle7 as health
import dubletten_zyklen as cycles
from jodata_core import file_proof,reference_checks

INPUT="media-review-input.local.json"
MAX_INPUT=1024*1024
PHOTO_COUNT=12
PHOTO_BYTES=128*1024**2
AUDIO_BYTES=64*1024**2
AUDIO_ROLES={"NVMe_OS","Toshiba_SATA","WD1003"}
FORMATS={".flac":"flac",".mp3":"mp3",".ogg":"ogg",".wav":"wav"}

def need(ok,reason):
    if not ok:raise ValueError(reason)

def load(reports):
    p=reports/INPUT
    if not os.path.lexists(p):return None
    need(reference_checks.no_link_dir(reports),"INPUT_PARENT")
    raw=batch.read_private(p,MAX_INPUT)
    def unique(pairs):
        out={}
        for k,v in pairs:
            need(k not in out,"DUPLICATE_KEY");out[k]=v
        return out
    data=json.loads(raw,object_pairs_hook=unique)
    need(isinstance(data,dict) and set(data)=={"schema","photos","audio","photo_seed"} and data["schema"]=="jodata-media-review-v1","INPUT_SCHEMA")
    photos=data["photos"];audio=data["audio"];seed=data["photo_seed"]
    need(type(photos) is list and len(photos)<=300 and type(audio) is list and len(audio)<=100 and type(seed) is list and len(seed)<=12,"INPUT_LIMIT")
    paths=set()
    for e in photos:
        need(batch.candidate(e)==e and e["source_role"]=="NVMe_OS" and e["source"] not in paths,"PHOTO_SCOPE")
        paths.add(e["source"])
    lookup={e["source"]:e for e in photos}
    for e in seed:
        need(isinstance(e,dict) and e.get("source") in lookup and batch.candidate(e)==lookup[e["source"]] and set(e)==set(lookup[e["source"]])|{"fingerprints"},"SEED_SCOPE")
        fp=e["fingerprints"]
        need(type(fp) is dict and set(fp)=={e["source_role"]}|set(e["copy_paths"]),"SEED_FINGERPRINT_ROLES")
        need(all(type(v) is list and len(v)==5 and all(type(x) is int for x in v) for v in fp.values()),"SEED_FINGERPRINT")
        need(len({v[0] for v in fp.values()})==3,"SEED_DEVICE_ALIAS")
    need(len({e["source"] for e in seed})==len(seed),"SEED_DUPLICATE")
    for pair in audio:
        need(type(pair) is list and len(pair)==2,"PAIR_SCOPE")
        for e in pair:
            need(type(e) is dict and set(e)=={"role","path","bytes"} and e["role"] in AUDIO_ROLES and type(e["bytes"]) is int and 0<e["bytes"]<=AUDIO_BYTES,"AUDIO_SCOPE")
            need(batch.safe_path(e["path"],Path(batch.bv.MEDIA[e["role"]][0])) and Path(e["path"]).suffix.casefold() in FORMATS,"AUDIO_PATH")
        need(pair[0]["path"]!=pair[1]["path"] and sum(e["bytes"] for e in pair)<=AUDIO_BYTES,"PAIR_BUDGET")
    return hashlib.sha256(raw).hexdigest(),data

def score(a,b):
    vals=[]
    for shift in range(-8,9):
        x=max(0,shift);y=max(0,-shift);n=min(len(a)-x,len(b)-y)
        if n<64 or n<.9*max(len(a),len(b)):continue
        vals.append(1-sum((a[x+i]^b[y+i]).bit_count() for i in range(n))/(32*n))
    return max(vals,default=0)

def audio_read(e,db,mounted,deadline):
    role,path=e["role"],e["path"]
    medium=mounted(role)
    need(medium is not None,"MEDIA_UNCONFIRMED")
    row=db.execute("""select f.root,f.size,f.mtime_ns,s.device from files f join scopes s
        on f.root=s.root and f.generation=s.generation where f.path=? and f.category='Musik'""",(path,)).fetchone()
    need(row is not None and row[3]==medium[2] and row[1]==e["bytes"],"CATALOG_CHANGED")
    need(batch.safe_path(path,Path(row[0])),"CATALOG_SCOPE")
    fd,before=file_proof.open_checked(row[0],path,row[3],row[1],row[2])
    try:
        src="/proc/self/fd/"+str(fd);fmt=FORMATS[Path(path).suffix.casefold()]
        def command(args):
            remaining=deadline-time.monotonic()
            if remaining<=1:raise TimeoutError("AUDIO_BUDGET")
            q=subprocess.run(args,pass_fds=(fd,),stdin=subprocess.DEVNULL,capture_output=True,check=True,timeout=min(15,remaining))
            need(len(q.stdout)<=128*1024,"OUTPUT_LIMIT")
            return q.stdout
        args=["-protocol_whitelist","file,pipe","-f",fmt]
        meta=json.loads(command(["/usr/bin/ffprobe","-v","error",*args,"-select_streams","a:0","-show_entries","stream=codec_name,sample_rate,channels,bit_rate,bits_per_raw_sample:format=duration,bit_rate","-of","json",src]))
        raw=command(["/usr/bin/ffmpeg","-nostdin","-v","error","-threads","1",*args,"-i",src,"-t","45","-map","0:a:0","-f","chromaprint","-fp_format","raw","pipe:1"])
        need(len(raw)%4==0 and 256<=len(raw)<=100000,"FINGERPRINT_LENGTH")
        ident=file_proof.inode_fields(before)
        need(ident==file_proof.inode_fields(os.fstat(fd))==file_proof.inode_fields(Path(path).lstat()) and mounted(role)==medium,"FILE_CHANGED")
        return {"metadata":meta,"identity":list(ident),"fingerprint_sha256":hashlib.sha256(raw).hexdigest()},struct.unpack("<"+"I"*(len(raw)//4),raw)
    finally:os.close(fd)

def advance(kind,entries,progress,*,pin,ready,check,clock=time.monotonic):
    """Pure bounded cursor contract. Transient waits never consume a row."""
    need(kind in ("photo","audio"),"KIND")
    need(progress.get("input_sha256",pin)==pin,"INPUT_CHANGED")
    i=progress.get("cursor",0);results=list(progress.get("results",[]))
    need(type(i) is int and 0<=i<=len(entries) and len(results)==i and all(type(x) is dict and x.get("status") in ({"VERIFIED","BLOCKED","STALE"} if kind=="photo" else {"COMPARED","BLOCKED","STALE"}) for x in results),"CURSOR")
    need(i==0 or progress.get("input_sha256")==pin,"CURSOR_PIN")
    end=clock()+35;used=0;attempts=0
    retry=progress.get("timeout_retries",0)
    need(type(retry) is int and 0<=retry<3,"RETRY_COUNT")
    need(not retry or i<len(entries),"RETRY_CURSOR")
    base={"input_sha256":pin,"total":len(entries),"data_action":"NONE","authorizes_deletion":False,"quality_proven":False,"reference_proof":False}
    def result(state,reason=None):
        out={**base,"cursor":i,"results":results,"verified":sum(x.get("status")=="VERIFIED" for x in results),"compared":sum(x.get("status")=="COMPARED" for x in results),"blocked":sum(x.get("status") in {"BLOCKED","STALE"} for x in results)}
        out["evidence_status"]="HISTORICAL_REVIEW_ONLY"
        if retry:out["timeout_retries"]=retry
        if reason:out["reason"]=reason
        return state,out
    while i<len(entries) and attempts<(PHOTO_COUNT if kind=="photo" else 1):
        if clock()>end-5:return result("CONTINUE","SLICE_TIME")
        e=entries[i];cost=3*e["bytes"] if kind=="photo" else 2*sum(x["bytes"] for x in e)
        if cost>PHOTO_BYTES:
            results.append({"status":"BLOCKED","reason":"FILE_BUDGET"});i+=1;attempts+=1;retry=0;continue
        if used+cost>PHOTO_BYTES:return result("CONTINUE","SLICE_BYTES")
        why=ready(e)
        if why:return result("WAIT_RESOURCES",why)
        if clock()>end-5:return result("CONTINUE","SLICE_TIME")
        try:
            row=check(e,end)
        except (TimeoutError,subprocess.TimeoutExpired) as exc:
            if isinstance(exc,TimeoutError) and str(exc)=="RESOURCES_CHANGED":
                return result("WAIT_RESOURCES","RESOURCES_CHANGED")
            retry+=1
            if retry<3:return result("WAIT_RESOURCES","READ_TIMEOUT")
            row={"status":"BLOCKED","reason":"REPEATED_READ_TIMEOUT"}

        except (OSError,ValueError,sqlite3.Error,subprocess.SubprocessError) as exc:
            row={"status":"BLOCKED","reason":type(exc).__name__}
        results.append(row);i+=1;attempts+=1;used+=cost;retry=0
    return result("DONE" if i==len(entries) else "CONTINUE")

def recheck_completed(kind,entries,progress,*,pin,ready,current,clock=time.monotonic):
    """Bounded metadata-only review. Historical evidence is not a deletion proof."""
    need(progress.get("input_sha256")==pin and progress.get("cursor")==len(entries),"RECHECK_BINDING")
    rows=list(progress.get("results",[]))
    valid={"VERIFIED","BLOCKED","STALE"} if kind=="photo" else {"COMPARED","BLOCKED","STALE"}
    need(len(rows)==len(entries) and all(type(x) is dict and x.get("status") in valid for x in rows),"RECHECK_ROWS")
    i=progress.get("recheck_cursor",0)
    need(type(i) is int and 0<=i<=len(rows),"RECHECK_CURSOR")
    deadline=clock()+35;limit=PHOTO_COUNT if kind=="photo" else 1;steps=0
    def outcome(state,reason=None):
        out={**progress,"results":rows,"recheck_cursor":0 if state=="DONE" else i,
             "verified":sum(r["status"]=="VERIFIED" for r in rows),
             "compared":sum(r["status"]=="COMPARED" for r in rows),
             "blocked":sum(r["status"] in {"BLOCKED","STALE"} for r in rows),
             "stale":sum(r["status"]=="STALE" for r in rows),
             "evidence_status":"HISTORICAL_REVIEW_ONLY","data_action":"NONE",
             "authorizes_deletion":False,"quality_proven":False,"reference_proof":False}
        out.pop("reason",None)
        if reason:out["reason"]=reason
        return state,out
    while i<len(rows) and steps<limit:
        if clock()>deadline-5:return outcome("CONTINUE","RECHECK_TIME")
        row=rows[i]
        if row["status"] in {"VERIFIED","COMPARED"}:
            why=ready(entries[i])
            if why:return outcome("WAIT_RESOURCES",why)
            if clock()>deadline-5:return outcome("CONTINUE","RECHECK_TIME")
            if not current(entries[i],row):
                rows[i]={**row,"status":"STALE","reason":"IDENTITY_OR_SCOPE_CHANGED"}
        i+=1;steps+=1
    return outcome("DONE" if i==len(rows) else "CONTINUE")

def step(kind,progress,*,reports,mounted,host_health,load_reason,workload_reason,lock,catalog_path):
    if not health.held_lock(lock,reports):return "WAIT_RESOURCES",{**progress,"reason":"OWNER_LOCK_REQUIRED"}
    why=workload_reason() or load_reason() or health.io_reason()
    if why:return "WAIT_RESOURCES",{**progress,"reason":why}
    loaded=load(reports)
    if loaded is None:return "WAIT_PROOF",{**progress,"reason":"NO_PRIVATE_REVIEW_INPUT"}
    pin,data=loaded
    cycle,protected,_,_=cycles.context(reports);protected=set(protected)
    path=cycle/cycles.MANIFEST
    if path.exists():
        raw=batch.read_private(path)
        protected.update(e["source"] for e in batch.exact_plan(raw,hashlib.sha256(raw).hexdigest())["entries"])
    def ready(e):
        roles=({e["source_role"]}|set(e["copy_paths"])) if kind=="photo" else {x["role"] for x in e}
        return workload_reason() or load_reason() or health.io_reason() or (None if health.health_ok(roles,host_health) else "HEALTH")
    seeds={e["source"]:e for e in data["photo_seed"]}
    def check(e,end):
        if kind=="photo":
            if e["source"] in protected or set(e["copy_paths"].values())&protected:return {"status":"BLOCKED","reason":"PROTECTED"}
            old=seeds.get(e["source"])
            proof=old if old and health.proof_current(old,mounted) else batch.verify_entry(e,mounted,end)
            return {"status":"VERIFIED","fingerprints":proof["fingerprints"]}
        if any(x["path"] in protected for x in e):return {"status":"BLOCKED","reason":"PROTECTED"}
        with closing(sqlite3.connect(catalog_path.as_uri()+"?mode=ro",uri=True,timeout=2)) as db:
            db.execute("PRAGMA query_only=ON")
            a,af=audio_read(e[0],db,mounted,end)
            if ready(e):raise TimeoutError("RESOURCES_CHANGED")
            b,bf=audio_read(e[1],db,mounted,end)
        return {"status":"COMPARED","prefix_similarity":score(af,bf),"files":[a,b],"prefix_seconds":45,"recording_identity_proven":False}
    entries=data["photos" if kind=="photo" else "audio"]
    def current(e,row):
        if kind=="photo":
            if e["source"] in protected or set(e["copy_paths"].values())&protected:return False
            return health.proof_current({**e,"fingerprints":row.get("fingerprints",{})},mounted)
        try:
            files=row["files"]
            if len(files)!=2:return False
            for item,proof in zip(e,files):
                if item["path"] in protected:return False
                medium=mounted(item["role"])
                path=Path(item["path"])
                if medium is None or not batch.bv.no_link_dir(path.parent):return False
                st=path.lstat()
                if not stat.S_ISREG(st.st_mode) or st.st_dev!=medium[2] or st.st_size!=item["bytes"] or list(file_proof.inode_fields(st))!=proof["identity"]:return False
                if mounted(item["role"])!=medium:return False
            return True
        except (OSError,ValueError,TypeError,KeyError,IndexError):return False
    if progress.get("cursor")==len(entries) and progress.get("input_sha256")==pin:
        return recheck_completed(kind,entries,progress,pin=pin,ready=ready,current=current)
    return advance(kind,entries,progress,pin=pin,ready=ready,check=check)
