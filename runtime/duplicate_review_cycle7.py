"""Cycle-7 read-only continuation inside the existing JoData worker.
No grant, manifest, deletion, new timer, or new queue.
"""
import fcntl, hashlib, json, os, stat, time
from pathlib import Path
import autopilot as a
import dubletten_zyklen as z
import genehmigte_dublettencharge as b
import duplicate_reference_v4 as scanner

from jodata_core.site_config import local as _site_config
PIN = _site_config()["worker"]["cycle7_frozen_pin"]
CONTENT="Fresh_Content_Review_V4.json"
REFERENCE="Reference_Preparation_V4.json"
LIMIT=8*1024**2
HEALTHY="AKTUELLE_INDIKATOREN_UNAUFFAELLIG"

def need(ok,reason):
    if not ok: raise ValueError(reason)

def proof_current(item,mounted):
    try:
        media=b.baseline(item,mounted)
        for role,path in {item["source_role"]:item["source"],**item["copy_paths"]}.items():
            p=Path(path)
            if not b.bv.no_link_dir(p.parent):return False
            s=p.lstat()
            if not stat.S_ISREG(s.st_mode) or list(b.audit.inode_fields(s))!=item["fingerprints"][role] or s.st_dev!=media[role][2]:return False
            if role==item["source_role"] and (s.st_uid!=os.getuid() or s.st_nlink!=1 or s.st_blocks*512!=item["allocated_bytes"]):return False
        return True
    except (OSError,ValueError,KeyError):return False

def health_ok(roles,health):
    h,k=health()
    return all(h.get(r,{}).get("state")==HEALTHY for r in roles) and k.get("state")=="PASSIVER_KERNELAUSSCHNITT" and not k.get("io_or_filesystem_errors") and not k.get("usb_reset_messages")

def io_reason():
    try:
        pressure=float(Path("/proc/pressure/io").read_text().splitlines()[1].split()[1].split("=")[1])
        return "IO_PRESSURE" if not 0<=pressure<=2 else None
    except (OSError,ValueError,IndexError):return "IO_PRESSURE_UNKNOWN"

def held_lock(lock,reports):
    if lock is None:return False
    try:
        s=os.fstat(lock.fileno());p=(reports/"dauerbetrieb.lock").lstat()
        if not stat.S_ISREG(p.st_mode) or (s.st_dev,s.st_ino)!=(p.st_dev,p.st_ino):return False
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        return True
    except (OSError,ValueError,AttributeError):return False

def store(path,value):
    raw=json.dumps(value,sort_keys=True)
    need(len(raw.encode())<=LIMIT,"CHECKPOINT_LIMIT")
    a.atomic_private(path,raw)

def step(reports,mounted,health,load_reason,workload_reason,lock,home=None,*,publish_manifest=False):
    current,protected,prior_count,number=z.context(reports)
    if number!=6:return None
    path=b.frozen_path(current)
    if not path.exists():return None
    raw=b.read_private(path);pin=hashlib.sha256(raw).hexdigest()
    if pin!=PIN:return None
    base={"cycle":7,"prior_completed_files":prior_count,"data_action":"NONE","authorizes_deletion":False,"requires_fresh_execution_proof":True}
    def result(state,reason,**kw):return state,{**base,"reason":reason,**kw}
    if not held_lock(lock,reports):return result("WAIT_RESOURCES","WORKER_LOCK_REQUIRED")
    if os.path.lexists(current/z.MANIFEST) or os.path.lexists(b.approval_path(current)):
        if publish_manifest and os.path.lexists(current/z.MANIFEST):
            import cycle7_manifest_gate as gate
            manifest_raw=b.read_private(current/z.MANIFEST);manifest_pin=hashlib.sha256(manifest_raw).hexdigest()
            if gate.prepared_mode(current,manifest_raw,manifest_pin):
                plan=b.exact_plan(manifest_raw,manifest_pin)["entries"]
                return result("WAIT_PROOF" if os.path.lexists(b.approval_path(current)) else "DONE",
                    "MANIFEST_REGISTERED_EXECUTION_SEPARATE" if os.path.lexists(b.approval_path(current)) else "EXACT_MANIFEST_PREPARED",
                    manifest=str((current/z.MANIFEST).relative_to(reports)),manifest_sha256=manifest_pin,
                    ready_count=len(plan),ready_bytes=sum(e["allocated_bytes"] for e in plan),execution_requires_explicit_approval=True)
        return result("WAIT_PROOF","AUTHORITY_EXISTS_NO_REVIEW")
    why=workload_reason() or load_reason() or io_reason()
    if why:return result("WAIT_RESOURCES",why)
    entries=json.loads(raw)["entries"];b.check_set(entries)
    need(not any(e["source"] in protected for e in entries),"PROTECTED")
    roles={r for e in entries for r in [e["source_role"],*e["copy_paths"]]}
    media={r:mounted(r) for r in roles}
    if not all(media.values()) or len({v[2] for v in media.values()})!=len(roles):return result("WAIT_MEDIA","MEDIA_UNCONFIRMED")
    if not health_ok(roles,health):return result("WAIT_PROOF","HEALTH")
    content=current/CONTENT
    state={"schema":"jodata-fresh-content-review-v1","frozen_pin":pin,"data_action":"NONE","authorizes_deletion":False,"rows":[]}
    if os.path.lexists(content):
        state=json.loads(b.read_private(content,LIMIT))
        need(state["schema"]=="jodata-fresh-content-review-v1" and state["frozen_pin"]==PIN and state["authorizes_deletion"] is False and state["data_action"]=="NONE","RECEIPT_SCOPE")
    rows={}
    seen=set()
    for row in state["rows"]:
        i=row["index"]
        need(type(i) is int and 0<=i<len(entries) and i not in seen and b.candidate(row["verified"])==b.candidate(entries[i]),"RECEIPT_BINDING")
        seen.add(i)
        if proof_current(row["verified"],mounted):rows[i]=row
    def counts():return {"fresh_count":len(rows),"total":len(entries),"fresh_read_bytes":sum(x["read_bytes"] for x in rows.values()),"potential_bytes":sum(e["allocated_bytes"] for e in entries)}
    if len(rows)<len(entries):
        idx=next(i for i in range(len(entries)) if i not in rows);e=entries[idx];t=time.monotonic()
        try:item=b.verify_entry(e,mounted,t+70)
        except (OSError,ValueError) as exc:
            return result("WAIT_PROOF","FRESH_CONTENT_RECHECK_FAILED",**counts())
        if {r:mounted(r) for r in roles}!=media or not health_ok(roles,health):return result("WAIT_PROOF","MEDIA_OR_HEALTH_CHANGED",**counts())
        rows[idx]={"index":idx,"verified":item,"read_bytes":3*e["bytes"],"observed_unix":int(time.time()),"seconds":round(time.monotonic()-t,3)}
        state["rows"]=[rows[i] for i in sorted(rows)]
        store(content,state)
        return result("CONTINUE","FRESH_CONTENT_PROGRESS",**counts())
    verified=[rows[i]["verified"] for i in range(len(entries))]
    if publish_manifest:
        import cycle7_manifest_gate as gate
        def recheck():
            return (all(proof_current(e,mounted) for e in verified)
                    and {r:mounted(r) for r in roles}==media and health_ok(roles,health))
        status,info=gate.publish(current,verified,recheck,home)
        reason=info.pop("reason")
        if "manifest" in info:info["manifest"]=str((current/info["manifest"]).relative_to(reports))
        return result(status,reason,**counts(),**info)
    ref=current/REFERENCE
    binding=scanner.digest(["jodata-reference-preparation-v4",pin,verified])
    prior=None
    if os.path.lexists(ref):
        prev=json.loads(b.read_private(ref,LIMIT))
        if prev["binding"]==binding:
            if prev.get("complete") is True:
                return result("WAIT_PROOF","FRESH_EXECUTION_GATE_NOT_INTEGRATED",**counts(),reference_review_complete_at=prev["observed_unix"])
            prior=prev["state"]
    new,info=scanner.step(home or Path.home(),verified,prior)
    if not all(proof_current(e,mounted) for e in verified):return result("WAIT_PROOF","FRESH_CONTENT_STALE",**counts())
    if hashlib.sha256(b.read_private(path)).hexdigest()!=pin:raise ValueError("FROZEN_DRIFT")
    if {r:mounted(r) for r in roles}!=media or not health_ok(roles,health):return result("WAIT_PROOF","MEDIA_OR_HEALTH_CHANGED",**counts())
    store(ref,{"binding":binding,"state":new,"complete":info["complete"],"observed_unix":int(time.time())})
    info.update(counts())
    for key in ("reason","data_action","authorizes_deletion"):info.pop(key,None)
    return result("WAIT_PROOF" if info["complete"] else "CONTINUE","FRESH_EXECUTION_GATE_NOT_INTEGRATED" if info["complete"] else "REFERENCE_PROGRESS",**info)
