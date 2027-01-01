"""Exact cycle-7 manifest preparation. No grant or data action."""
import hashlib,json,os,time,sqlite3
from pathlib import Path
import genehmigte_dublettencharge as b
import fresh_reference_gate as fresh
from jodata_core.site_config import local as _site_config
PIN = _site_config()["worker"]["cycle7_frozen_pin"]
MARKER="Cycle7_Reference_Preparation_V5.json"
CONTENT="Fresh_Content_Review_V4.json"
LIMIT=8*1024**2

def need(ok,reason):
    if not ok:raise ValueError(reason)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def frozen(reports):
    p=b.frozen_path(reports)
    if not os.path.lexists(p):return None,None
    raw=b.read_private(p);return sha(raw),json.loads(raw)["entries"]
def syncdir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
def exclusive(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    syncdir(path.parent)

def content(reports,entries):
    raw=b.read_private(reports/CONTENT,LIMIT);s=json.loads(raw)
    need(s["schema"]=="jodata-fresh-content-review-v1" and s["frozen_pin"]==PIN and s["authorizes_deletion"] is False and s["data_action"]=="NONE","CONTENT_SCOPE")
    rows=s["rows"];need(len(rows)==len(entries),"CONTENT_INCOMPLETE")
    need(all(row["index"]==i and b.candidate(row["verified"])==b.candidate(entries[i]) for i,row in enumerate(rows)),"CONTENT_BINDING")
    return sha(raw),[row["verified"] for row in rows]

def regular_prepared_mode(reports,raw,pin):
    """Validate a regular completed reference checkpoint and exact subset.

    This is planning evidence only. Execution always rehashes the selected
    source and keepers and obtains fresh reference evidence before intent.
    """
    progress=reports/"Dubletten_Gesamtpruefung_Fortschritt.json"
    if not os.path.lexists(progress):
        return False
    state=json.loads(b.read_private(progress,4*b.MAX_MANIFEST))
    if state.get("reference_version")!=b.REFERENCE_VERSION:
        return False
    fpin,entries=frozen(reports)
    need(entries is not None and state["frozen_pin"]==fpin,"REGULAR_FROZEN_DRIFT")
    b.check_set(entries)
    verified=state["verified"];blocked=state["blocked"]
    need(type(state["cursor"]) is int and state["cursor"]==len(entries)
        and isinstance(blocked,dict)
        and all(isinstance(k,str) and k.isdecimal() and str(int(k))==k
                and 0<=int(k)<len(entries) for k in blocked)
        and [b.candidate(e) for e in verified]==[b.candidate(e) for i,e in enumerate(entries)
                if str(i) not in blocked],"REGULAR_CONTENT_BINDING")
    need(type(state.get("reference_cursor")) is int
        and state["reference_cursor"]==len(verified),"REGULAR_REFERENCE_INCOMPLETE")
    found=state["reference_blocked"]
    need(isinstance(found,list) and len(found)==len(set(found))
        and set(found)<={e["source"] for e in verified},"REGULAR_REFERENCE_BINDING")
    manifest=b.exact_plan(raw,pin)
    need(manifest["entries"]==[e for e in verified if e["source"] not in found],
         "REGULAR_MANIFEST_BINDING")
    return True


def prepared_mode(reports,raw,pin):
    marker=reports/MARKER
    fpin,entries=frozen(reports)
    if fpin!=PIN and not os.path.lexists(marker):return regular_prepared_mode(reports,raw,pin)
    need(fpin==PIN,"CYCLE7_FROZEN_DRIFT")
    need(os.path.lexists(marker),"CYCLE7_PREPARATION_REQUIRED")
    proof=json.loads(b.read_private(marker))
    receipt,verified=content(reports,entries)
    manifest=b.exact_plan(raw,pin)
    need(proof["schema"]=="jodata-cycle7-preparation-v5" and proof["frozen_pin"]==PIN and proof["manifest_sha256"]==pin and proof["content_sha256"]==receipt and proof["authorizes_deletion"] is False and proof["data_action"]=="NONE","CYCLE7_PREPARATION_BINDING")
    need(proof["ready_count"]==len(manifest["entries"]) and proof["ready_bytes"]==sum(e["allocated_bytes"] for e in manifest["entries"]),"CYCLE7_PREPARATION_COUNT")
    need(all(e in verified for e in manifest["entries"]),"CYCLE7_PREPARATION_ENTRY")
    return True

def publish(reports,verified,recheck,home=None):
    fpin,entries=frozen(reports);need(fpin==PIN,"CYCLE7_FROZEN_DRIFT")
    receipt,checked=content(reports,entries)
    need(checked==verified,"CONTENT_DRIFT")
    manifest_path=reports/"Dubletten_Gesamtcharge_Manifest.json"
    need(not os.path.lexists(manifest_path) and not os.path.lexists(b.approval_path(reports)),"AUTHORITY_EXISTS")
    if not recheck():return "WAIT_PROOF",{"reason":"FRESH_CONTENT_STALE"}
    t=time.monotonic()
    try:proof=fresh.fresh(verified,t+30,home)
    except (OSError,ValueError,sqlite3.Error) as exc:return "WAIT_PROOF",{"reason":"FRESH_REFERENCE_INCOMPLETE","reference_error":type(exc).__name__}
    if not recheck():return "WAIT_PROOF",{"reason":"FRESH_CONTENT_STALE"}
    try:
        if not fresh.current(proof,verified,time.monotonic()+5,home):return "WAIT_PROOF",{"reason":"FRESH_REFERENCE_CHANGED"}
    except (OSError,ValueError):return "WAIT_PROOF",{"reason":"FRESH_REFERENCE_CHANGED"}
    need(frozen(reports)[0]==PIN and content(reports,entries)[0]==receipt,"PREPARATION_DRIFT")
    allowed=[e for e in verified if e["source"] not in proof["found"]]
    if not allowed:return "WAIT_PROOF",{"reason":"NO_ELIGIBLE_ENTRIES"}
    raw=(json.dumps({"schema":"jodata-duplicate-batch-v1","entries":allowed},sort_keys=True)+"\n").encode()
    pin=sha(raw);b.exact_plan(raw,pin)
    marker={"schema":"jodata-cycle7-preparation-v5","frozen_pin":PIN,"manifest_sha256":pin,"content_sha256":receipt,"ready_count":len(allowed),"ready_bytes":sum(e["allocated_bytes"] for e in allowed),"reference_files":proof["files"],"reference_large_files":proof["large_files"],"reference_bytes":proof["bytes"],"mixxx_locations":proof["mixxx_locations"],"reference_scope":proof["scope"],"referenced_count":len(proof["found"]),"observed_unix":int(time.time()),"seconds":round(time.monotonic()-t,3),"data_action":"NONE","authorizes_deletion":False}
    path=reports/MARKER
    if os.path.lexists(path):
        # Recovery from interruption after a durable marker: require the exact same plan.
        existing=json.loads(b.read_private(path))
        need(all(existing.get(k)==marker[k] for k in ("schema","frozen_pin","manifest_sha256","content_sha256","ready_count","ready_bytes","authorizes_deletion","data_action")),"PREPARATION_MARKER_CONFLICT")
    else:exclusive(path,json.dumps(marker,sort_keys=True).encode())
    need(prepared_mode(reports,raw,pin),"PREPARATION_GATE")
    need(not os.path.lexists(b.approval_path(reports)),"APPROVAL_EXISTS")
    exclusive(manifest_path,raw)
    return "DONE",{"reason":"EXACT_MANIFEST_PREPARED","manifest":manifest_path.name,"manifest_sha256":pin,"ready_count":len(allowed),"ready_bytes":marker["ready_bytes"],"reference_files":marker["reference_files"],"reference_large_files":marker["reference_large_files"],"reference_bytes":marker["reference_bytes"],"mixxx_locations":marker["mixxx_locations"],"referenced_count":marker["referenced_count"],"execution_requires_explicit_approval":True}
