"""Successive bounded preparation cycles; previous approvals remain immutable.

All callers that mutate reports use the existing dauerbetrieb lock.
No automatic approval is generated and no old envelope is reused.
"""
import hashlib
import json
import os
from pathlib import Path
import stat

import genehmigte_dublettencharge as batch

MANIFEST = "Dubletten_Gesamtcharge_Manifest.json"
MAX_CYCLES = 128

def private_dir(path):
    if not batch.bv.no_link_dir(path):
        raise ValueError("CYCLE_DIRECTORY")
    info=path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077:
        raise ValueError("CYCLE_DIRECTORY_PRIVATE")
    return path

def mkdir_private(path):
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        pass
    private_dir(path)
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
    return path

def completed(reports):
    p=batch.approval_path(reports)
    if not os.path.lexists(p):
        return None
    envelope=batch.approval.read_envelope(p,max_manifest_bytes=batch.MAX_MANIFEST)
    if envelope is None:
        raise ValueError("CYCLE_APPROVAL_INVALID")
    pin,raw=envelope
    if batch.read_private(reports/MANIFEST)!=raw:
        raise ValueError("CYCLE_MANIFEST_MISMATCH")
    entries=batch.exact_plan(raw,pin)["entries"]
    recovery=batch.recovery_authority(reports,pin,entries)
    if recovery:
        import cycle7_manifest_gate as gate
        if not gate.prepared_mode(reports,raw,pin):
            raise ValueError("RECOVERY_REQUIRES_STRICT_REFERENCE")
    for i,e in enumerate(entries):
        attempt_pin,receipt=batch.effective_journal(reports,pin,i,recovery)
        if (attempt_pin!=recovery.get(i,pin) or receipt.parent!=p.parent
                or not exists_strict(receipt)):
            return None
        from jodata_core.execution import receipt_observation
        if receipt_observation(batch,receipt,pin,attempt_pin,i,e)["state"]!="REMOVED":
            return None
    return pin,entries

def confirm_previous(entries,mounted):
    # No raw device probing: registered mount/UUID identities and file metadata.
    roles={r for e in entries for r in ({e["source_role"]}|set(e["copy_paths"]))}
    media={r:mounted(r) for r in roles}
    if any(v is None for v in media.values()):
        raise ValueError("PREVIOUS_MEDIA_UNCONFIRMED")
    verified=batch.bv.verify_media({r:batch.bv.MEDIA[r] for r in roles})
    if set(verified)!=roles or any(verified[r]["device"]!=v[2] or verified[r]["uuid"]!=v[1] for r,v in media.items()):
        raise ValueError("PREVIOUS_MEDIA_CHANGED")
    for e in entries:
        role=e["source_role"]
        if media[role][2]!=e["fingerprints"][role][0]:
            raise ValueError("PREVIOUS_SOURCE_DEVICE_CHANGED")
        source=Path(e["source"])
        if not batch.bv.no_link_dir(source.parent) or source.parent.stat().st_dev!=media[role][2]:
            raise ValueError("PREVIOUS_SOURCE_PARENT")
        try:
            source.lstat()
        except FileNotFoundError:
            pass
        else:
            raise ValueError("PREVIOUS_SOURCE_PRESENT")
        for r,name in e["copy_paths"].items():
            p=Path(name)
            if not batch.bv.no_link_dir(p.parent):
                raise ValueError("PREVIOUS_KEEPER_PARENT")
            s=p.lstat()
            if (not stat.S_ISREG(s.st_mode) or s.st_dev!=media[r][2]
                    or list(batch.audit.inode_fields(s))!=e["fingerprints"][r]):
                raise ValueError("PREVIOUS_KEEPER_CHANGED")
    if any(mounted(r)!=v for r,v in media.items()):
        raise ValueError("PREVIOUS_MEDIA_CHANGED")
    return len(entries)*2

EMPTY_CLOSE = "cycle-no-eligible.json"
PROGRESS = "Dubletten_Gesamtpruefung_Fortschritt.json"


def exists_strict(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def empty_evidence(current):
    """Only fully checked, all-reference-blocked cycles may close empty."""
    if exists_strict(current/MANIFEST) or exists_strict(batch.approval_path(current)):
        raise ValueError("EMPTY_CYCLE_HAS_AUTHORITY")
    folder=batch.approval_path(current).parent
    if exists_strict(folder):
        private_dir(folder)
        if any(folder.iterdir()):
            raise ValueError("EMPTY_CYCLE_HAS_RECEIPTS")
    raw=batch.read_private(batch.frozen_path(current))
    state_raw=batch.read_private(current/PROGRESS,4*batch.MAX_MANIFEST)
    frozen=json.loads(raw); state=json.loads(state_raw)
    pin=hashlib.sha256(raw).hexdigest()
    rows=[batch.candidate(e) for e in frozen["entries"]]
    batch.check_set(rows)
    sources={e["source"] for e in rows}
    verified=state["verified"]
    if (state["frozen_pin"]!=pin or state["cursor"]!=len(rows)
            or state["blocked"]!={} or len(verified)!=len(rows)
            or [batch.candidate(e) for e in verified]!=rows
            or state.get("reference_cursor")!=len(rows)
            or set(state.get("reference_blocked",[]))!=sources
            or len(state["reference_blocked"])!=len(sources)):
        raise ValueError("EMPTY_CYCLE_INCOMPLETE")
    # Reuse the exact manifest schema validation, but never create a manifest.
    proof=json.dumps({"schema":"jodata-duplicate-batch-v1","entries":verified},sort_keys=True).encode()
    batch.exact_plan(proof,hashlib.sha256(proof).hexdigest())
    record={"schema":"jodata-empty-cycle-v1","frozen_sha256":pin,
            "progress_sha256":hashlib.sha256(state_raw).hexdigest(),
            "checked":len(rows),"reference_blocked":len(rows),"approval":False,
            "data_action":"NONE"}
    return record,sources


def closed_empty(current):
    p=current/EMPTY_CLOSE
    if not exists_strict(p):
        return None
    raw=batch.read_private(p,8192)
    record,sources=empty_evidence(current)
    if json.loads(raw)!=record:
        raise ValueError("EMPTY_CYCLE_DRIFT")
    return "empty-"+hashlib.sha256(raw).hexdigest(),sources


DEFERRED_CLOSE = "cycle-retention-deferred.json"


def deferred_evidence(current):
    """Bind the entire unapproved plan and evidence; never retire user files."""
    import cycle7_manifest_gate as gate
    folder=batch.approval_path(current).parent
    if exists_strict(folder):
        private_dir(folder)
        if any(folder.iterdir()):
            raise ValueError("DEFERRED_CYCLE_HAS_AUTHORITY_OR_RECEIPTS")
    raw=batch.read_private(current/MANIFEST)
    pin=hashlib.sha256(raw).hexdigest()
    rows=batch.exact_plan(raw,pin)["entries"]
    if not gate.regular_prepared_mode(current,raw,pin):
        raise ValueError("DEFERRED_CYCLE_PREPARATION_REQUIRED")
    held=sum(not batch.media_scope_hint(e) for e in rows)
    if not held:
        raise ValueError("DEFERRED_CYCLE_POLICY_NOT_APPLICABLE")
    frozen_raw=batch.read_private(batch.frozen_path(current))
    state_raw=batch.read_private(current/PROGRESS,4*batch.MAX_MANIFEST)
    paths={p for e in rows for p in (e["source"],*e["copy_paths"].values())}
    record={"schema":"jodata-retention-deferred-cycle-v1",
            "manifest_sha256":pin,
            "frozen_sha256":hashlib.sha256(frozen_raw).hexdigest(),
            "progress_sha256":hashlib.sha256(state_raw).hexdigest(),
            "retention_scope_held":held,"deferred_count":len(rows),
            "deferred_bytes":sum(e["allocated_bytes"] for e in rows),
            "removed":0,"approval":False,"data_action":"NONE"}
    return record,paths


def closed_deferred(current):
    p=current/DEFERRED_CLOSE
    if not exists_strict(p):
        return None
    raw=batch.read_private(p,8192)
    record,paths=deferred_evidence(current)
    if json.loads(raw)!=record:
        raise ValueError("DEFERRED_CYCLE_DRIFT")
    return "deferred-"+hashlib.sha256(raw).hexdigest(),paths


INTERRUPTED_CLOSE = "cycle-interrupted-deferred.json"


def interrupted_evidence(current):
    """Classify a finished execution window without issuing new authority.

    Only regular, exactly approved media batches with at least one durable
    removal and exclusively bare INTENT holds may be deferred. Pending,
    automatically retryable and malformed receipts are not terminal evidence.
    The held paths remain protected; a hold is never counted as a removal.
    """
    import cycle7_manifest_gate as gate
    from jodata_core.recovery_plan import receipt_chain
    approval_path=batch.approval_path(current)
    if not exists_strict(approval_path):
        return None
    private_dir(approval_path.parent)
    env=batch.approval.read_envelope(approval_path,max_manifest_bytes=batch.MAX_MANIFEST)
    if env is None:
        raise ValueError("INTERRUPTED_APPROVAL_INVALID")
    pin,raw=env
    if batch.read_private(current/MANIFEST)!=raw:
        raise ValueError("INTERRUPTED_MANIFEST_DRIFT")
    entries=batch.exact_plan(raw,pin)["entries"]
    if not all(batch.media_scope_hint(e) for e in entries):
        return None
    if not gate.regular_prepared_mode(current,raw,pin):
        return None
    attempts,latest,count=batch.recovery_history(current,pin,entries)
    rows=[];removed=[];held=[]
    for i,e in enumerate(entries):
        attempt,receipt=batch.effective_journal(current,pin,i,attempts)
        if (attempt!=attempts.get(i,pin) or receipt.parent!=approval_path.parent
                or not exists_strict(receipt)):
            return None
        try:
            journal=batch.read_private(receipt,8192)
            events,state,_=receipt_chain(journal,attempt,i)
        except (OSError,ValueError,TypeError,UnicodeError,RecursionError):
            return None
        if state=="REMOVED":
            size=events[-1].get("allocated_bytes")
            if type(size) is not int or size!=e["allocated_bytes"]:
                return None
            removed.append(e)
        elif state=="INTENT_ONLY":
            held.append(e)
        else:
            return None
        rows.append({"index":i,"attempt_sha256":attempt,"receipt_sha256":hashlib.sha256(journal).hexdigest(),
                     "state":state})
    if not removed or not held:
        return None
    paths={p for e in entries for p in (e["source"],*e["copy_paths"].values())}
    record={"schema":"jodata-interrupted-deferred-cycle-v1","manifest_sha256":pin,
            "approval_sha256":hashlib.sha256(batch.read_private(approval_path,2*batch.MAX_MANIFEST+4464)).hexdigest(),
            "frozen_sha256":hashlib.sha256(batch.read_private(batch.frozen_path(current))).hexdigest(),
            "progress_sha256":hashlib.sha256(batch.read_private(current/PROGRESS,4*batch.MAX_MANIFEST)).hexdigest(),
            "recovery_latest_sha256":latest,"recovery_grants":count,"receipts":rows,
            "removed":len(removed),"allocated_removed_bytes":sum(e["allocated_bytes"] for e in removed),
            "held_count":len(held),"held_bytes":sum(e["allocated_bytes"] for e in held),
            "authorizes_deletion":False,"data_action":"NONE"}
    return record,paths,removed


def interrupted_record_bytes(record):
    return (json.dumps(record,sort_keys=True)+"\n").encode()


def closed_interrupted(current):
    path=current/INTERRUPTED_CLOSE
    if not exists_strict(path):
        return None
    raw=batch.read_private(path,batch.MAX_MANIFEST)
    result=interrupted_evidence(current)
    if result is None or raw!=interrupted_record_bytes(result[0]):
        raise ValueError("INTERRUPTED_CYCLE_DRIFT")
    record,paths,_=result
    return "interrupted-"+hashlib.sha256(raw).hexdigest(),paths,record["removed"]


def closed_review(current):
    empty=closed_empty(current)
    deferred=closed_deferred(current)
    interrupted=closed_interrupted(current)
    if sum(x is not None for x in (empty,deferred,interrupted))>1:
        raise ValueError("CYCLE_CLOSURE_CONFLICT")
    if interrupted is not None:
        return interrupted
    old=empty or deferred
    return (*old,0) if old is not None else None


def defer_interrupted(current,reports,protected,mounted):
    result=interrupted_evidence(current)
    if result is None:
        return None
    record,paths,removed=result
    if not new_candidates(reports,protected|paths):
        return None
    # Match the existing complete-cycle rollover safety rule for entries
    # actually removed. Held entries require no new action or authority.
    confirm_previous(removed,mounted)
    import cycle7_manifest_gate as gate
    gate.exclusive(current/INTERRUPTED_CLOSE,interrupted_record_bytes(record))
    return record


def defer_unapproved(current):
    if not exists_strict(current/MANIFEST) or exists_strict(batch.approval_path(current)):
        return None
    raw=batch.read_private(current/MANIFEST)
    pin=hashlib.sha256(raw).hexdigest()
    entries=batch.exact_plan(raw,pin)["entries"]
    if all(batch.media_scope_hint(e) for e in entries):
        return None
    record,_=deferred_evidence(current)
    import cycle7_manifest_gate as gate
    gate.exclusive(current/DEFERRED_CLOSE,(json.dumps(record,sort_keys=True)+"\n").encode())
    return record


def new_candidates(reports,excluded):
    raw=batch.read_private(reports/"dubletten_dauerbetrieb.json",4*batch.MAX_MANIFEST)
    report=json.loads(raw)
    for row in batch.review_rows(report):
        try:
            entry=batch.candidate(row)
        except (ValueError,TypeError,KeyError):
            continue
        if entry["source"] not in excluded and batch.media_scope_hint(entry):
            return True
    return False


def close_empty(current,reports,protected):
    record,sources=empty_evidence(current)
    if not new_candidates(reports,protected|sources):
        return False
    raw=(json.dumps(record,sort_keys=True)+"\n").encode()
    fd=os.open(current/EMPTY_CLOSE,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(raw);f.flush();os.fsync(f.fileno())
    fd=os.open(current,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
    return True


def context(reports, *, create=False, mounted=None):
    private_dir(reports)
    root=reports/"dubletten-zyklen"
    current=reports
    protected=set();count=0;number=0;seen=set()
    for _ in range(MAX_CYCLES):
        empty=closed_review(current)
        if empty is not None:
            pin,sources,removed_count=empty
            if pin in seen:
                raise ValueError("CYCLE_LOOP")
            seen.add(pin)
            child=root/pin
            if exists_strict(root):
                private_dir(root)
            if exists_strict(child):
                protected.update(sources);number+=1;count+=removed_count
                current=private_dir(child);continue
            if not create or not new_candidates(reports,protected|sources):
                if removed_count:
                    return current,protected|sources,count+removed_count,number
                return current,protected,count,number
            protected.update(sources);number+=1;count+=removed_count
            mkdir_private(root)
            return mkdir_private(child),protected,count,number
        result=completed(current)
        if result is None:
            return current,protected,count,number
        pin,entries=result
        if pin in seen:
            raise ValueError("CYCLE_LOOP")
        seen.add(pin)
        protected.update(e["source"] for e in entries)
        protected.update(path for e in entries for path in e["copy_paths"].values())
        count+=len(entries);number+=1
        child=root/pin
        if os.path.lexists(root):
            private_dir(root)
        if os.path.lexists(child):
            current=private_dir(child)
            continue
        if not create:
            return current,protected,count,number
        confirm_previous(entries,mounted)
        mkdir_private(root)
        current=mkdir_private(child)
        return current,protected,count,number
    raise ValueError("CYCLE_LIMIT")

def prepare(reports,progress,mounted):
    current,protected,prior_count,number=context(reports,create=True,mounted=mounted)
    if closed_review(current) is not None:
        return "WAIT_PROOF",{"reason":"CLOSED_REVIEW_WAIT_NEW_CANDIDATES","cycle":number+1,
                              "prior_completed_files":prior_count,"data_action":"NONE"}
    record=defer_unapproved(current)
    if record is not None:
        child,_,_,next_number=context(reports,create=True,mounted=mounted)
        return ("CONTINUE" if child!=current else "WAIT_PROOF"),{
            **record,"reason":"UNAPPROVED_RETENTION_CYCLE_DEFERRED",
            "cycle":next_number+1,"prior_completed_files":prior_count}
    state,info=batch.prepare(current,progress,mounted,report_source=reports,protected=protected,
                             eligible=batch.media_scope_hint)
    # Previously frozen mixed rows can finish preparation without rewriting
    # their evidence. They are then deferred, not offered as a new grant.
    if state=="DONE" and not exists_strict(batch.approval_path(current)):
        record=defer_unapproved(current)
        if record is not None:
            child,_,_,next_number=context(reports,create=True,mounted=mounted)
            return ("CONTINUE" if child!=current else "WAIT_PROOF"),{
                **record,"reason":"UNAPPROVED_RETENTION_CYCLE_DEFERRED",
                "cycle":next_number+1,"prior_completed_files":prior_count}
    if (state=="WAIT_PROOF" and info.get("reason")=="NO_ELIGIBLE_ENTRIES"
            and info.get("blocked_count")==0
            and info.get("checked")==info.get("total")==info.get("reference_blocked_count")
            and close_empty(current,reports,protected)):
        child,_,_,next_number=context(reports,create=True,mounted=mounted)
        return "CONTINUE",{**info,"reason":"EMPTY_CYCLE_CLOSED",
                           "cycle":next_number+1,"prior_completed_files":prior_count,
                           "data_action":"NONE"}
    if "manifest" in info:
        info["manifest"]=str((current/info["manifest"]).relative_to(reports))
    return state,{**info,"cycle":number+1,"prior_completed_files":prior_count}

def execute(reports,mounted,health,progress=None):
    current,protected,prior_count,number=context(reports)
    if closed_review(current) is not None:
        return "WAIT_APPROVAL",{"reason":"CLOSED_REVIEW_NO_APPROVAL","cycle":number+1,
                                 "prior_completed_files":prior_count,"data_action":"NONE"}
    result=completed(current)
    if result is not None:
        # Keep completed result visible until the preparation job creates a successor.
        state,info=batch.execute(current,mounted,health,progress)
        return state,{**info,"completed_files_all_cycles":prior_count}
    if os.path.lexists(current/MANIFEST):
        raw=batch.read_private(current/MANIFEST)
        import hashlib
        entries=batch.exact_plan(raw,hashlib.sha256(raw).hexdigest())["entries"]
        if any(e["source"] in protected for e in entries):
            raise ValueError("PREVIOUS_CYCLE_PATH")
    state,info=batch.execute(current,mounted,health,progress)
    if state=="WAIT_PROOF" and info.get("blocked",{}).get("INTERRUPTED_RECEIPT",0):
        record=defer_interrupted(current,reports,protected,mounted)
        if record is not None:
            # Close only the execution phase. The old manifest and grant stay
            # immutable and the held entries never enter the successor.
            return "DONE",{**info,"reason":"INTERRUPTED_CYCLE_DEFERRED",
                "removed":record["removed"],"allocated_removed_bytes":record["allocated_removed_bytes"],
                "held_count":record["held_count"],"held_bytes":record["held_bytes"],
                "completed_files_all_cycles":prior_count+record["removed"],
                "prior_completed_files":prior_count,"cycle":number+1,
                "authorizes_deletion":False,"data_action":"NONE"}
    if state=="DONE":
        finished=completed(current)
        if finished is not None:
            info={**info,"completed_files_all_cycles":prior_count+len(finished[1])}
    return state,{**info,"prior_completed_files":prior_count,"cycle":number+1}

def register(reports,manifest,pin):
    current,protected,_,_=context(reports)
    if closed_review(current) is not None or completed(current) is not None:
        raise ValueError("CYCLE_ALREADY_COMPLETE")
    prepared=current/MANIFEST
    if manifest.absolute()!=prepared.absolute():
        raise ValueError("NOT_ACTIVE_CYCLE_MANIFEST")
    raw=batch.read_private(prepared)
    entries=batch.exact_plan(raw,pin)["entries"]
    import cycle7_manifest_gate as gate
    if not gate.prepared_mode(current,raw,pin):
        raise ValueError("FRESH_PREPARATION_REQUIRED")
    if not all(batch.media_scope_hint(e) for e in entries):
        raise ValueError("RETENTION_CLASS_REQUIRES_SEPARATE_PROOF")
    if any(e["source"] in protected for e in entries):
        raise ValueError("PREVIOUS_CYCLE_PATH")
    batch.approval.register(current,prepared,pin,validate=batch.exact_plan,
        target_path=batch.approval_path,max_manifest_bytes=batch.MAX_MANIFEST)


def register_recovery(reports,manifest,pin):
    """Called under the existing owner lock, only by a new explicit operator grant."""
    current,protected,_,_=context(reports)
    if closed_review(current) is not None:
        raise ValueError("CYCLE_ALREADY_COMPLETE")
    original=batch.approval.read_envelope(batch.approval_path(current),max_manifest_bytes=batch.MAX_MANIFEST)
    if original is None:
        raise ValueError("RECOVERY_ORIGINAL_APPROVAL")
    oldpin,raw=original
    entries=batch.exact_plan(raw,oldpin)["entries"]
    if batch.read_private(current/MANIFEST)!=raw:
        raise ValueError("RECOVERY_ORIGINAL_DRIFT")
    import cycle7_manifest_gate as gate
    if not gate.prepared_mode(current,raw,oldpin):
        raise ValueError("RECOVERY_REQUIRES_STRICT_REFERENCE")
    if any(e["source"] in protected for e in entries):
        raise ValueError("RECOVERY_PROTECTED")
    attempts,previous,count=batch.recovery_history(current,oldpin,entries)
    target=batch.recovery_grant_path(current,count+1)
    if exists_strict(target):
        raise ValueError("RECOVERY_ALREADY_REGISTERED")
    def validate(newraw,newpin):
        if newpin!=pin:
            raise ValueError("RECOVERY_PIN")
        selected=batch.recovery_plan(current,newraw,newpin,oldpin,entries,
                                     previous_pin=previous,attempts=attempts)
        if any(exists_strict(batch.journal_path(current,newpin,i)) for i in selected):
            raise ValueError("RECOVERY_JOURNAL_EXISTS")
        return selected
    def target_path(reports):
        if reports!=current:
            raise ValueError("RECOVERY_SCOPE")
        return target
    batch.approval.register(current,manifest,pin,validate=validate,
        target_path=target_path,max_manifest_bytes=batch.MAX_MANIFEST)
