"""Journaled duplicate retirement, driven only by a trusted local adapter.

The adapter must authenticate an exact operator approval and supply validated
source roots, independent keeper devices, file proofs, health, reference checks,
and scoped directory handles. This module does not grant authorization or
discover disks. It is not a standalone cleanup command. Keep live execution
under the existing exclusive worker lock; CI uses temporary synthetic files.
"""
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
import json
import hashlib
import re
import os
import sqlite3
import stat
import subprocess
import time
from .recovery_plan import receipt_chain,MAX_SAFE_ABORTS,SAFE_ABORT_REASON

# These are the only explicitly allowlisted human-readable diagnostics
# emitted by scoped_directory. Keep the writer and display validator aligned.
_DIRECTORY_DIAGNOSTIC_CODES = frozenset({"directory device changed","Invalid directory scope"})

def receipt_observation(adapter, receipt, pin, attempt_pin, index, entry):
    """Classify a journal already in the approved directory, without changing it."""
    row={"index":index,"attempt":"original" if attempt_pin==pin else "recovery",
         "attempt_sha256":attempt_pin,"state":"INVALID_RECEIPT"}
    try:
        journal=adapter.read_private(receipt,8192)
        events,state,aborts=receipt_chain(journal,attempt_pin,index)
    except (OSError,ValueError,TypeError,UnicodeError,RecursionError):
        return row
    if state=="REMOVED":
        if type(events[-1].get("allocated_bytes")) is int and events[-1]["allocated_bytes"]==entry["allocated_bytes"]:
            row["state"]="REMOVED"
    elif state in ("INTENT_ONLY","SAFE_ABORT"):
        row["state"]=state
        row["receipt_sha256"]=hashlib.sha256(journal).hexdigest()
        if state=="SAFE_ABORT":row["safe_aborts"]=aborts
    return row


def open_retry_receipt(receipt,expected,attempt,index):
    """Open the same private journal for append, only after exact abort proof."""
    fd=os.open(receipt,os.O_RDWR|os.O_APPEND|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        before=os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid!=os.getuid()
                or before.st_mode&0o077 or before.st_nlink!=1 or before.st_size>8192):
            raise ValueError("RETRY_JOURNAL_IDENTITY")
        raw=b""
        while len(raw)<=8192:
            block=os.read(fd,8193-len(raw))
            if not block:break
            raw+=block
        _,state,aborts=receipt_chain(raw,attempt,index)
        def identity(st):
            return (st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_nlink,
                    st.st_size,st.st_mtime_ns,st.st_ctime_ns)
        if (state!="SAFE_ABORT" or aborts!=expected["safe_aborts"]
                or hashlib.sha256(raw).hexdigest()!=expected["receipt_sha256"]
                or identity(before)!=identity(os.fstat(fd))
                or identity(before)!=identity(receipt.lstat())):
            raise ValueError("RETRY_JOURNAL_CHANGED")
        return fd
    except BaseException:
        os.close(fd);raise


def prior_diagnosis(row, progress, pin):
    """Reuse only display metadata bound to the exact current intent bytes."""
    if row["state"]!="INTENT_ONLY" or not isinstance(progress,dict) or progress.get("manifest_sha256")!=pin:
        return
    previous=progress.get("interrupted_receipts")
    if not isinstance(previous,list) or len(previous)>256:
        return
    matches=[v for v in previous if isinstance(v,dict) and
             all(v.get(k)==row[k] for k in ("index","attempt_sha256","receipt_sha256","state"))]
    if len(matches)!=1:
        return
    d=matches[0].get("diagnostic")
    if (isinstance(d,dict) and set(d)=={"index","phase","code","errno"}
            and type(d["index"]) is int and d["index"]==row["index"]
            and isinstance(d["phase"],str) and re.fullmatch(r"[A-Za-z0-9_]{1,80}",d["phase"])
            and isinstance(d["code"],str)
            and (re.fullmatch(r"[A-Za-z0-9_]{1,80}",d["code"])
                 or d["code"] in _DIRECTORY_DIAGNOSTIC_CODES)
            and (d["errno"] is None or type(d["errno"]) is int and 0<=d["errno"]<=65535)):
        row["diagnostic"]=dict(d)


def stale_observations(progress,pin,entry_count):
    """Keep the last observations during I/O waits, explicitly not fresh proof."""
    if not isinstance(progress,dict) or progress.get("manifest_sha256")!=pin:
        return []
    previous=progress.get("interrupted_receipts")
    if not isinstance(previous,list) or len(previous)>min(entry_count,256):
        return []
    rows={}
    for old in previous:
        if not isinstance(old,dict):
            return []
        i=old.get("index")
        attempt=old.get("attempt_sha256")
        state=old.get("state")
        if (type(i) is not int or not 0<=i<entry_count or i in rows
                or not isinstance(attempt,str) or not re.fullmatch(r"[a-f0-9]{64}",attempt)
                or state not in ("INTENT_ONLY","INVALID_RECEIPT","INVALID_LOCATION")):
            return []
        row={"index":i,"attempt":"original" if attempt==pin else "recovery",
             "attempt_sha256":attempt,"state":state}
        if state=="INTENT_ONLY":
            digest=old.get("receipt_sha256")
            if not isinstance(digest,str) or not re.fullmatch(r"[a-f0-9]{64}",digest):
                return []
            row["receipt_sha256"]=digest
            prior_diagnosis(row,progress,pin)
        rows[i]=row
    return [rows[i] for i in sorted(rows)]


def execute(reports,mounted,health,progress=None,*,adapter):
    """Resume only exact approved entries; one durable receipt per file."""
    env=adapter.approval.read_envelope(adapter.approval_path(reports),max_manifest_bytes=adapter.MAX_MANIFEST)
    if env is None:
        return "WAIT_APPROVAL",{"reason":"NO_APPROVED_MANIFEST"}
    pin,raw=env
    m=adapter.exact_plan(raw,pin)
    if adapter.read_private(adapter.prepared_manifest_path(reports))!=raw:
        raise ValueError("APPROVAL_NOT_PREPARED_MANIFEST")
    entries=m["entries"]
    strict=adapter.strict_mode(reports,raw,pin)
    if strict:
        why=adapter.io_reason()
        if why:
            info={"reason":why,"manifest_sha256":pin}
            prior=stale_observations(progress,pin,len(entries))
            if prior:
                info.update(interrupted_receipts=prior,interrupted_receipts_fresh=False)
            return "WAIT_RESOURCES",info
    folder=adapter.approval_path(reports).parent
    if not adapter.bv.no_link_dir(folder):
        raise ValueError("AUDIT_DIR")
    recovery=adapter.recovery_authority(reports,pin,entries)
    if recovery and not strict:
        raise ValueError("RECOVERY_REQUIRES_STRICT_REFERENCE")
    total=0;done=0;waiting=Counter();pending=[];interrupted={};safe_retries={}
    def safe_allowed(e):
        return strict and getattr(adapter,"safe_retry_allowed",lambda *a:False)(reports,raw,pin,e)
    def report(state,info):
        # Diagnostic observations never affect admission, removal or recovery.
        if interrupted:
            info["manifest_sha256"]=pin
            info["interrupted_receipts"]=[interrupted[i] for i in sorted(interrupted)]
            info["interrupted_receipts_fresh"]=True
        return state,info
    for i,e in enumerate(entries):
        attempt_pin,receipt=adapter.effective_journal(reports,pin,i,recovery)
        # Only the approved journal directory is durably synced below. A
        # different parent is never an authorized receipt location.
        if attempt_pin!=recovery.get(i,pin) or receipt.parent != folder:
            waiting["INTERRUPTED_RECEIPT"]+=1
            interrupted[i]={"index":i,"attempt":"original" if attempt_pin==pin else "recovery",
                            "attempt_sha256":attempt_pin,"state":"INVALID_LOCATION"}
            continue
        try:
            receipt.lstat()
        except FileNotFoundError:
            pending.append((i,e,receipt))
            continue
        except OSError:
            waiting["INTERRUPTED_RECEIPT"]+=1
            interrupted[i]={"index":i,"attempt":"original" if attempt_pin==pin else "recovery",
                            "attempt_sha256":attempt_pin,"state":"INVALID_RECEIPT"}
            continue
        else:
            row=receipt_observation(adapter,receipt,pin,attempt_pin,i,e)
            if row["state"]=="REMOVED":
                done+=1;total+=e["allocated_bytes"]
            elif row["state"]=="SAFE_ABORT" and safe_allowed(e):
                safe_retries[i]=row
                pending.append((i,e,receipt))
            else:
                waiting["INTERRUPTED_RECEIPT"]+=1
                prior_diagnosis(row,progress,pin)
                interrupted[i]=row
    if not pending:
        return report("WAIT_PROOF" if waiting else "DONE",
                      {"removed":done,"allocated_removed_bytes":total,"blocked":dict(waiting)})
    # Refuse stale/missing health, but do not make unrelated ready entries wait.
    health_rows=health()
    healthy=[(i,e,p) for i,e,p in pending if all(
        health_rows.get(r,{}).get("state")==adapter.healthy_state
        for r in ({e["source_role"]}|set(e["copy_paths"])))]
    if len(healthy)!=len(pending):
        waiting["HEALTH"]+=len(pending)-len(healthy)
    if not healthy:
        return report("WAIT_PROOF",{"removed":done,"allocated_removed_bytes":total,"blocked":dict(waiting)})
    # Only scan the candidates this tick can actually process.
    # Rotate past blocked candidates, without treating them as removed.
    cursor=(progress or {}).get("next_index",0)
    if type(cursor) is not int or not 0 <= cursor < len(entries):
        cursor=0
    if (progress or {}).get("manifest_sha256")!=pin:
        cursor=0
    window=sorted(healthy,key=lambda row:(row[0]-cursor)%len(entries))[:1 if strict else 8]
    started=time.monotonic()
    strict_deadline=started+85
    fresh_proof=None
    if strict:
        # Keep the exact full hash proof but perform it BEFORE the fresh reference scan.
        # The strict window contains one candidate. Total original time budget stays 85 s.
        index,entry,_=window[0]
        try:
            if adapter.verify_entry(entry,mounted,min(started+55,strict_deadline-10))!=entry:
                raise ValueError("FINGERPRINT_CHANGED")
        except (OSError,ValueError,subprocess.SubprocessError):
            return report("WAIT_PROOF",{"reason":"FRESH_CONTENT_RECHECK_FAILED","removed":done,
                "allocated_removed_bytes":total,"total":len(entries),"blocked":{"PROOF_OR_IO":1},
                "next_index":(index+1)%len(entries),"manifest_sha256":pin})
    reference_started=time.monotonic()
    try:
        scan_entries=[e for _,e,_ in window]
        if strict:
            fresh_proof=adapter.fresh_reference(scan_entries,min(reference_started+30,strict_deadline-5))
            used=fresh_proof["found"]
        else:
            byte_budget=adapter.execution_reference_byte_budget(pin)
            if byte_budget == adapter.DEFAULT_REFERENCE_BYTES:
                used=adapter.references(scan_entries,started+30)
            else:
                used=adapter.references(scan_entries,started+30,byte_budget=byte_budget)
    except TimeoutError as error:
        return report("RETRY",{"removed":done,"allocated_removed_bytes":total,"total":len(entries),
                       "blocked":dict(waiting),"last_error":"TimeoutError",
                       "phase":"REFERENCE_SCAN","reference_error":str(error),
                       "reference_checked_candidates":len(window),"next_index":cursor,
                       "manifest_sha256":pin})
    except (OSError,ValueError,sqlite3.Error):
        if not strict:raise
        return report("WAIT_PROOF",{"reason":"FRESH_REFERENCE_INCOMPLETE","removed":done,"allocated_removed_bytes":total,"manifest_sha256":pin,"next_index":cursor})
    reference_seconds=round(time.monotonic()-reference_started,3)
    deadline=strict_deadline if strict else time.monotonic()+55
    initially_done=done
    diagnostic=None
    for i,e,receipt in window:
        attempt_pin=recovery.get(i,pin)
        if time.monotonic()>deadline-10:
            break
        cursor=(i+1)%len(entries)
        if e["source"] in used:
            waiting["REFERENCE"]+=1;continue
        phase="CONTENT_IDENTITY"
        try:
            # Strict candidate already verified before the fresh reference scan.
            # The original media/keeper/source identity and final reference gates below remain mandatory.
            if not strict and adapter.verify_entry(e,mounted,deadline)!=e:
                raise ValueError("FINGERPRINT_CHANGED")
            phase="MEDIA_IDENTITY"
            media=adapter.baseline(e,mounted)
            source=Path(e["source"]);role=e["source_role"]
            root=adapter.source_root(role,source)
            phase="KEEPER_IDENTITY"
            for keeper,path in e["copy_paths"].items():
                if list(adapter.audit.inode_fields(Path(path).lstat()))!=e["fingerprints"][keeper]:
                    raise ValueError("KEEPER_CHANGED")
            phase="HEALTH"
            if not all(health().get(r,{}).get("state")==adapter.healthy_state for r in media):
                raise ValueError("HEALTH_CHANGED")
            phase="OPEN_SCOPED_HANDLES"
            with ExitStack() as guard:
                parent=guard.enter_context(adapter.autopilot.scoped_directory(root,source.parent,media[role][2]))
                handles=[]
                for keeper,path in e["copy_paths"].items():
                    p=Path(path)
                    kparent=guard.enter_context(adapter.autopilot.scoped_directory(media[keeper][0],p.parent,media[keeper][2]))
                    kfd=os.open(p.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=kparent)
                    guard.callback(os.close,kfd)
                    if not stat.S_ISREG(os.fstat(kfd).st_mode):
                        raise ValueError("KEEPER_NOT_FILE")
                    handles.append((keeper,p.name,kparent,kfd))
                def keepers_unchanged():
                    return all(list(adapter.audit.inode_fields(os.fstat(fd)))==e["fingerprints"][k]
                               and list(adapter.audit.inode_fields(os.stat(n,dir_fd=kp,follow_symlinks=False)))==e["fingerprints"][k]
                               for k,n,kp,fd in handles)
                phase="SOURCE_BUSY_AND_IDENTITY"
                use=subprocess.run(adapter.source_use_command(source),capture_output=True,timeout=4)
                info=os.stat(source.name,dir_fd=parent,follow_symlinks=False)
                if (use.returncode!=1 or use.stderr or info.st_nlink!=1 or info.st_uid!=os.getuid()
                        or not stat.S_ISREG(info.st_mode) or list(adapter.audit.inode_fields(info))!=e["fingerprints"][role]
                        or adapter.baseline(e,mounted)!=media or not keepers_unchanged()):
                    raise ValueError("SOURCE_BUSY_OR_CHANGED")
                phase="REFERENCE_BEFORE_INTENT"
                if strict and not adapter.current_reference(fresh_proof,scan_entries,deadline):
                    raise ValueError("FRESH_REFERENCE_CHANGED")
                phase="INTENT_WRITE"
                before=os.fstatvfs(parent);free=before.f_bavail*before.f_frsize
                retry=safe_retries.get(i)
                fd=(open_retry_receipt(receipt,retry,attempt_pin,i) if retry else
                    os.open(receipt,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600))
                with os.fdopen(fd,"a" if retry else "w") as stream:
                    adapter.audit.audit(stream,"INTENT",manifest_sha256=attempt_pin,index=i)
                    phase="INTENT_DIRECTORY_SYNC"
                    with adapter.autopilot.scoped_directory(reports,folder,folder.stat().st_dev) as journal_dir:
                        os.fsync(journal_dir)
                    phase="LAST_IDENTITY"
                    last=os.stat(source.name,dir_fd=parent,follow_symlinks=False)
                    if (not stat.S_ISREG(last.st_mode) or last.st_uid!=os.getuid() or last.st_nlink!=1
                            or list(adapter.audit.inode_fields(last))!=e["fingerprints"][role]
                            or not keepers_unchanged()):
                        raise ValueError("LAST_IDENTITY_CHANGED")
                    phase="REFERENCE_AFTER_INTENT"
                    if strict and not adapter.current_reference(fresh_proof,scan_entries,deadline):
                        # This branch is reached only before the unlink call. Never
                        # synthesize an abort from a prior status or an old intent.
                        # Preserve every existing event; a failed/partial journal
                        # write or an unpaired INTENT still requires manual recovery.
                        if (safe_allowed(e) and (retry or {}).get("safe_aborts",0)<MAX_SAFE_ABORTS
                                and keepers_unchanged()):
                            retained=os.stat(source.name,dir_fd=parent,follow_symlinks=False)
                            if (stat.S_ISREG(retained.st_mode) and retained.st_uid==os.getuid()
                                    and retained.st_nlink==1 and
                                    list(adapter.audit.inode_fields(retained))==e["fingerprints"][role]):
                                # INTENT was flushed and synced. Bind the abort to
                                # every byte preceding it, including earlier retries.
                                prior=os.pread(stream.fileno(),8193,0)
                                _,state,aborts=receipt_chain(prior,attempt_pin,i)
                                if state!="INTENT_ONLY" or aborts!=(retry or {}).get("safe_aborts",0):
                                    raise ValueError("RETRY_JOURNAL_CHANGED")
                                adapter.audit.audit(stream,"SAFE_ABORT",manifest_sha256=attempt_pin,index=i,
                                                    reason=SAFE_ABORT_REASON,prior_sha256=hashlib.sha256(prior).hexdigest())
                        raise ValueError("FRESH_REFERENCE_CHANGED_AFTER_INTENT")
                    phase="LAST_IDENTITY"
                    last=os.stat(source.name,dir_fd=parent,follow_symlinks=False)
                    if (not stat.S_ISREG(last.st_mode) or last.st_uid!=os.getuid() or last.st_nlink!=1
                            or list(adapter.audit.inode_fields(last))!=e["fingerprints"][role]
                            or not keepers_unchanged() or time.monotonic()>=deadline):
                        raise ValueError("LAST_IDENTITY_CHANGED")
                    phase="REMOVE_AND_SYNC"
                    os.unlink(source.name,dir_fd=parent)
                    os.fsync(parent)
                    after=os.fstatvfs(parent)
                    phase="RESULT_WRITE"
                    adapter.audit.audit(stream,"REMOVED",manifest_sha256=attempt_pin,index=i,
                                allocated_bytes=e["allocated_bytes"],actual_delta_available_bytes=after.f_bavail*after.f_frsize-free)
                done+=1;total+=e["allocated_bytes"]
        except (OSError,ValueError,subprocess.SubprocessError) as error:
            waiting["PROOF_OR_IO"]+=1
            if strict:
                allowed={"FINGERPRINT_CHANGED","KEEPER_CHANGED","HEALTH_CHANGED","KEEPER_NOT_FILE",
                         "SOURCE_BUSY_OR_CHANGED","FRESH_REFERENCE_CHANGED","LAST_IDENTITY_CHANGED",
                         "FRESH_REFERENCE_CHANGED_AFTER_INTENT","INVENTORY_TIME","REFERENCE_TIME",
                         "REFERENCE_SCOPE_CHANGED","REFERENCE_ROOT_LINK","MIXXX_IDENTITY","MIXXX_MISSING",
                         "MIXXX_PARENT"} | _DIRECTORY_DIAGNOSTIC_CODES
                code=str(error) if isinstance(error,(ValueError,OSError)) and str(error) in allowed else type(error).__name__
                diagnostic={"index":i,"phase":phase,"code":code,
                            "errno":error.errno if isinstance(error,OSError) else None}
            # Observe any newly created receipt without reopening execution.
            # An ambiguous remove or result-write failure stays blocked.
            if receipt.parent==folder and os.path.lexists(receipt):
                row=receipt_observation(adapter,receipt,pin,attempt_pin,i,e)
                if row["state"] not in ("REMOVED","SAFE_ABORT"):
                    if row["state"]=="INTENT_ONLY" and strict and diagnostic is not None:
                        row["diagnostic"]=dict(diagnostic)
                    interrupted[i]=row
    return report("DONE" if done==len(entries) else "CONTINUE" if done>initially_done or not waiting else "WAIT_PROOF",{
        "removed":done,"allocated_removed_bytes":total,"total":len(entries),"blocked":dict(waiting),
        "next_index":cursor,"manifest_sha256":pin,"reference_checked_candidates":len(window),
        "reference_seconds":reference_seconds,**({"diagnostic":diagnostic} if diagnostic is not None else {})})
