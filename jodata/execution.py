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
import os
import sqlite3
import stat
import subprocess
import time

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
        if why:return "WAIT_RESOURCES",{"reason":why,"manifest_sha256":pin}
    folder=adapter.approval_path(reports).parent
    if not adapter.bv.no_link_dir(folder):
        raise ValueError("AUDIT_DIR")
    recovery=adapter.recovery_authority(reports,pin,entries)
    if recovery and not strict:
        raise ValueError("RECOVERY_REQUIRES_STRICT_REFERENCE")
    total=0;done=0;waiting=Counter();pending=[]
    for i,e in enumerate(entries):
        attempt_pin,receipt=adapter.effective_journal(reports,pin,i,recovery)
        # Only the approved journal directory is durably synced below. A
        # different parent is never an authorized receipt location.
        if receipt.parent != folder:
            waiting["INTERRUPTED_RECEIPT"]+=1
            continue
        if os.path.lexists(receipt):
            try:
                journal=adapter.read_private(receipt,8192)
                events=[json.loads(line) for line in journal.split(b"\n")[:-1]] if journal.endswith(b"\n") else []
            except (OSError,ValueError,TypeError,UnicodeError):
                events=[]
            if (len(events)==2 and all(isinstance(x,dict) for x in events)
                    and events[0].get("event")=="INTENT" and events[1].get("event")=="REMOVED"
                    and all(x.get("manifest_sha256")==attempt_pin and type(x.get("index")) is int and x["index"]==i for x in events)
                    and type(events[1].get("allocated_bytes")) is int and events[1]["allocated_bytes"]==e["allocated_bytes"]):
                done+=1;total+=events[1]["allocated_bytes"]
            else:
                waiting["INTERRUPTED_RECEIPT"]+=1
        else:
            pending.append((i,e,receipt))
    if not pending:
        return ("WAIT_PROOF" if waiting else "DONE"),{"removed":done,"allocated_removed_bytes":total,"blocked":dict(waiting)}
    # Refuse stale/missing health, but do not make unrelated ready entries wait.
    health_rows=health()
    healthy=[(i,e,p) for i,e,p in pending if all(
        health_rows.get(r,{}).get("state")==adapter.healthy_state
        for r in ({e["source_role"]}|set(e["copy_paths"])))]
    if len(healthy)!=len(pending):
        waiting["HEALTH"]+=len(pending)-len(healthy)
    if not healthy:
        return "WAIT_PROOF",{"removed":done,"allocated_removed_bytes":total,"blocked":dict(waiting)}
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
            return "WAIT_PROOF",{"reason":"FRESH_CONTENT_RECHECK_FAILED","removed":done,
                "allocated_removed_bytes":total,"total":len(entries),"blocked":{"PROOF_OR_IO":1},
                "next_index":(index+1)%len(entries),"manifest_sha256":pin}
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
        return "RETRY",{"removed":done,"allocated_removed_bytes":total,"total":len(entries),
                       "blocked":dict(waiting),"last_error":"TimeoutError",
                       "phase":"REFERENCE_SCAN","reference_error":str(error),
                       "reference_checked_candidates":len(window),"next_index":cursor,
                       "manifest_sha256":pin}
    except (OSError,ValueError,sqlite3.Error):
        if not strict:raise
        return "WAIT_PROOF",{"reason":"FRESH_REFERENCE_INCOMPLETE","removed":done,"allocated_removed_bytes":total,"manifest_sha256":pin,"next_index":cursor}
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
                fd=os.open(receipt,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
                with os.fdopen(fd,"w") as stream:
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
                         "MIXXX_PARENT","directory device changed","Invalid directory scope"}
                code=str(error) if isinstance(error,(ValueError,OSError)) and str(error) in allowed else type(error).__name__
                diagnostic={"index":i,"phase":phase,"code":code,
                            "errno":error.errno if isinstance(error,OSError) else None}
    return ("DONE" if done==len(entries) else "CONTINUE" if done>initially_done or not waiting else "WAIT_PROOF"),{
        "removed":done,"allocated_removed_bytes":total,"total":len(entries),"blocked":dict(waiting),
        "next_index":cursor,"manifest_sha256":pin,"reference_checked_candidates":len(window),
        "reference_seconds":reference_seconds,**({"diagnostic":diagnostic} if diagnostic is not None else {})}
