"""One pinned approval for a bounded set of redundant files.

Preparation never changes user data. Existing JoData queue, locks, media
identification, digest reader and durable audit functions are reused.
"""
from collections import Counter
from contextlib import closing, ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import time

import autopilot
import backup_verify as bv
import genehmigte_kopie as approval
import nvme_retire_verified_batch_20261127 as audit

GIB = 1024**3
MAX_COUNT = 256
MAX_BYTES = 8*GIB
MAX_FILE = GIB
MAX_MANIFEST = 512*1024
from jodata_core.site_config import local as _site_config
_SITE = _site_config()
SOURCES = {k:tuple(Path(p) for p in v) for k,v in _SITE["source_roots"].items()}
KEEPERS = {"NVMe_OS", "Toshiba_SATA", "WD1003", "SanDisk_RO", "SEAGATE_RETTUNG"}
REFERENCE_SUFFIXES = {".m3u",".m3u8",".xspf",".pls",".qxw",".qxf",".toml",
                      ".yaml",".yml",".json",".ini",".conf",".py"}
SKIP_DIRS = {".git", "node_modules", "storage-management", "__pycache__", ".venv", "venv"}


def source_root(role,path):
    from jodata_core import manifest
    return manifest.source_root(role,path,SOURCES)


from jodata_core.manifest import safe_path


def candidate(entry):
    from jodata_core import manifest
    return manifest.candidate(entry,sources=SOURCES,keepers=KEEPERS,media=bv.MEDIA,max_file=MAX_FILE)


def check_set(entries):
    from jodata_core import manifest
    return manifest.check_set(entries,max_count=MAX_COUNT,max_bytes=MAX_BYTES)


def exact_plan(raw,pin):
    from jodata_core import manifest
    return manifest.exact_plan(raw,pin,candidate=candidate,max_manifest=MAX_MANIFEST,max_count=MAX_COUNT,max_bytes=MAX_BYTES)


def approval_path(reports):
    return reports/"freigaben"/"naechste-dublettencharge.json"


def recovery_approval_path(reports):
    return reports/"freigaben"/"unterbrochene-dublettencharge.json"


def journal_path(reports,pin,index):
    return approval_path(reports).parent/(pin+"."+str(index)+".jsonl")


from jodata_core.approval_io import journal_events


MAX_RECOVERY_GRANTS = 128


def recovery_plan(reports,raw,pin,original_pin,entries,*,previous_pin=None,attempts=None):
    """Validate against private journals and the authenticated per-index history."""
    from jodata_core.recovery_plan import recovery_plan as validate
    return validate(raw,pin,original_pin,entries,
                    lambda p,i:journal_events(journal_path(reports,p,i),p,i),
                    previous_pin=previous_pin,attempts=attempts)


def recovery_grant_path(reports,number):
    first=recovery_approval_path(reports)
    if type(number) is not int or not 1<=number<=MAX_RECOVERY_GRANTS:
        raise ValueError("RECOVERY_LIMIT")
    if number==1:
        return first
    return first.with_name(f"{first.stem}.{number:03d}{first.suffix}")


def recovery_history(reports,original_pin,entries):
    """Replay immutable grants in order, rejecting gaps and ambiguous names."""
    first=recovery_approval_path(reports)
    folder=first.parent
    try:
        folder.lstat()
    except FileNotFoundError:
        return {},None,0
    if not bv.no_link_dir(folder):
        raise ValueError("AUDIT_DIR")
    numbers=set()
    for path in folder.iterdir():
        if path==first:
            numbers.add(1)
        elif path.name.startswith(first.stem+".") and path.name.endswith(first.suffix):
            match=re.fullmatch(re.escape(first.stem)+r"\.([0-9]{3})\.json",path.name)
            if not match or not 2<=int(match[1])<=MAX_RECOVERY_GRANTS:
                raise ValueError("RECOVERY_SEQUENCE")
            numbers.add(int(match[1]))
    if numbers!=set(range(1,len(numbers)+1)):
        raise ValueError("RECOVERY_SEQUENCE")
    selected={};previous=None;seen={original_pin}
    for number in sorted(numbers):
        path=recovery_grant_path(reports,number)
        env=approval.read_envelope(path,max_manifest_bytes=MAX_MANIFEST)
        if env is None or env[0] in seen:
            raise ValueError("RECOVERY_APPROVAL_INVALID")
        pin,raw=env
        update=recovery_plan(reports,raw,pin,original_pin,entries,
                             previous_pin=previous,attempts=selected)
        selected.update(update)
        seen.add(pin)
        previous=pin
    return selected,previous,len(numbers)


def recovery_authority(reports,original_pin,entries):
    return recovery_history(reports,original_pin,entries)[0]


def effective_journal(reports,pin,index,recovery):
    # Every old INTENT remains immutable. Only the latest validated grant
    # for this index can select a separate journal.
    attempt_pin=recovery.get(index,pin)
    return attempt_pin,journal_path(reports,attempt_pin,index)


def frozen_path(reports):
    return reports/"Dubletten_Gesamtpruefung_2026-12-03.json"


def read_private(path,max_bytes=MAX_MANIFEST):
    from jodata_core import approval_io
    return approval_io.read_private(path,max_bytes)


def review_rows(report):
    """Priority and ordinary pages share the same exact candidate validation."""
    for group in [*report.get("priority_review_batches",[]),*report["review_batches"]]:
        yield from group["entries"]


def media_scope_hint(entry):
    """Conservative admission hint, never a data-class or deletion proof.

    The two-keeper workflow cannot certify original plus two backups for
    photos/documents. Unknown or mixed suffixes stay out of new grants too.
    """
    from retention_catalog import MEDIA
    return all(Path(path).suffix.lower() in MEDIA for path in
               (entry["source"],*entry["copy_paths"].values()))


def freeze(reports, *, report_source=None, protected=(), eligible=None):
    p=frozen_path(reports)
    if p.exists():
        return json.loads(read_private(p))
    r=json.loads(read_private((report_source or reports)/"dubletten_dauerbetrieb.json",4*MAX_MANIFEST))
    candidates=[];skips=Counter()
    for e in review_rows(r):
        try:
            row=candidate(e)
            if row["source"] in protected:
                skips["PREVIOUS_CYCLE_PATH"]+=1
            elif eligible is not None and not eligible(row):
                skips["RETENTION_CLASS_REQUIRES_SEPARATE_PROOF"]+=1
            else:
                candidates.append(row)
        except (ValueError,TypeError,KeyError) as exc:skips[str(exc)]+=1
    candidates.sort(key=lambda e:(e["source_role"]!="NVMe_OS",-e["allocated_bytes"],e["source"]))
    entries=[];sources=set();keepers=set();size=0
    for e in candidates:
        copies=set(e["copy_paths"].values())
        if e["source"] in sources or e["source"] in keepers or copies & sources:
            skips["OVERLAP"]+=1;continue
        if len(entries)>=MAX_COUNT or size+e["allocated_bytes"]>MAX_BYTES:
            skips["DEFERRED_LIMIT"]+=1;continue
        entries.append(e);sources.add(e["source"]);keepers.update(copies)
        size+=e["allocated_bytes"]
    data={"entries":entries,"excluded":dict(skips),"source_report_updated":r["updated"]}
    if not entries:
        return data
    check_set(entries)
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"w") as f:
        json.dump(data,f,sort_keys=True);f.flush();os.fsync(f.fileno())
    return data


def baseline(e,mounted):
    from jodata_core import file_proof
    return file_proof.baseline(e,mounted,media_registry=bv.MEDIA,verify_media=bv.verify_media)


from jodata_core.file_proof import fingerprint


def verify_entry(e,mounted,deadline):
    from jodata_core import file_proof
    return file_proof.verify_entry(e,mounted,deadline,baseline=baseline,checked_digest=bv.checked_digest,candidate=candidate,max_file=MAX_FILE)


DEFAULT_REFERENCE_BYTES = 256*1024**2
# Extra read capacity for the single, independently approved SSD manifest.
LARGE_REFERENCE_MANIFEST = _site_config()["worker"]["large_reference_pin"]

def execution_reference_byte_budget(pin):
    return 512*1024**2 if pin == LARGE_REFERENCE_MANIFEST else DEFAULT_REFERENCE_BYTES


REFERENCE_VERSION="fresh-scope-v1"


def references(entries,deadline,*,byte_budget=DEFAULT_REFERENCE_BYTES):
    """Use the same complete, fail-closed scope as fresh execution.

    The legacy caller argument is retained for compatibility; it cannot
    select a smaller scope or skip large documents.
    """
    import fresh_reference_gate as gate
    if not entries:
        return set()
    proof=gate.fresh(entries,min(deadline,time.monotonic()+gate.MAX_SECONDS))
    if not gate.current(proof,entries,deadline):
        raise ValueError("REFERENCE_SCOPE_CHANGED")
    return proof["found"]


def preserve_unapproved_legacy_manifest(reports,path,raw,pin):
    """Retire only a private, unapproved review result under the owner lock.

    The old bytes remain durable and the active path is cleared only after
    verifying that there is no approval, recovery grant or receipt of any
    kind. A crash after archiving but before clearing is safely repeatable.
    """
    import cycle7_manifest_gate as gate
    folder=approval_path(reports).parent

    def no_authority():
        try:
            st=folder.lstat()
        except FileNotFoundError:
            return True
        return (stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid()
                and not st.st_mode&0o077 and bv.no_link_dir(folder)
                and not any(folder.iterdir()))

    if not no_authority():
        return False
    archive=path.with_name(f"Dubletten_Gesamtcharge_Manifest.legacy-{pin}.json")
    if os.path.lexists(archive):
        # The previous tick may have stopped before its fsync. Verify and
        # flush this exact private file before clearing the active name.
        with os.fdopen(os.open(archive,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
            st=os.fstat(f.fileno())
            if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid()
                    or st.st_mode&0o077 or f.read(MAX_MANIFEST+1)!=raw):
                raise ValueError("LEGACY_MANIFEST_ARCHIVE_CONFLICT")
            os.fsync(f.fileno())
        gate.syncdir(archive.parent)
    else:
        gate.exclusive(archive,raw)
    # The archive is a report, never a grant. Do not clear the active
    # manifest if authority or the precise original bytes have changed.
    if not no_authority() or read_private(path)!=raw:
        raise ValueError("LEGACY_MANIFEST_CHANGED")
    path.unlink()
    gate.syncdir(path.parent)
    return True


def prepare(reports,progress,mounted, *, report_source=None, protected=(), eligible=None):
    frozen=freeze(reports,report_source=report_source,protected=protected,eligible=eligible)
    entries=frozen["entries"]
    if not entries:
        return "WAIT_PROOF",{"reason":"NO_NEW_ELIGIBLE_ENTRIES","excluded":frozen["excluded"],"data_action":"NONE"}
    if any(e["source"] in protected for e in entries):
        raise ValueError("PREVIOUS_CYCLE_PATH")
    state_path=reports/"Dubletten_Gesamtpruefung_Fortschritt.json"
    frozen_pin=hashlib.sha256(read_private(frozen_path(reports))).hexdigest()
    if state_path.exists():
        state=json.loads(read_private(state_path,4*MAX_MANIFEST))
        if state["frozen_pin"]!=frozen_pin:
            raise ValueError("FROZEN_DRIFT")
    else:
        state={"frozen_pin":frozen_pin,"cursor":0,"verified":[],"blocked":{}}
    deadline=time.monotonic()+70
    start=state["cursor"]; budget=0
    while state["cursor"]<len(entries) and state["cursor"]-start<12:
        e=entries[state["cursor"]]
        if time.monotonic()>deadline-10 or budget+3*e["bytes"]>2*GIB and state["cursor"]>start:
            break
        budget+=3*e["bytes"]
        deadline_exhausted=False
        try:
            item=verify_entry(e,mounted,deadline)
            state["verified"].append(item)
        except (OSError,ValueError,subprocess.SubprocessError) as exc:
            deadline_exhausted=isinstance(exc,TimeoutError) and exc.args==("BUDGET_TIME",)
            # A local read deadline is not a failed content proof. Give this
            # exact row one fresh window; persist the bound across restarts.
            if deadline_exhausted and state.get("content_budget_retry_cursor")!=state["cursor"]:
                state["content_budget_retry_cursor"]=state["cursor"]
                autopilot.atomic_private(state_path,json.dumps(state,sort_keys=True))
                break
            state["blocked"][str(state["cursor"])]=type(exc).__name__+":"+str(exc).split(":")[0][:60] if isinstance(exc,ValueError) else type(exc).__name__
        state.pop("content_budget_retry_cursor",None)
        state["cursor"]+=1
        autopilot.atomic_private(state_path,json.dumps(state,sort_keys=True))
        if deadline_exhausted:
            break
    count=state["cursor"]
    result={"checked":count,"total":len(entries),"verified_count":len(state["verified"]),
            "blocked_count":len(state["blocked"]),"excluded":frozen["excluded"],"data_action":"NONE"}
    if count<len(entries):
        return "CONTINUE",result
    path=reports/"Dubletten_Gesamtcharge_Manifest.json"
    if os.path.lexists(path):
        raw=read_private(path)
        pin=hashlib.sha256(raw).hexdigest()
        manifest=exact_plan(raw,pin)
        import cycle7_manifest_gate as gate
        # The special cycle's pinned proof has its own lifecycle. Only old
        # regular review results with completed, matching content may migrate.
        if (state.get("reference_version")!=REFERENCE_VERSION
                and frozen_pin!=gate.PIN and not os.path.lexists(reports/gate.MARKER)):
            verified=state["verified"]
            checked=state.get("reference_cursor",0)
            if type(checked) is not int or not 0<=checked<=len(verified):
                raise ValueError("REFERENCE_CURSOR")
            if not all(e in verified for e in manifest["entries"]):
                raise ValueError("LEGACY_MANIFEST_CONTENT_BINDING")
            if not preserve_unapproved_legacy_manifest(reports,path,raw,pin):
                return "WAIT_PROOF",{**result,"reason":"LEGACY_MANIFEST_AUTHORITY_OR_RECEIPTS"}
    if not os.path.lexists(path):
        # Persist bounded reference windows, not a repeatedly scanned full batch.
        checked=state.get("reference_cursor",0)
        found=set(state.get("reference_blocked",[]))
        verified=state["verified"]
        if type(checked) is not int or not 0<=checked<=len(verified):
            raise ValueError("REFERENCE_CURSOR")
        if state.get("reference_version")!=REFERENCE_VERSION:
            # Old partial reference observations used a smaller scope.
            # Discard only those observations, not the verified content.
            checked=0;found=set()
            state.update(reference_version=REFERENCE_VERSION,reference_cursor=0,reference_blocked=[])
        if checked<len(verified):
            window=verified[checked:checked+8]
            try:
                hits=references(window,time.monotonic()+35)
                if not hits<={e["source"] for e in window}:
                    raise ValueError("REFERENCE_MATCH_SCOPE")
                found.update(hits)
            except (OSError,ValueError,sqlite3.Error,subprocess.SubprocessError):
                return "WAIT_PROOF",{**result,"reason":"REFERENCE_CHECK_INCOMPLETE","reference_checked":checked}
            checked+=len(window)
            state.update(reference_cursor=checked,reference_blocked=sorted(found))
            autopilot.atomic_private(state_path,json.dumps(state,sort_keys=True))
        result["reference_checked"]=checked
        result["reference_blocked_count"]=len(found)
        if checked<len(verified):
            return "CONTINUE",result
        allowed=[e for e in verified if e["source"] not in found]
        if not allowed:
            return "WAIT_PROOF",{**result,"reason":"NO_ELIGIBLE_ENTRIES"}
        raw=(json.dumps({"schema":"jodata-duplicate-batch-v1","entries":allowed},sort_keys=True)+"\n").encode()
        pin=hashlib.sha256(raw).hexdigest()
        manifest=exact_plan(raw,pin)
        import cycle7_manifest_gate as gate
        if not gate.regular_prepared_mode(reports,raw,pin):
            raise ValueError("FRESH_PREPARATION_REQUIRED")
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    return "DONE",{**result,"manifest":path.name,"manifest_sha256":pin,
                   "ready_count":len(manifest["entries"]),
                   "ready_bytes":sum(e["allocated_bytes"] for e in manifest["entries"]),
                   "execution_requires_explicit_approval":True}


def strict_execution_mode(reports,raw,pin):
    """All active approvals use the full fresh gate; never downgrade.

    Legacy completed approvals remain readable. Recovery of an interrupted
    attempt still requires an independently validated preparation record.
    """
    import cycle7_manifest_gate as gate
    prepared=gate.prepared_mode(reports,raw,pin)
    if not prepared and recovery_authority(reports,pin,exact_plan(raw,pin)["entries"]):
        raise ValueError("RECOVERY_REQUIRES_STRICT_REFERENCE")
    return True


def execute(reports,mounted,health,progress=None):
    """Use the pinned portable executor with the existing local policy adapters."""
    from types import SimpleNamespace
    from jodata_core import execution as core
    import cycle7_manifest_gate as cycle7
    import duplicate_review_cycle7 as review
    import fresh_reference_gate as gate
    names=("approval","bv","audit","autopilot","MAX_MANIFEST","DEFAULT_REFERENCE_BYTES",
           "approval_path","read_private","exact_plan","recovery_authority","effective_journal",
           "verify_entry","execution_reference_byte_budget","references","baseline","source_root")
    adapter=SimpleNamespace(**{name:globals()[name] for name in names},
        strict_mode=strict_execution_mode,io_reason=review.io_reason,
        safe_retry_allowed=lambda r,raw,pin,e:e["source_role"]=="NVMe_OS" and
            media_scope_hint(e) and cycle7.prepared_mode(r,raw,pin),
        fresh_reference=gate.fresh,current_reference=gate.current,
        prepared_manifest_path=lambda r:r/"Dubletten_Gesamtcharge_Manifest.json",
        healthy_state="AKTUELLE_INDIKATOREN_UNAUFFAELLIG",
        source_use_command=lambda source:["/usr/bin/fuser","-s",str(source)])
    state,info=core.execute(reports,mounted,health,progress,adapter=adapter)
    if state=="WAIT_APPROVAL" and info.get("reason")=="NO_APPROVED_MANIFEST":
        info["reason"]="Kein freigegebenes Gesamtmanifest"
    return state,info
