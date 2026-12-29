"""Reuse existing read-only catalog evidence, not execution or recovery authority.

The caller supplies the stat obtained by the existing checked-open operation,
not a persisted report's assertion of current identity. No content is read by
this adapter. A historical backup check is diagnostic, not a current restore.
"""
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
import re
import sqlite3

import protection

SHA = re.compile(r"[0-9a-f]{64}")
MAX_HASH_AGE = timedelta(days=30)  # existing space_optimizer cache policy
HISTORY_GOOD = "FRESH_NVME_WD30_TOSHIBA_USB_SHA256_MATCH"
HISTORY_RESTORED = "TEMPORARY_FILE_RESTORED_AND_REHASHED"
HISTORY_NO_MATCH = "SOURCE_HASH_NOT_FOUND_IN_SELECTED_HISTORICAL_MANIFESTS"


@dataclass(frozen=True)
class Observation:
    path: str
    root: str
    generation: int
    role: str
    digest: str
    fingerprint: tuple
    allocated_bytes: int
    links: int
    checked_utc: str
    protection_priority: str


def age_valid(value, now):
    try:
        when = datetime.fromisoformat(value)
        return when.tzinfo is not None and timedelta(0) <= now - when < MAX_HASH_AGE
    except (ValueError, TypeError, OverflowError):
        return False


def observe(*, path, root, generation, role, digest, expected, allocated, links,
            checked, category, observed, now=None):
    """Match the exact cached hash identity to a live, already checked stat."""
    now = datetime.now(timezone.utc) if now is None else now
    actual = (observed.st_dev, observed.st_ino, observed.st_size,
              observed.st_mtime_ns, observed.st_ctime_ns)
    if (actual != expected or observed.st_nlink != links
            or observed.st_blocks * 512 != allocated or type(digest) is not str
            or SHA.fullmatch(digest) is None or not age_valid(checked, now)):
        return None
    try:
        priority, _ = protection.classify(path, root, category)
    except (ValueError, TypeError):
        return None
    return Observation(path, root, generation, role, digest, actual, allocated,
                       links, checked, priority)


def matches(o, row, digest, size, live, *, now=None):
    now = datetime.now(timezone.utc) if now is None else now
    return (
        type(o) is Observation and o.path == row["path"] and o.role == row["role"]
        and o.digest == digest and o.fingerprint[2] == size
        and o.allocated_bytes == row["allocated_bytes"]
        and (o.links == 1) == row["standalone_link"]
        and o.role in live and o.fingerprint[0] == live[o.role][2]
        and age_valid(o.checked_utc, now)
    )


def history_reader(db):
    """Reuse the existing per-source history table; one indexed lookup per row.

    Older rows bind the *source* only, not current keeper identity. Even an
    exact prior restore is never promoted to recovery_verified.
    """
    try:
        exists = db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='nvme_copy_checks'"
        ).fetchone()
    except sqlite3.Error:
        exists = None

    def lookup(o):
        if not exists or type(o) is not Observation or o.role != "NVMe_OS":
            return "NO_APPLICABLE_HISTORY"
        try:
            row = db.execute("""SELECT root,scan_generation,device,inode,size,
                mtime_ns,ctime_ns,source_sha256,checked_utc,status,restore_status,
                deletion_approved FROM nvme_copy_checks WHERE path=?""",
                (o.path,)).fetchone()
        except sqlite3.Error:
            return "HISTORY_UNAVAILABLE"
        if row is None:
            return "NO_APPLICABLE_HISTORY"
        if (row[:8] != (o.root,o.generation,*o.fingerprint,o.digest)
                or row[11] != 0 or not age_valid(row[8],datetime.now(timezone.utc))):
            return "HISTORY_STALE_OR_DIFFERENT_SOURCE"
        if row[9] == HISTORY_GOOD and row[10] == HISTORY_RESTORED:
            return "EXACT_SOURCE_HISTORICAL_RESTORE_NOT_CURRENT_KEEPER_PROOF"
        if row[9] == HISTORY_GOOD:
            return "EXACT_SOURCE_HISTORICAL_COPY_CHECK_NOT_CURRENT_KEEPER_PROOF"
        if row[9] == HISTORY_NO_MATCH:
            return "EXACT_SOURCE_NO_MATCH_IN_SELECTED_MANIFESTS"
        return "EXACT_SOURCE_HISTORY_INCOMPLETE"
    return lookup


def mixxx_hints(paths, *, home, ready, deadline):
    """Reuse the existing read-only Mixxx scanner, within remaining tick time."""
    import time
    from jodata_core import reference_checks as refs
    if not paths or len(paths)>240 or time.monotonic()>=deadline:
        return "NOT_CHECKED",set()
    if ready():
        return "DEFERRED_RESOURCES",set()
    try:
        # A filename match is a conservative positive hold, not a deletion gate.
        patterns=refs.match_patterns([{"source":p} for p in paths])
        hits,_=refs.mixxx(home/".mixxx/mixxxdb.sqlite",patterns,
                          min(deadline,time.monotonic()+2))
        return "BOUNDED_MIXXX_CHECK_ONLY",{paths[i] for i in hits}
    except (OSError,ValueError,sqlite3.Error,TimeoutError):
        return "MIXXX_UNAVAILABLE_OR_INCOMPLETE",set()


def restore_reader(reports):
    """Only new-format, identity-bound byte-restore observations are reusable.

    Old report status/size/path alone cannot establish the exact restored copy.
    The observation does not prove a global restore or authorize anything.
    """
    import json
    from pathlib import Path
    from jodata_core import approval_io, reference_checks
    index={}
    try:
        path=Path(reports)/"bestands_restore.json"
        if not reference_checks.no_link_dir(path.parent):
            raise ValueError("REPORT_DIRECTORY")
        data=json.loads(approval_io.read_private(path,64*1024))
        if (data.get("policy")!="THREE_MEDIA_VERIFIED_BEFORE_ANONYMOUS_RESTORE_NO_RELEASE"
                or any(data.get(k) is not False for k in
                       ("backup_approved","delete_approved","migration_approved"))):
            raise ValueError("REPORT_POLICY")
        rows=data["current_restore_entries"]
        if not isinstance(rows,list) or len(rows)>2:
            raise ValueError("REPORT_ROWS")
        for row in rows:
            for role,proof in row.get("copy_restore_evidence",{}).items():
                if role not in ("SanDisk_RO","WD1003") or not isinstance(proof,dict):
                    continue
                key=(role,proof["path"])
                if key in index:
                    raise ValueError("DUPLICATE_COPY")
                if (proof.get("status")==HISTORY_RESTORED
                        and row.get("restore_by_copy",{}).get(role)==HISTORY_RESTORED):
                    index[key]=proof
    except (OSError,ValueError,TypeError,KeyError,AttributeError):
        index={}

    def lookup(o,live):
        if type(o) is not Observation or o.role not in live:
            return False
        p=index.get((o.role,o.path),{})
        return (p.get("sha256")==o.digest and p.get("uuid")==live[o.role][1]
                and o.fingerprint[0]==live[o.role][2]
                and p.get("fingerprint")==list(o.fingerprint)
                and age_valid(p.get("verified_utc"),datetime.now(timezone.utc)))
    return lookup
