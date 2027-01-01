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


def database_history(jobs, index, row, source, identity):
    """Bounded observation only. Never infer expiry from age or filenames."""
    import json
    import os
    import stat
    import time
    from itertools import islice
    import project_backup_store as cas

    def hold(reason):
        return {"decision": "NEEDS_PROOF", "reason": reason, "approved_bytes": 0}

    def metadata(path):
        st = path.lstat()
        return (cas._identity(st), st.st_mode, st.st_uid, st.st_nlink, st.st_blocks)

    if type(index) is not int or not 0 <= index < len(jobs.DATABASES):
        return hold("DATABASE_INDEX")
    live = jobs.DATABASES[index]
    if (row.get("source") != str(live) or row.get("integrity_verified") is not True
            or row.get("restore_verified") is not True
            or row.get("sqlite_check_mode") not in ("quick_check", "integrity_check")):
        return hold("DATABASE_RECEIPT")
    receipt = jobs.REPORTS/"projektsicherung"/f"database-{index}.json"
    directory = cas._physical(jobs.STORE/"databases"/str(index))
    if (not SHA.fullmatch(str(row.get("sha256"))) or row.get("file") != row["sha256"]+".sqlite3"
            or source != directory/row["file"] or type(row.get("bytes")) is not int
            or row["bytes"] != identity[2]):
        return hold("EXPORT_BINDING")
    live_stat = cas._physical(live).lstat()
    parent = metadata(directory)
    if not stat.S_ISREG(live_stat.st_mode) or not stat.S_ISDIR(parent[1]):
        return hold("DATABASE_TYPE")
    with os.scandir(directory) as scan:
        names = {entry.name for entry in islice(scan, 257)}
    if len(names) > 256:
        return hold("DIRECTORY_LIMIT")
    if source.name not in names:
        return hold("CURRENT_MISSING")
    current_sidecars = sum(n.startswith(source.name+"-") for n in names)
    observed = {}
    protected = other = allocated = older = 0
    for name in sorted(names):
        if not re.fullmatch(r"[a-f0-9]{64}\.sqlite3", name):
            other += 1
            continue
        meta = observed[name] = metadata(directory/name)
        ident, mode, owner, links, blocks = meta
        unsafe = (not stat.S_ISREG(mode) or owner != os.getuid() or links != 1
                  or ident[0] != parent[0][0] or ident[2] <= 0
                  or ident[:2] == [live_stat.st_dev, live_stat.st_ino])
        if name == source.name:
            if unsafe or ident != identity:
                return hold("CURRENT_UNSAFE")
        elif unsafe or any(n.startswith(name+"-") for n in names):
            protected += 1
        else:
            older += 1
            allocated += blocks*512
    if (any(metadata(directory/n) != m for n, m in observed.items())
            or metadata(directory) != parent
            or cas._identity(cas._physical(live).lstat())[:2] != cas._identity(live_stat)[:2]
            or json.loads(cas._physical(receipt).read_text()) != row):
        return hold("OBSERVATION_CHANGED")
    # Match the existing local compression receipt to an exact noncurrent
    # export name and size. This is metadata-only historical evidence, not
    # validation of archive bytes, independent recovery or deletion permission.
    archive_match_count = archive_match_bytes = 0
    archive_state = "NO_EXACT_LOCAL_RECEIPT"
    archive_receipt = jobs.REPORTS/"projektsicherung"/f"compressed-database-{index}.json"
    try:
        from jodata_core.approval_io import read_private
        raw_archive = read_private(cas._physical(archive_receipt), 1024*1024)
        record = json.loads(raw_archive)
        sha = record.get("original_sha256")
        size = record.get("original_bytes")
        packed = record.get("sha256")
        chunks = record.get("chunks")
        if (type(sha) is str and SHA.fullmatch(sha) and sha == record.get("source_export_sha256")
                and type(packed) is str and SHA.fullmatch(packed)
                and record.get("restore_verified") is True
                and type(size) is int and size > 0
                and type(record.get("size")) is int and record["size"] > 0
                and isinstance(chunks,list) and 0 < len(chunks) <= 256
                and all(isinstance(c,dict) and type(c.get("sha256")) is str
                        and SHA.fullmatch(c["sha256"]) and type(c.get("size")) is int
                        and c["size"] > 0 for c in chunks)
                and sum(c["size"] for c in chunks)==record["size"]):
            name=sha+".sqlite3"
            if name in observed and name != source.name:
                ident, mode, owner, links, blocks=observed[name]
                if (stat.S_ISREG(mode) and owner==os.getuid() and links==1
                        and ident[0]==parent[0][0] and ident[2]==size
                        and ident[:2]!=[live_stat.st_dev,live_stat.st_ino]
                        and not any(n.startswith(name+"-") for n in names)
                        and metadata(directory/name)==observed[name]
                        and read_private(cas._physical(archive_receipt),1024*1024)==raw_archive):
                    archive_match_count=1
                    archive_match_bytes=blocks*512
                    archive_state="EXACT_LOCAL_HISTORICAL_RECEIPT_METADATA_ONLY"
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        archive_state="LOCAL_RECEIPT_UNAVAILABLE"
    if (metadata(directory)!=parent or any(metadata(directory/n)!=m for n,m in observed.items())
            or cas._identity(cas._physical(live).lstat())[:2]!=cas._identity(live_stat)[:2]
            or json.loads(cas._physical(receipt).read_text())!=row):
        return hold("OBSERVATION_CHANGED")
    stamp = row.get("source_snapshot_unix", row.get("updated_unix"))
    now = time.time()
    age = int(now-stamp) if type(stamp) in (float, int) and 0 < stamp <= now else None
    reason = "CURRENT_SIDECARS" if current_sidecars else "RETENTION_EVIDENCE_INCOMPLETE"
    return {**hold(reason), "observed_unix": int(now),
            "current_sidecars": current_sidecars,
            "receipt_age_seconds": age, "noncurrent_exports": older,
            "noncurrent_allocated_bytes": allocated, "protected_exports": protected,
            "other_entries": other,
            "local_historical_archive_receipt": archive_state,
            "local_historical_archive_matched_exports": archive_match_count,
            "local_historical_archive_matched_allocated_bytes": archive_match_bytes,
            "independent_historical_restore_verified": False,
            "missing": ["CURRENT_RECOVERY_FRESHNESS", "HISTORY_POLICY_BOUNDARY",
                        "EXACT_INDEPENDENT_RESTORE_AND_KEY", "PERMANENT_TARGET",
                        "CONTENT_RECHECK", "REFERENCES_AND_ACTIVE_USE"]}
