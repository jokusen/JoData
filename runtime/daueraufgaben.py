"""Local JoData job adapters. Each tick performs one bounded batch."""

from contextlib import closing, contextmanager, ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import time

import autopilot
import project_backup_jobs
import project_backup_control
import backup_readiness
import backup_verify
import compare_gaps
import enrich
import genehmigte_kopie
import genehmigte_dublettencharge
import dubletten_zyklen
import genehmigte_nvme_bereinigung
import jodata_export
import media_catalog
import seagate_auto
import space_optimizer
import topic_catalog
import retention_catalog
import retention_evidence

GIB = 1024 ** 3
# Capacity policy v2, operator-approved 2026-12-05.
# Monitoring is advisory. Explicit operation budgets and data approval
# remain separate; this is not a write, migration or deletion authority.
NVME_NORMAL = 30 * GIB
NVME_RESERVE = 15 * GIB
NVME_CRITICAL = 5 * GIB
NVME = "NVMe_OS"
ROLES = (NVME, *media_catalog.SERIALS)
NVME_DATA_ROOTS = (*autopilot.DEFAULT_ROOTS[:3], *(
    str(Path.home() / name) for name in ("Bilder", "Dokumente", "Musik", "Videos", "Vorlagen")))
SCRIPTS = {
    "backup-stichproben": ("backup_verify.py", "--current", "6", "--archive", "2", "--seconds", "35", "--mib", "24"),
    "backup-grosse-probe": ("large_p0.py", "--files", "1", "--mib", "48", "--seconds", "50"),
    "backup-rettungsprobe": ("originals_recovery.py", "--samples", "4", "--mib", "28", "--seconds", "55"),
    "backup-dreifachprobe": ("triple_live.py", "--files", "2", "--mib", "40", "--seconds", "40"),
    "backup-restore": ("current_restore.py", "--files", "2", "--mib", "48", "--seconds", "65"),
    "backup-kapazitaet": ("backup_readiness.py",),
    "nvme-gegen-sicherungen": ("nvme_protection.py", "--files", "40", "--mib", "64", "--seconds", "70", "--restores", "2"),
    "datenzentrale": ("data_central.py", "overview"),
    "werkzeugvorschau": ("tool_runner.py", "weekly"),
}
SPECS = {
    "laufwerke-migration": ("inventory", 0, 900, 0),
    "nvme-reserve": ("nvme", 0, 300, 0),
    "rettung-katalogabgleich": ("analyse", 2, 86400, 20),
    "dubletten-planung": ("analyse", 4, 3600, 140),
    "medien-foto-pruefung": ("analyse", 5, 86400, 180),
    "medien-audio-pruefung": ("analyse", 5, 86400, 240),
    "musik-qualitaetspruefung": ("analyse", 6, 3600, 0),
    "migration-hash/WD30_RO": ("analyse", 2, 86400, 300),
    "dubletten-pruefung": ("analyse", 2, 3600, 0),
    "dubletten-ausfuehrung": ("none", 3, 300, 0),
    "migration-ausfuehrung": ("none", 3, 900, 0),
    "seagate-arbeitskopien": ("analyse", 3, 3600, 0),
    "bereinigung-ausfuehrung": ("none", 3, 900, 0),
    "export-temp-aufraeumen": ("none", 5, 86400, 0),
}
for role_index, role in enumerate(ROLES):
    SPECS[f"inventur/{role}"] = ("inventory", 1, 21600, role_index * 5)
    SPECS[f"sha256/{role}"] = ("analyse", 4, 86400, 75 + role_index * 5)
    SPECS[f"inhalt/{role}"] = ("analyse", 3, 86400, 105 + role_index * 5)
for script_index, name in enumerate(SCRIPTS):
    group = ("backups" if name.startswith("backup-") else "nvme"
             if name.startswith("nvme-") else "tools")
    interval = 900 if name == "datenzentrale" else 86400 if name == "nvme-gegen-sicherungen" else 7 * 86400
    SPECS[name] = (group, 2, interval, 180 + script_index * 25)

for project in project_backup_jobs.PROJECTS:
    SPECS[f"projektsicherung/{project}"] = ("backups", 2, 86400, 0)
for db_index in range(len(project_backup_jobs.DATABASES)):
    SPECS[f"projekt-datenbank/{db_index}"] = ("backups",2,7*86400,0)
SPECS["projekt-power-runtime"] = ("backups",2,3600,0)
for project in project_backup_jobs.PROJECTS:
    SPECS[f"projekt-cloud/{project}"] = ("backups",3,86400,0)
SPECS["projekt-git-historie"] = ("backups", 2, 86400, 0)

for db_index in range(len(project_backup_jobs.DATABASES)):
    SPECS[f"projekt-db-archiv/{db_index}"] = ("backups",2,7*86400,0)
SPECS["projekt-kontrollarchiv"] = ("backups",2,3600,0)
SPECS["projekt-cloud/JoData-Kontrollzustand"] = ("backups",3,86400,0)
SPECS["projekt-transportcache"] = ("backups",2,60,0)

CONTENT_TYPES = {suffix: kind for kind, extensions in topic_catalog.CLASSES.items()
                 for suffix in extensions}
CONTENT_TYPES.update({suffix: "Text" for suffix in (".txt", ".md", ".csv", ".log", ".ini")})


def mounted(role):
    try:
        return medium_identity(role)
    except (OSError, subprocess.SubprocessError):
        return None


def medium_identity(role):
    if role != NVME:
        return media_catalog.mounted_identity(role)
    verified = backup_verify.verify_media({NVME: backup_verify.MEDIA[NVME]}).get(NVME)
    if not verified:
        return None
    source = subprocess.check_output(["findmnt", "-n", "-M", "/", "-o", "SOURCE"],
                                     text=True, timeout=4).strip()
    props = subprocess.check_output(["udevadm", "info", "-q", "property", "-n", source],
                                    text=True, timeout=4)
    if ("ID_SERIAL_SHORT="+backup_verify._SITE["nvme_serial"]) not in props.splitlines():
        return None
    return Path("/"), verified["uuid"], verified["device"]


@contextmanager
def catalog():
    with autopilot.LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with closing(autopilot.database()) as db:
            db.execute("CREATE INDEX IF NOT EXISTS dauer_size ON files(size)")
            db.commit()
            yield db


def roots_for(db, role, mount, device):
    current = [root for root, in db.execute("SELECT root FROM scopes WHERE device=?",
                                           (device,))]
    if role == NVME:
        return [root for root in current if root in NVME_DATA_ROOTS]
    return [root for root in current if Path(root).is_relative_to(mount)
            and Path(root).name not in {".Trash-1000", "$RECYCLE.BIN"}]


def rebind_scopes(db, role, medium):
    """Retain cursors when a confirmed physical volume gets a new dev_t."""
    mount, _, device = medium
    try:
        if role == NVME:
            planned=list(map(Path,NVME_DATA_ROOTS))
        else:
            plan=media_catalog.scope_plan(mount,autopilot.DEFAULT_ROOTS,device)
            if not media_catalog.plan_compatible(db,plan):
                # Let scan_volume report the scope conflict without rebinding.
                return True
            planned=list(plan)
    except (OSError,ValueError):
        return False
    if role == "Toshiba_SATA":
        planned.append(Path(autopilot.DEFAULT_ROOTS[3]))
    if mounted(role) != medium:
        return False
    with db:
        for root in planned:
            info = autopilot.valid_root(root)
            if info and info.st_dev == device:
                db.execute("UPDATE scopes SET device=? WHERE root=? AND device!=?",
                           (device, str(root), device))
    return True


def inventory(db, role, medium):
    mount, _, device = medium
    if not rebind_scopes(db, role, medium):
        return "WAIT_MEDIA", {}
    if role == NVME:
        outcome = autopilot.scan(db, NVME_DATA_ROOTS, max_files=3000, max_seconds=12, refresh_changed=True)
        progress = {"new_metadata_entries": outcome["new_metadata_entries"],
                    "warnings": len(outcome["warnings"])}
    else:
        # On Volume, listing a large directory can use the entire normal slice.
        budget = 45 if role == "WD20EARX_USB" else 12
        progress = media_catalog.scan_volume(db, role, max_files=3000, max_seconds=budget)
        if role == "Toshiba_SATA" and progress["state"] == "OK":
            extra = autopilot.scan(db, autopilot.DEFAULT_ROOTS[3:], max_files=500, max_seconds=3, refresh_changed=True)
            progress["indexed"] += extra["new_metadata_entries"]
        if progress["state"] != "OK":
            return "WAIT_PROOF" if progress["state"] in ("SCOPE_OVERLAP","SCOPE_PLAN_UNAVAILABLE") else "WAIT_MEDIA", progress
    roots = roots_for(db, role, mount, device)
    # Existing trash scopes are part of the inventory only; content readers skip them.
    if role != NVME:
        roots = [root for root, in db.execute("SELECT root FROM scopes WHERE device=?", (device,))
                 if Path(root).is_relative_to(mount)]
    counts = {"files": 0, "pending_directories": 0, "scopes_complete": 0,
              "scopes_partial": 0, "metadata_errors": 0}
    for root in roots:
        generation, state, errors = db.execute(
            "SELECT generation,state,errors FROM scopes WHERE root=?", (root,)).fetchone()
        counts["files"] += db.execute("SELECT count(*) FROM files WHERE root=? AND generation=?",
                                      (root, generation)).fetchone()[0]
        counts["pending_directories"] += db.execute("SELECT count(*) FROM dirs WHERE root=?",
                                                    (root,)).fetchone()[0]
        counts["scopes_complete"] += state == "COMPLETE"
        counts["scopes_partial"] += state == "PARTIAL"
        counts["metadata_errors"] += errors
    progress.update(counts)
    if mounted(role) != medium:
        return "WAIT_MEDIA", progress
    if role != NVME and not progress.get("coverage_complete",False):
        return ("WAIT_PROOF" if counts["scopes_partial"] or progress["scan_warnings"] else "CONTINUE"), progress
    pending = (counts["pending_directories"] or
               (role != NVME and len(roots) < progress["planned_scopes"]))
    return ("CONTINUE" if pending else "DONE"), progress


def catalog_rows(db, roots, cursor, limit, *, collisions=False):
    placeholders = ",".join("?" for _ in roots)
    filter_sql = """AND EXISTS(SELECT 1 FROM files other JOIN scopes os
        ON os.root=other.root AND os.generation=other.generation
        WHERE other.size=f.size AND other.path!=f.path)""" if collisions else ""
    return db.execute(f"""SELECT f.rowid,f.path,f.root,s.device,f.size,f.mtime_ns
        FROM files f JOIN scopes s ON s.root=f.root AND s.generation=f.generation
        WHERE f.rowid>? AND f.root IN ({placeholders}) AND f.size>0 {filter_sql}
        ORDER BY f.rowid LIMIT ?""", (cursor, *roots, limit)).fetchall()


def large_cross_disk_candidates(db, roots):
    # Limit the size index walk before checking matching files or opening any paths.
    placeholders = ",".join("?" for _ in roots)
    return db.execute(f"""
        WITH largest AS MATERIALIZED (
            SELECT rowid FROM files INDEXED BY dauer_size
            WHERE size BETWEEN ? AND ? ORDER BY size DESC LIMIT 512
        )
        SELECT f.rowid,f.path,f.root,s.device,f.size,f.mtime_ns
        FROM largest JOIN files f ON f.rowid=largest.rowid
        JOIN scopes s ON s.root=f.root AND s.generation=f.generation
        LEFT JOIN space_hash_evidence h ON h.path=f.path AND h.root=f.root
            AND h.device=s.device AND h.size=f.size AND h.mtime_ns=f.mtime_ns
            AND h.full_sha256 IS NOT NULL
        WHERE f.root IN ({placeholders}) AND h.path IS NULL
          AND EXISTS(SELECT 1 FROM files other JOIN scopes os
             ON os.root=other.root AND os.generation=other.generation
             WHERE other.size=f.size AND os.device!=s.device)
        ORDER BY f.size DESC LIMIT 4
    """, (64*1024**2, GIB, *roots)).fetchall()


def ssd_keeper_candidates(db, roots, after):
    """Prioritize unresolved large name/size matches to an indexed SSD hash.

    This selects work only, never certifies content or keeper suitability.
    Use the current catalog generations and existing indexes, with bounded
    source and result windows; normal collision traversal remains authoritative.
    """
    ssd_roots = tuple(NVME_DATA_ROOTS)
    if not ssd_roots or not roots:
        return []
    source_slots = ",".join("?" for _ in ssd_roots)
    target_slots = ",".join("?" for _ in roots)
    if not (isinstance(after,list) and len(after)==2
            and all(type(v) is int and v>0 for v in after)):
        after = [GIB+1, 0]
    return db.execute(f"""
        WITH known_ssd AS MATERIALIZED (
            SELECT f.size,f.name_fold,s.device FROM files f
            JOIN scopes s ON s.root=f.root AND s.generation=f.generation
            JOIN space_hash_evidence h ON h.path=f.path AND h.root=f.root
                AND h.device=s.device AND h.size=f.size AND h.mtime_ns=f.mtime_ns
            WHERE f.root IN ({source_slots}) AND f.size BETWEEN ? AND ?
                AND h.full_sha256 IS NOT NULL
            ORDER BY f.size DESC,f.rowid LIMIT 512
        ), keys AS MATERIALIZED (
            SELECT DISTINCT size,name_fold,device FROM known_ssd
        )
        SELECT DISTINCT f.rowid,f.path,f.root,s.device,f.size,f.mtime_ns
        FROM keys x JOIN files f INDEXED BY files_meta
            ON f.name_fold=x.name_fold AND f.size=x.size
        JOIN scopes s ON s.root=f.root AND s.generation=f.generation
            AND s.device!=x.device
        LEFT JOIN space_hash_evidence h ON h.path=f.path AND h.root=f.root
            AND h.device=s.device AND h.size=f.size AND h.mtime_ns=f.mtime_ns
            AND h.full_sha256 IS NOT NULL
        WHERE f.root IN ({target_slots}) AND h.path IS NULL
            AND (f.size<? OR (f.size=? AND f.rowid>?))
        ORDER BY f.size DESC,f.rowid LIMIT 1
    """, (*ssd_roots,64*1024**2,GIB,*roots,after[0],after[0],after[1])).fetchall()


def analysis_pressure_reason():
    # Use the same host-wide PSI admission rule as migration and media review.
    # No new threshold, no special permission for older readers.
    from duplicate_review_cycle7 import io_reason
    return background_load_reason() or io_reason()


def hash_slice(db, role, medium, progress, *, ready=analysis_pressure_reason):
    roots = roots_for(db, role, medium[0], medium[2])
    if not roots:
        return "WAIT_PROOF", progress
    space_optimizer.setup(db)
    cursor = progress.get("cursor", 0)
    stats = {key: progress.get(key, 0) if cursor else 0 for key in
             ("confirmed", "cached", "deferred_size", "unread", "examined")}
    deadline = time.monotonic() + 35
    # Budget is per tick. A complete SHA-256 is persisted per file only.
    max_size = 2 * GIB
    remaining = max_size
    # Match the existing migration reader's conservative self-I/O hint.
    # Initial admission, unknown/peer pressure and all non-I/O reasons still
    # stop the slice. Only positive work committed during this exact tick
    # can permit another bounded read, never a previously saved counter.
    import migration_hash as mh
    io_baseline = mh.own_io_sample()
    committed_bytes = 0

    def read_pressure(size):
        why = ready()
        if (why == "IO_PRESSURE" and io_baseline is not None
                and committed_bytes > 0 and type(size) is int and size >= 0
                and max_size - remaining + size <= mh.SLICE
                and mh.own_io_window(baseline=io_baseline)):
            return None
        return why
    rows = catalog_rows(db, roots, cursor, 160, collisions=True)
    priority_rows = [] if cursor else large_cross_disk_candidates(db, roots)
    priority_state = {}
    targeted = bool(cursor and role in ROLES and role != NVME)
    if targeted:
        priority_state = {k:progress[k] for k in ("ssd_priority_cursor","ssd_priority_after")
                          if k in progress}
        # One priority attempt per advancing ordinary cursor. A large/slow
        # candidate cannot take every tick; a keyset rotates failed candidates.
        if priority_state.get("ssd_priority_cursor") != cursor:
            priority_rows = ssd_keeper_candidates(db,roots,priority_state.get("ssd_priority_after"))
            if not priority_rows:
                priority_state.update(ssd_priority_cursor=cursor,ssd_priority_after=None)
    work = [(True, row) for row in priority_rows] + [(False, row) for row in rows]
    for priority, (rid, path, root, device, size, mtime) in work:
        why=read_pressure(size)
        if why:
            return "WAIT_RESOURCES", {"cursor": cursor, **stats, **priority_state, "reason": why}
        if priority and remaining - size < GIB:
            continue
        if time.monotonic() >= deadline:
            break
        info = space_optimizer.current_record(db, path, root, size, mtime, device)
        if info is None:
            stats["unread"] += 1
        elif size > max_size:
            stats["deferred_size"] += 1
        else:
            sample, digest = space_optimizer.load_cached(db, info)
            if digest:
                stats["cached"] += 1
            else:
                if size > remaining:
                    break
                if mounted(role) != medium:
                    return "WAIT_MEDIA", {"cursor": cursor, **stats, **priority_state}
                why=read_pressure(size)
                if why:
                    return "WAIT_RESOURCES", {"cursor": cursor, **stats, **priority_state, "reason": why}
                remaining -= size
                try:
                    digest = space_optimizer.full_digest(info, deadline, max_size=max_size)
                except (OSError, ValueError):
                    stats["unread"] += 1
                else:
                    if mounted(role) != medium:
                        return "WAIT_MEDIA", {"cursor": cursor, **stats, **priority_state}
                    space_optimizer.save_cached(db, info, sample, digest)
                    db.commit()
                    stats["confirmed"] += 1
                    committed_bytes += size
        if priority and targeted:
            priority_state.update(ssd_priority_cursor=cursor,ssd_priority_after=[size,rid])
        if not priority:
            stats["examined"] += 1
            cursor = rid
    complete = not rows or (cursor == rows[-1][0] and len(rows) < 160)
    return ("DONE" if complete else "CONTINUE"), {
        "cursor": 0 if complete else cursor, "cycle_finished": complete, **stats, **priority_state}


def setup_content(db):
    db.execute("""CREATE TABLE IF NOT EXISTS dauer_content (
        path TEXT PRIMARY KEY, device INTEGER NOT NULL, inode INTEGER NOT NULL,
        size INTEGER NOT NULL, mtime_ns INTEGER NOT NULL, ctime_ns INTEGER NOT NULL,
        topics TEXT NOT NULL, method TEXT NOT NULL, status TEXT NOT NULL, retried_after INTEGER
    )""")
    db.execute("CREATE VIRTUAL TABLE IF NOT EXISTS dauer_fts USING fts5(path UNINDEXED, body)")
    db.commit()


def inspect_slice(db, role, medium, progress, *, ready=analysis_pressure_reason):
    roots = roots_for(db, role, medium[0], medium[2])
    if not roots:
        return "WAIT_PROOF", progress
    setup_content(db)
    cursor = progress.get("cursor", 0)
    stats = {key: progress.get(key, 0) if cursor else 0 for key in
             ("classified", "cached", "excluded_size", "unread", "examined")}
    deadline = time.monotonic() + 27
    rows = catalog_rows(db, roots, cursor, 200)
    for rid, path, root, device, size, mtime in rows:
        why=ready()
        if why:
            return "WAIT_RESOURCES", {"cursor": cursor, **stats, "reason": why}
        available = deadline - time.monotonic()
        if available < 3:
            break
        kind = CONTENT_TYPES.get(Path(path).suffix.lower())
        if kind and size > topic_catalog.MAX_FILE_BYTES:
            stats["excluded_size"] += 1
        elif kind:
            if mounted(role) != medium:
                return "WAIT_MEDIA", {"cursor": cursor, **stats}
            try:
                fd, before = enrich.open_checked(root, path, device, size, mtime)
            except (OSError, ValueError):
                stats["unread"] += 1
            else:
                os.close(fd)
                fingerprint = space_optimizer.identity(before)
                old = db.execute("""SELECT device,inode,size,mtime_ns,ctime_ns,status,retried_after
                    FROM dauer_content WHERE path=?""", (path,)).fetchone()
                if old and old[:5] == fingerprint and (old[5] == "OK" or old[6] > time.time()):
                    stats["cached"] += 1
                else:
                    why=ready()
                    if why:
                        return "WAIT_RESOURCES", {"cursor": cursor, **stats, "reason": why}
                    try:
                        result = topic_catalog.inspect_file(
                            kind, (path, root, device, size, mtime),
                            timeout=min(16, available), include_text=True)
                        after = os.stat(path, follow_symlinks=False)
                        if space_optimizer.identity(after) != fingerprint or mounted(role) != medium:
                            raise ValueError("file or volume changed")
                        status, retry = "OK", None
                        stats["classified"] += 1
                    except (OSError, ValueError):
                        result = {"method": "Lesefehler oder Parserlimit", "topics": [], "text": ""}
                        status, retry = "RETRY", int(time.time()) + 86400
                        stats["unread"] += 1
                    with db:
                        db.execute("""INSERT INTO dauer_content VALUES(?,?,?,?,?,?,?,?,?,?)
                                   ON CONFLICT(path) DO UPDATE SET device=excluded.device,
                                   inode=excluded.inode,size=excluded.size,mtime_ns=excluded.mtime_ns,
                                   ctime_ns=excluded.ctime_ns,topics=excluded.topics,method=excluded.method,
                                   status=excluded.status,retried_after=excluded.retried_after""",
                                   (path, *fingerprint, json.dumps(result["topics"], ensure_ascii=False),
                                    result["method"], status, retry))
                        old_id = db.execute("SELECT rowid FROM dauer_content WHERE path=?", (path,)).fetchone()[0]
                        db.execute("DELETE FROM dauer_fts WHERE rowid=?", (old_id,))
                        if result["text"]:
                            db.execute("INSERT INTO dauer_fts(rowid,path,body) VALUES(?,?,?)",
                                       (old_id, path, result["text"]))
        stats["examined"] += 1
        cursor = rid
    complete = not rows or (cursor == rows[-1][0] and len(rows) < 200)
    return ("DONE" if complete else "CONTINUE"), {
        "cursor": 0 if complete else cursor, "cycle_finished": complete, **stats}


def search(query):
    words = re.findall(r"\w+", query)
    if not words:
        return []
    expression = " AND ".join('"' + word + '"' for word in words)
    with closing(sqlite3.connect(autopilot.DATABASE.as_uri() + "?mode=ro", uri=True)) as db:
        return [{"path": path, "topics": json.loads(topics)} for path, topics in db.execute("""
            SELECT a.path,c.topics FROM dauer_fts a JOIN dauer_content c ON a.rowid=c.rowid
            JOIN files f ON f.path=c.path AND f.mtime_ns=c.mtime_ns AND f.size=c.size
            JOIN scopes s ON s.root=f.root AND s.generation=f.generation AND s.device=c.device
            WHERE dauer_fts MATCH ? ORDER BY rank LIMIT 40""", (expression,))]


def read_json(path):
    try:
        return json.loads(path.read_text())
    except (FileNotFoundError, ValueError):
        return {}


def confirmed_media():
    identities = {role: mounted(role) for role in ROLES}
    return {role: value for role, value in identities.items() if value}


# Planning only: existing retention and exact approval gates remain unchanged.
REVIEW_SOURCE_ROLES = ("NVMe_OS", "Toshiba_SATA")
REVIEW_KEEPER_ROLES = ("WD1003", "Toshiba_SATA", "NVMe_OS", "SanDisk_RO",
                       "WD30_RO", "SEAGATE_RETTUNG")
REVIEW_BATCH_BYTES = 4 * GIB
REVIEW_BATCH_FILES = 64
DUPLICATE_PLAN_VERSION = 8


def duplicate_review_batches(groups, live):
    """Select non-overlapping review candidates, never a deletion grant.

    Choose one source role per content group; retain two known independent
    device roles other than that source. No capacity reservation is needed
    because this plan creates no new copies. Protected media are not sources.
    """
    planned = []
    for group in groups:
        files = group["files"]
        choices = []
        for source_role in REVIEW_SOURCE_ROLES:
            if source_role not in live:
                continue
            used = {live[source_role][2]}
            keepers = []
            for role in REVIEW_KEEPER_ROLES:
                if role not in live or live[role][2] in used:
                    continue
                copies = sorted((x for x in files if x["role"] == role),
                                key=lambda x: x["path"])
                if copies:
                    keepers.append(copies[0])
                    used.add(live[role][2])
                if len(keepers) == 2:
                    break
            if len(keepers) != 2:
                continue
            sources = [x for x in files if x["role"] == source_role
                       and x["standalone_link"]
                       and 0 < x["allocated_bytes"] <= REVIEW_BATCH_BYTES]
            if sources:
                choices.append((sum(x["allocated_bytes"] for x in sources),
                                source_role, sources, keepers))
        if not choices:
            continue
        _, role, sources, keepers = max(choices, key=lambda x: (x[0], x[1] == "NVMe_OS"))
        for source in sources:
            planned.append({"source": source["path"], "source_role": role,
                            "allocated_bytes": source["allocated_bytes"],
                            "bytes": group["logical_bytes_each"],
                            "sha256": group["sha256"],
                            "copy_paths": {x["role"]: x["path"] for x in keepers},
                            "fresh_full_hash_required": True,
                            "dependency_check_required": True,
                            "delete_approved": False})
    batches = []
    for role in REVIEW_SOURCE_ROLES:
        rows = sorted((x for x in planned if x["source_role"] == role),
                      key=lambda x: (-x["allocated_bytes"], x["source"]))
        batch = None
        for row in rows:
            if (batch is None or len(batch["entries"]) >= REVIEW_BATCH_FILES
                    or batch["allocated_bytes"] + row["allocated_bytes"] > REVIEW_BATCH_BYTES):
                batch = {"source_role": role, "entries": [], "allocated_bytes": 0,
                         "approval": False, "data_action": "NONE"}
                batches.append(batch)
            batch["entries"].append(row)
            batch["allocated_bytes"] += row["allocated_bytes"]
    return batches


from jodata_core.duplicate_pages import duplicate_group_page


from jodata_core.duplicate_pages import duplicate_next_page


def large_nvme_review_batches(db, roots, live, reports, *, max_rows=20000):
    """Bounded SSD-first planning from existing current hashes, not new reads.

    Separate from the rolling global page, so small later pages cannot
    replace the largest eligible candidates. Full content, reference and
    approval checks remain in the existing preparation/execution path.
    """
    from collections import defaultdict
    batch=genehmigte_dublettencharge
    if NVME not in live or not roots:
        return []
    keepers=set(batch.KEEPERS)&set(live)-{NVME}
    if len({live[r][2] for r in keepers}-{live[NVME][2]})<2:
        return []
    # Exclude already protected or currently frozen sources from the priority
    # list. This is advisory only; freeze and execution enforce their own gates.
    current,protected,_,_=dubletten_zyklen.context(reports)
    excluded=set(protected)
    manifest=current/dubletten_zyklen.MANIFEST
    if os.path.lexists(manifest):
        raw=batch.read_private(manifest)
        active=batch.exact_plan(raw,hashlib.sha256(raw).hexdigest())["entries"]
    elif os.path.lexists(batch.frozen_path(current)):
        active=json.loads(batch.read_private(batch.frozen_path(current)))["entries"]
    else:
        active=[]
    for row in active:
        row=batch.candidate(row)
        excluded.add(row["source"])
        excluded.update(row["copy_paths"].values())
    deadline=time.monotonic()+10
    groups=defaultdict(list)
    allowed=[root for root,role in roots.items() if role in keepers|{NVME}]
    if not allowed:return []
    placeholders=",".join("?" for _ in allowed)
    db.set_progress_handler(lambda:int(time.monotonic()>=deadline),10000)
    try:
        # Indexed size range, bounded rows, exact current generation and hash.
        rows=db.execute(f"""SELECT h.path,h.root,h.device,h.inode,h.size,h.mtime_ns,h.ctime_ns,
                     h.allocated_bytes,h.link_count,h.full_sha256
            FROM files f INDEXED BY dauer_size
            JOIN space_hash_evidence h ON h.path=f.path AND h.root=f.root
                AND h.size=f.size AND h.mtime_ns=f.mtime_ns
            JOIN scopes s ON s.root=f.root AND s.generation=f.generation AND s.device=h.device
            WHERE f.size BETWEEN ? AND ? AND f.root IN ({placeholders})
              AND h.full_sha256 IS NOT NULL AND h.full_checked_utc>=datetime('now','-30 days')
            ORDER BY f.size DESC,f.path LIMIT ?""",(64*1024**2,batch.MAX_FILE,*allowed,max_rows+1)).fetchall()
    finally:
        db.set_progress_handler(None,0)
    # If the row budget is reached, omit the incomplete last size bucket.
    # This is a positive-only shortlist, never a claim of catalog coverage.
    if len(rows)>max_rows:
        rows=[row for row in rows[:max_rows] if row[4]>rows[-1][4]]
    for row in rows:
        groups[(row[9],row[4])].append(row)
    def current_row(row):
        path,root,device,inode,size,mtime,ctime,allocated,links,_=row
        role=roots[root]
        if live[role][2]!=device:return False
        try:
            fd,st=enrich.open_checked(root,path,device,size,mtime)
            os.close(fd)
            return (st.st_ino,st.st_ctime_ns,st.st_blocks*512,st.st_nlink)==(inode,ctime,allocated,links)
        except (OSError,ValueError):
            return False
    planned=[];seen=set()
    for (digest,size),rows in groups.items():
        if time.monotonic()>=deadline:
            raise TimeoutError("SSD_PRIORITY_METADATA_BUDGET")
        sources=[row for row in rows if roots[row[1]]==NVME and row[8]==1
                 and row[0] not in excluded and row[0] not in seen
                 and 0<row[7]<=batch.MAX_FILE
                 and batch.source_root(NVME,Path(row[0])) is not None]
        if not sources:continue
        copies={};devices={live[NVME][2]}
        for row in sorted(rows,key=lambda x:(roots[x[1]] not in ("WD1003","Toshiba_SATA"),roots[x[1]],x[0])):
            role=roots[row[1]]
            if role in keepers and role not in copies and row[2] not in devices and current_row(row):
                copies[role]=row[0];devices.add(row[2])
                if len(copies)==2:break
        if len(copies)!=2:continue
        for row in sources:
            if row[0] in seen or not current_row(row):continue
            try:
                entry=batch.candidate({"source_role":NVME,"source":row[0],"bytes":size,
                    "allocated_bytes":row[7],"sha256":digest,"copy_paths":copies})
            except (ValueError,TypeError,KeyError):
                continue
            seen.add(row[0])
            planned.append({**entry,"fresh_full_hash_required":True,
                "dependency_check_required":True,"delete_approved":False})
            if len(planned)>=batch.MAX_COUNT:break
        if len(planned)>=batch.MAX_COUNT:break
    planned.sort(key=lambda e:(-e["allocated_bytes"],e["source"]))
    batches=[]
    for row in planned:
        if (not batches or len(batches[-1]["entries"])>=REVIEW_BATCH_FILES
                or batches[-1]["allocated_bytes"]+row["allocated_bytes"]>REVIEW_BATCH_BYTES):
            batches.append({"source_role":NVME,"entries":[],"allocated_bytes":0,
                            "approval":False,"data_action":"NONE"})
        batches[-1]["entries"].append(row)
        batches[-1]["allocated_bytes"]+=row["allocated_bytes"]
    return batches


def duplicate_plan(db, progress=None):
    """Rank byte-identical candidates while preserving backups and versions."""
    space_optimizer.setup(db)
    live = confirmed_media()
    roots = {root: role for role, (mount, _, device) in live.items()
             for root in roots_for(db, role, mount, device)}
    if not roots:
        return "WAIT_MEDIA", {"groups": 0}
    progress = progress or {}
    # Global planning: neither a single migration focus nor a free-space
    # threshold gates duplicate review.
    focus = None
    scope_versions = db.execute("SELECT root,generation,state,device FROM scopes ORDER BY root").fetchall()
    # Advisory revision of the catalog inputs, not evidence of deletion
    # authority or proof that the underlying filesystem is unchanged.
    hash_version = db.execute("SELECT count(full_sha256),max(full_checked_utc) FROM space_hash_evidence").fetchone()
    signature = [[(role,str(mount),uuid,device) for role,(mount,uuid,device) in sorted(live.items())],
                 sorted(roots.items()), scope_versions, hash_version, DUPLICATE_PLAN_VERSION]
    signature = hashlib.sha256(json.dumps(signature,ensure_ascii=True).encode()).hexdigest()
    if (progress.get("sweep_reached_end") is True
            and signature == progress.get("input_signature") == progress.get("sweep_input_signature")
            and progress.get("sweep_input_changed") is False
            and time.time() - progress.get("validated_at",0) < 86400
            and (autopilot.REPORTS/"dubletten_dauerbetrieb.json").is_file()):
        return "DONE", {**progress,"cache_reused":True}
    # Old progress has no sweep provenance. Do not treat a partial legacy
    # cursor as the start of a new, complete sweep. Reset only once.
    if (progress.get("next_phase") == "sweep" and progress.get("next_group_cursor") is not None
            and not (isinstance(progress.get("sweep_input_signature"),str)
                     and re.fullmatch(r"[0-9a-f]{64}",progress["sweep_input_signature"])
                     and type(progress.get("sweep_input_changed")) is bool)):
        progress = {}
    placeholders = ",".join("?" for _ in roots)
    current = f"""FROM space_hash_evidence h
        JOIN files f ON f.path=h.path AND f.root=h.root AND f.size=h.size AND f.mtime_ns=h.mtime_ns
        JOIN scopes s ON s.root=f.root AND s.generation=f.generation AND s.device=h.device
        WHERE h.root IN ({placeholders}) AND h.full_sha256 IS NOT NULL
          AND h.full_checked_utc>=datetime('now','-30 days')"""
    try:
        priority_batches=large_nvme_review_batches(db,roots,live,autopilot.REPORTS)
    except (OSError,ValueError,sqlite3.Error):
        # Keep the previous advisory plan; never claim an incomplete priority
        # scan is empty or discard larger candidates on a failed attempt.
        return "WAIT_PROOF",{**progress,"reason":"SSD_PRIORITY_METADATA_INCOMPLETE"}
    phase, cursor, rows = duplicate_group_page(db,current,roots,progress)
    # A priority page is not part of the complete keyset sweep. Preserve the
    # first sweep signature and a sticky change flag while continuing its
    # bounded pages. Continuous inventory updates cannot starve the cursor.
    if phase == "sweep" and cursor is not None:
        sweep_signature = progress["sweep_input_signature"]
        sweep_changed = (progress["sweep_input_changed"] or sweep_signature != signature
                         or progress.get("input_signature") != signature)
    else:
        sweep_signature = signature if phase == "sweep" else None
        sweep_changed = False
    confirmed = []
    observations = {}
    processed = 0
    deadline = time.monotonic() + 20
    totals = {}
    two_keeper_totals = {}
    for digest, size, _ in rows:
        if time.monotonic() >= deadline:
            break
        items = {}
        for path, root, device, inode, mtime, ctime, blocks, links, checked, category, generation in db.execute(
                f"""SELECT h.path,h.root,h.device,h.inode,h.mtime_ns,h.ctime_ns,h.allocated_bytes,h.link_count,
                    h.full_checked_utc,f.category,f.generation
                {current} AND h.full_sha256=? AND h.size=? ORDER BY h.path LIMIT 120""",
                (*roots, digest, size)):
            if time.monotonic() >= deadline:
                break
            try:
                fd, st = enrich.open_checked(root, path, device, size, mtime)
            except (OSError, ValueError):
                continue
            os.close(fd)
            if (st.st_ino, st.st_ctime_ns, st.st_nlink) != (inode, ctime, links):
                continue
            role = roots[root]
            evidence = retention_evidence.observe(path=path,root=root,generation=generation,
                role=role,digest=digest,expected=(device,inode,size,mtime,ctime),
                allocated=blocks,links=links,checked=checked,category=category,observed=st)
            if evidence is not None:
                observations[path] = evidence
            items.setdefault((device, inode), {"path": path, "role": role, "allocated_bytes": blocks,
                                               "standalone_link": links == 1})
        if time.monotonic() >= deadline:
            # Do not advance past a group whose review was interrupted.
            break
        processed += 1
        if len(items) < 2:
            continue
        groups_roles = {entry["role"] for entry in items.values()}
        confirmed.append({"sha256": digest, "logical_bytes_each": size,
                          "physically_distinct_roles": len(groups_roles),
                          "files": list(items.values())})
        for entry in items.values():
            if len(groups_roles) > 1 and entry["standalone_link"]:
                totals[entry["role"]] = totals.get(entry["role"], 0) + entry["allocated_bytes"]
                if len(groups_roles) >= 3:
                    role = entry["role"]
                    two_keeper_totals[role] = two_keeper_totals.get(role, 0) + entry["allocated_bytes"]
    page = duplicate_next_page(phase,cursor,rows,processed)
    # The physical end of a changed sweep is not a complete review of the
    # latest catalog. Keep the next priority/sweep transition but do not
    # advertise completion or permit the 24-hour cache in that case.
    if page["sweep_reached_end"] and sweep_changed:
        page["sweep_reached_end"] = False
    page.update(sweep_input_signature=sweep_signature, sweep_input_changed=sweep_changed)
    batches = duplicate_review_batches(confirmed, live)
    retention = retention_catalog.review_page(confirmed, live,
        source_roles=REVIEW_SOURCE_ROLES, keeper_roles=REVIEW_KEEPER_ROLES,
        observations=observations, history_lookup=retention_evidence.history_reader(db),
        reference_probe=lambda paths: retention_evidence.mixxx_hints(paths,
            home=Path.home(), ready=analysis_pressure_reason, deadline=deadline),
        restore_lookup=retention_evidence.restore_reader(autopilot.REPORTS))
    review_count = sum(len(batch["entries"]) for batch in batches)
    review_bytes = sum(batch["allocated_bytes"] for batch in batches)
    data = {"updated": autopilot.stamp(), "groups": confirmed,
            "planning_version": DUPLICATE_PLAN_VERSION,
            "scope": "ALL_IDENTIFIED_MEDIA_REVIEW",
            "page_phase":phase,"groups_reviewed_this_page":processed,**page,
            "retention_review": retention,
            "priority_review_batches":priority_batches,
            "priority_review_count":sum(len(b["entries"]) for b in priority_batches),
            "priority_review_bytes":sum(b["allocated_bytes"] for b in priority_batches),
            "review_batches": batches, "review_candidate_count": review_count,
            "review_candidate_bytes": review_bytes,
            "reserve_required_for_review": False,
            "review_requires_fresh_hash_and_exact_approval": True,
            "cross_drive_candidate_allocated_bytes_upper_bound": totals,
            "two_keeper_candidate_bytes": two_keeper_totals, "priority_source_role": focus,
            "approved_reclaim_bytes": 0, "policy": "PRUEFLISTE_OHNE_LOESCHFREIGABE"}
    autopilot.atomic_private(autopilot.REPORTS / "dubletten_dauerbetrieb.json",
                            json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    return "DONE", {"exact_groups_rechecked": len(confirmed),
                    "candidate_bytes_upper_bound": totals, "approved_reclaim_bytes": 0,
                    "two_keeper_candidate_bytes": two_keeper_totals, "priority_source_role": focus,
                    "retention_review": retention["summary"],
                    "priority_review_count":data["priority_review_count"],
                    "priority_review_bytes":data["priority_review_bytes"],
                    "review_batch_count": len(batches), "review_candidate_count": review_count,
                    "review_candidate_bytes": review_bytes,
                    "report": "dubletten_dauerbetrieb.json","input_signature":signature,
                    "validated_at":int(time.time()),"cache_reused":False,
                    "page_phase":phase,"groups_reviewed_this_page":processed,**page}


def rescue_slice(db, progress):
    # The historical gaps are immutable. Candidate inference uses only the active catalog.
    if not compare_gaps.GAPS.is_file():
        return "WAIT_PROOF", {"reason": "Historischer Lückenindex fehlt"}
    live = confirmed_media()
    roots = [root for role, medium in live.items()
             for root in roots_for(db, role, medium[0], medium[2])]
    if not roots:
        return "WAIT_MEDIA", progress
    cursor = progress.get("after_path", "")
    db.execute("""CREATE TABLE IF NOT EXISTS dauer_rescue (
        gap TEXT NOT NULL, candidate TEXT NOT NULL, size INTEGER NOT NULL,
        state TEXT NOT NULL, PRIMARY KEY(gap,candidate)
    )""")
    placeholders = ",".join("?" for _ in roots)
    with compare_gaps.readonly(compare_gaps.GAPS) as historical, db:
        rows = historical.execute("SELECT path,size,sha256 FROM gaps WHERE path>? ORDER BY path LIMIT 40",
                                  (cursor,)).fetchall()
        for gap, size, expected in rows:
            matches = db.execute(f"""SELECT f.path,h.full_sha256
                FROM files f JOIN scopes s ON s.root=f.root AND s.generation=f.generation
                LEFT JOIN space_hash_evidence h ON h.path=f.path AND h.root=f.root
                    AND h.size=f.size AND h.mtime_ns=f.mtime_ns AND h.device=s.device
                WHERE f.name_fold=? AND f.size=? AND f.root IN ({placeholders})
                ORDER BY f.path""", (Path(gap).name.casefold(), size, *roots)).fetchall()
            db.execute("DELETE FROM dauer_rescue WHERE gap=?", (gap,))
            db.executemany("INSERT INTO dauer_rescue VALUES(?,?,?,?)", (
                (gap, path, size, "HISTORISCHER_HASH_IM_INDEX" if expected and digest == expected
                 else "PFADENDE_UND_GROESSE" if path.endswith("/" + gap) else "NAME_UND_GROESSE")
                for path, digest in matches))
            cursor = gap
    counts = dict(db.execute("SELECT state,count(*) FROM dauer_rescue GROUP BY state"))
    gap_count = db.execute("SELECT count(DISTINCT gap) FROM dauer_rescue").fetchone()[0]
    complete = len(rows) < 40
    return ("DONE" if complete else "CONTINUE"), {
        "after_path": "" if complete else cursor, "cycle_finished": complete,
        "candidate_gaps": gap_count, "candidate_paths_by_evidence": counts,
        "mounts_in_this_batch": len(live),
    }


def reserve():
    policy = {"policy": "capacity-v2", "normal_gib": 30,
              "goal_gib": 15, "critical_gib": 5}
    medium = mounted(NVME)
    if not medium:
        return "WAIT_MEDIA", policy
    fs = os.statvfs(medium[0])
    free = fs.f_bavail * fs.f_frsize
    if free >= NVME_NORMAL:
        state = "RESERVE_OK"
    elif free >= NVME_RESERVE:
        state = "BEOBACHTEN"
    elif free >= NVME_CRITICAL:
        state = "UNTER_RESERVE"
    else:
        state = "KRITISCH"
    progress = {**policy, "available_bytes": free,
                "available_gib": round(free / GIB, 2),
                "missing_bytes": max(0, NVME_RESERVE - free),
                "state": state}
    return "DONE", progress


def passive_host_health():
    log_names = dict(backup_verify._SITE["worker"]["passive_health_files"])
    health = {role: genehmigte_nvme_bereinigung.cached_health(name)
              for role, name in log_names.items()}
    try:
        proc = subprocess.run(["journalctl", "-k", "--since", "20 minutes ago", "-n", "240",
                               "--no-pager", "-q", "-o", "cat"], check=True, text=True,
                              capture_output=True, timeout=5)
        lines = proc.stdout.splitlines()
        alerts = {
            "state": "PASSIVER_KERNELAUSSCHNITT",
            "reviewed_lines": len(lines),
            "io_or_filesystem_errors": sum(bool(re.search(
                r"I/O error|Buffer I/O|EXT4-fs error|ntfs3:.*error|blk_update_request", line, re.I)) for line in lines),
            "usb_reset_messages": sum(bool(re.search(r"usb .*reset .*USB device", line, re.I)) for line in lines),
        }
    except (OSError, subprocess.SubprocessError):
        alerts = {"state": "KERNELJOURNAL_NICHT_LESBAR"}
    return health, alerts


def migration(db):
    live = confirmed_media()
    raw = json.loads(subprocess.check_output(
        ["lsblk", "--json", "-d", "-b", "-o", "TYPE,SIZE,MODEL,SERIAL,TRAN"], text=True, timeout=6))
    physical = [disk for disk in raw["blockdevices"] if disk["type"] == "disk"]
    media = backup_verify.verify_media()
    qualified = {role: backup_readiness.assess_target(role, {role: media[role]})
                 for role in live if role in media}
    volumes = []
    passive_smart, kernel_alerts = passive_host_health()
    historical = read_json(autopilot.REPORTS / "Laufwerksuebersicht_Fortsetzung_2026-11-27.json")
    health = {row.get("uuid"): row.get("cached_smart") for row in historical.get("rows", [])}
    for role in ROLES:
        if role not in live or role not in qualified:
            volumes.append({"role": role, "state": "OFFLINE_ODER_IDENTITAET_OFFEN"})
            continue
        root, uuid, device = live[role]
        fs = os.statvfs(root)
        used = (fs.f_blocks - fs.f_bfree) * fs.f_frsize
        roots = roots_for(db, role, root, device)
        complete = bool(roots) and all(db.execute(
            "SELECT state FROM scopes WHERE root=?", (entry,)).fetchone()[0] == "COMPLETE"
            for entry in roots)
        if role != NVME:
            try:
                complete=complete and media_catalog.coverage_complete(
                    db,media_catalog.scope_plan(root,autopilot.DEFAULT_ROOTS,device),device)
            except (OSError,ValueError):
                complete=False
        other_targets = [target["approved_write_bytes"] for name, target in qualified.items()
                         if name != role and live[name][2] != device and target["new_backup_target_approved"]]
        other_usable = sum(other_targets)
        volumes.append({
            "role": role, "state": "IDENTITAET_BESTAETIGT", "uuid": uuid,
            "used_bytes": used, "free_bytes": fs.f_bavail * fs.f_frsize,
            "read_only": media[role]["read_only"], "approved_other_bytes": other_usable,
            "target_qualification_reason": qualified[role]["reason"],
            "target_headroom_unqualified": qualified[role].get("hypothetical_available_after_reserve_bytes"),
            "unallocated_required_bytes": max(0, used - other_usable),
            "unallocated_two_copy_bytes": max(0, 2 * used - other_usable),
            "two_separate_targets_fit_filesystem_usage": sum(capacity >= used for capacity in other_targets) >= 2,
            "catalog_scopes_complete": complete,
            "passive_smart": passive_smart.get(role),
            "health_previous_report": health.get(uuid),
        })
    candidates = sorted((row["used_bytes"], row["role"]) for row in volumes
                        if "used_bytes" in row and row["role"] != NVME)
    usb_serials = {str(disk.get("serial") or "").strip() for disk in physical
                   if disk.get("tran") == "usb"}
    first_usb = next((role for _, role in candidates
                      if media_catalog.SERIALS.get(role) in usb_serials
                      and not media[role]["read_only"]), None)
    return "DONE", {"physical_disks": len(physical),
                    "first_usb_capacity_candidate": first_usb,
                    "physical_raw_bytes": sum(int(disk["size"]) for disk in physical),
                    "physical_inventory": physical,
                    "health_source": "smartd-Protokolle, Kernel und bestehender Bericht; kein aktiver SMART-Abruf",
                    "kernel_alerts": kernel_alerts,
                    "health_report_utc": historical.get("created"),
                    "volumes": volumes,
                    "first_eligible_migration_source": None,
                    "ascending_used_bytes_only": [role for _, role in candidates],
                    "capacity_candidate_roles_needing_proof": [row["role"] for row in volumes
                        if row["role"] != NVME and row.get("two_separate_targets_fit_filesystem_usage")],
                    "usb_target_state": "SATA-Umbau und unabhängige Sicherung prüfen",
                    "state": "KEINE_NACHGEWIESENEN_ZIELBYTES"}


def approved_state():
    receipt = autopilot.REPORTS / "NVMe_Bereinigung_Ausfuehrung_2026-11-27.jsonl"
    terminal = None
    if receipt.is_file():
        with receipt.open() as stream:
            for line in stream:
                row = json.loads(line)
                if row["event"] in {"BELOW_GOAL", "GOAL_REACHED", "COMPLETE"}:
                    terminal = {key: row[key] for key in
                                ("event", "files_removed", "actual_delta_available_bytes") if key in row}
    state, status = genehmigte_nvme_bereinigung.run(autopilot.REPORTS, reserve)
    return state, {"last_completed_approval": terminal, **status}


def background_load_reason():
    available = next((int(line.split()[1]) for line in Path("/proc/meminfo").read_text().splitlines()
                      if line.startswith("MemAvailable:")),None)
    if available is not None and available < 384 * 1024:
        return "Weniger als 384 MiB verfügbarer Arbeitsspeicher"
    if os.getloadavg()[0] > (os.cpu_count() or 1):
        return "Laufende Systemlast liegt über der Zahl der CPU-Threads"
    return None


def migration_dispatch(progress,cache_lock):
    import migration_hash as mh
    import duplicate_review_cycle7 as health
    import jodata_workload_guard as guard
    timing=mh.PhaseTiming()
    def execute():
        role="WD30_RO"
        if not timing.call("owner_lock",health.held_lock,cache_lock,autopilot.REPORTS):
            return "WAIT_RESOURCES",{**progress,"reason":"OWNER_LOCK_REQUIRED"}
        baseline=None
        def ready():
            why=timing.call("workload_guard",guard.reason) or timing.call("load_guard",background_load_reason)
            if why:return why
            why=timing.call("io_guard",health.io_reason)
            if why:
                # The initial admission stays strict. After durable read
                # progress only, consider quiet peer cgroups instead of
                # treating every moderate self-induced stall as competition.
                if (why!="IO_PRESSURE" or not timing.committed_bytes
                        or not timing.call("own_io_window",mh.own_io_window,baseline=baseline)):
                    return why
            return None if timing.call("health_guard",health.health_ok,{role},passive_host_health) else "HEALTH"
        why=ready()
        if why:return "WAIT_RESOURCES",{**progress,"reason":why}
        medium=timing.call("media_identity",mounted,role)
        if not medium:return "WAIT_MEDIA",{**progress,"reason":"MEDIA_UNCONFIRMED"}
        def mount_epoch():
            boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            row=subprocess.check_output(["findmnt","-rn","-M",str(medium[0]),"-o","ID,OPTIONS"],
                                        text=True,timeout=4).strip().split()
            if len(row)!=2 or not row[0].isdigit() or "ro" not in row[1].split(","):
                raise ValueError("MIGRATION_READ_ONLY_MOUNT_REQUIRED")
            return boot+":"+row[0]
        epoch=timing.call("mount_epoch",mount_epoch)
        def checked_mount(name):
            found=timing.call("media_identity",mounted,name)
            return found if found==medium and timing.call("mount_epoch",mount_epoch)==epoch else None
        try:
            budget=mh.adaptive_budget(timing.call("pressure_snapshot",Path("/proc/pressure/io").read_text))
        except OSError:
            budget=mh.SLICE
        baseline=mh.own_io_sample()
        with ExitStack() as stack:
            db=timing.call("catalog_open",stack.enter_context,catalog())
            return mh.step(db,role,medium,progress,roots=timing.call("catalog_roots",roots_for,db,role,medium[0],medium[2]),
                           mounted=checked_mount,ready=ready,epoch=epoch,budget=budget,timing=timing)
    state,result=execute()
    return state,{**result,"migration_timing":timing.snapshot()}


def dispatch(name, progress, *, cache_lock=None, queue=None):
    if name == "musik-qualitaetspruefung":
        import music_quality_job as music
        import jodata_workload_guard as guard
        return music.step(progress,reports=autopilot.REPORTS,catalog_path=autopilot.DATABASE,
                          mounted=mounted,host_health=passive_host_health,
                          load_reason=background_load_reason,workload_reason=guard.reason,lock=cache_lock)
    if name in {"medien-foto-pruefung", "medien-audio-pruefung"}:
        import media_review as media
        import jodata_workload_guard as guard
        return media.step("photo" if name=="medien-foto-pruefung" else "audio",progress,
                          reports=autopilot.REPORTS,mounted=mounted,host_health=passive_host_health,
                          load_reason=background_load_reason,workload_reason=guard.reason,
                          lock=cache_lock,catalog_path=autopilot.DATABASE)
    if name == "migration-hash/WD30_RO":
        return migration_dispatch(progress,cache_lock)
    if name == "projekt-transportcache":
        import project_backup_pack_cache as cache
        return cache.tick(project_backup_jobs, progress, cache_lock)
    if name.startswith("projekt-db-archiv/"):
        return project_backup_control.database_object(int(name.split("/",1)[1]),progress)
    if name == "projekt-kontrollarchiv":
        return project_backup_control.publish(progress)
    if name.startswith("projektsicherung/"):
        return project_backup_jobs.run(name.split("/",1)[1], progress)
    if name == "projekt-datenbanken":
        return "DONE", {"reason":"Durch getrennte Datenbankauftraege ersetzt"}
    if name.startswith("projekt-datenbank/"):
        return project_backup_jobs.databases(progress,int(name.split("/",1)[1]))
    if name == "projekt-power-runtime":
        return project_backup_jobs.power_runtime(progress)
    if name.startswith("projekt-cloud/"):
        return project_backup_jobs.cloud_run(name.split("/",1)[1],progress)
    if name == "projekt-git-historie":
        return project_backup_jobs.git_histories(progress)
    if name == "seagate-arbeitskopien":
        reason = background_load_reason()
        if reason:
            return "WAIT_RESOURCES", {**progress, "resource_wait": reason}
        return seagate_auto.run(autopilot.REPORTS, mounted, progress)
    if name in {"werkzeugvorschau","dubletten-planung","dubletten-pruefung"}:
        reason = background_load_reason()
        if reason:
            return "WAIT_RESOURCES", {**progress,"resource_wait":reason}
    if name == "export-temp-aufraeumen":
        result=jodata_export.cleanup(autopilot.REPORTS,queue=queue,cursor=progress.get("next_cursor"))
        state="WAIT_PROOF" if result.get("blocked") else "CONTINUE" if result["more"] else "DONE"
        return state,result
    if name == "nvme-reserve":
        return reserve()
    if name == "bereinigung-ausfuehrung":
        return approved_state()
    if name == "dubletten-pruefung":
        import duplicate_review_cycle7 as review
        import jodata_workload_guard as guard
        planned=review.step(autopilot.REPORTS,mounted,passive_host_health,
                            background_load_reason,guard.reason,cache_lock,publish_manifest=True)
        if planned is not None:return planned
        return dubletten_zyklen.prepare(autopilot.REPORTS, progress, mounted)
    if name == "dubletten-ausfuehrung":
        return dubletten_zyklen.execute(autopilot.REPORTS, mounted, lambda: passive_host_health()[0], progress)
    if name in SCRIPTS:
        live = confirmed_media()
        if not live:
            return "WAIT_MEDIA", {"reason": "Kein Prüfmedium vollständig identifiziert"}
        env = {**os.environ, "JODATA_VERIFIED_ROLES": ",".join(live)}
        try:
            subprocess.run([sys.executable, "-B", str(autopilot.BASE / SCRIPTS[name][0]), *SCRIPTS[name][1:]],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, env=env,
                           stderr=subprocess.DEVNULL, timeout=12 if name=="datenzentrale" else 92,
                           check=True)
        except (OSError, subprocess.SubprocessError) as error:
            if name=="datenzentrale":
                from data_central import overview_error
                overview_error(autopilot.REPORTS, type(error).__name__)
            raise
        return "DONE", {"last_success_utc": autopilot.stamp(),
                        "note": "Fachbericht enthält das Prüfergebnis; Durchlauf ist keine Sicherungsfreigabe"}
    # Do not open the catalog or run legacy content readers while the
    # established analysis admission gate is closed.
    if name.startswith(("sha256/", "inhalt/")):
        why=analysis_pressure_reason()
        if why:
            return "WAIT_RESOURCES", {**progress, "reason": why}
    with catalog() as db:
        if name == "migration-ausfuehrung":
            return genehmigte_kopie.run(db, autopilot.REPORTS, mounted, roots_for, progress)
        if name == "laufwerke-migration":
            return migration(db)
        if name == "dubletten-planung":
            return duplicate_plan(db,progress)
        if name == "rettung-katalogabgleich":
            space_optimizer.setup(db)
            return rescue_slice(db, progress)
        operation, role = name.split("/", 1)
        medium = mounted(role)
        if not medium:
            return "WAIT_MEDIA", {**progress, "role": role}
        if operation == "inventur":
            return inventory(db, role, medium)
        if operation == "sha256":
            return hash_slice(db, role, medium, progress, ready=analysis_pressure_reason)
        if operation == "inhalt":
            return inspect_slice(db, role, medium, progress, ready=analysis_pressure_reason)
    raise ValueError("unknown job")
