#!/usr/bin/env python3
"""Durable, bounded scheduler for the JoData user services."""

import argparse
from contextlib import closing, contextmanager
import fcntl
from html import escape
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import time

# The CLI must check maintenance and hold the existing owner lock before
# importing any producer. Library imports remain supported for offline tests.
REPORTS = Path(__file__).resolve().parent / "berichte"
QUEUE = REPORTS / "aufgaben.sqlite3"
MAINTENANCE_DIR = Path("/etc/jodata-v7-maintenance")


def load_runtime():
    global autopilot, tasks, workload_guard, genehmigte_kopie
    global genehmigte_dublettencharge, dubletten_zyklen, genehmigte_nvme_bereinigung
    import autopilot
    import daueraufgaben as tasks
    import jodata_workload_guard as workload_guard
    import genehmigte_kopie
    import genehmigte_dublettencharge
    import dubletten_zyklen
    import genehmigte_nvme_bereinigung
    if autopilot.REPORTS != REPORTS:
        raise RuntimeError("REPORTS_BINDING")


def maintenance_reason():
    """Root-owned persistent marker; ambiguous state refuses entry.

    Root maintenance must acquire the same owner lock before setting or
    clearing the marker. Never modify marker or root configuration here.
    """
    try:
        for p in reversed(MAINTENANCE_DIR.parents):
            st = p.lstat()
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
                return "MAINTENANCE_STATE_UNKNOWN"
        try:
            st = MAINTENANCE_DIR.lstat()
        except FileNotFoundError:
            return None
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            return "MAINTENANCE_STATE_UNKNOWN"
        try:
            (MAINTENANCE_DIR / "blocked").lstat()
        except FileNotFoundError:
            return None
        # Any existing object, including a dangling symlink, blocks.
        return "MAINTENANCE_BLOCKED"
    except OSError:
        return "MAINTENANCE_STATE_UNKNOWN"


def check_lock_identity(lock):
    a = os.fstat(lock.fileno())
    b = (REPORTS / "dauerbetrieb.lock").lstat()
    if (not stat.S_ISREG(a.st_mode) or a.st_uid != os.getuid()
            or stat.S_IMODE(a.st_mode) != 0o600 or a.st_nlink != 1
            or (a.st_dev, a.st_ino, a.st_mode, a.st_uid, a.st_nlink)
            != (b.st_dev, b.st_ino, b.st_mode, b.st_uid, b.st_nlink)):
        raise OSError("OWNER_LOCK_IDENTITY")


@contextmanager
def owner_lock():
    # Normal bootstrap remains possible, but never silently replace a lost
    # established queue lock. No truncation or following a symlink.
    REPORTS.mkdir(mode=0o700, exist_ok=True)
    st = REPORTS.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise OSError("REPORTS_IDENTITY")
    path = REPORTS / "dauerbetrieb.lock"
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        if os.path.lexists(REPORTS / "aufgaben.sqlite3"):
            raise OSError("OWNER_LOCK_MISSING")
        try:
            fd = os.open(path, flags | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as lock:
        check_lock_identity(lock)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        check_lock_identity(lock)
        yield lock


if __name__ != "__main__":
    load_runtime()

SCHEMA = """
CREATE TABLE IF NOT EXISTS jobs (
    name TEXT PRIMARY KEY, group_name TEXT NOT NULL, priority INTEGER NOT NULL,
    interval INTEGER NOT NULL, due INTEGER NOT NULL,
    state TEXT NOT NULL DEFAULT 'READY', attempts INTEGER NOT NULL DEFAULT 0,
    failures INTEGER NOT NULL DEFAULT 0, interrupted INTEGER NOT NULL DEFAULT 0,
    last_started INTEGER, last_finished INTEGER,
    progress TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS jobs_due ON jobs(due);
CREATE TABLE IF NOT EXISTS csv_cleanup_log (
    id INTEGER PRIMARY KEY, started_ns INTEGER NOT NULL, finished_ns INTEGER,
    identity TEXT NOT NULL, allocated INTEGER NOT NULL,
    outcome TEXT NOT NULL CHECK(outcome IN ('PENDING','REMOVED','SKIPPED'))
);
CREATE UNIQUE INDEX IF NOT EXISTS csv_single_pending ON csv_cleanup_log(outcome)
    WHERE outcome='PENDING';
CREATE TABLE IF NOT EXISTS daily_work (
    day TEXT NOT NULL, metric TEXT NOT NULL, value INTEGER NOT NULL,
    PRIMARY KEY(day, metric)
);
"""
STATES = {"DONE", "CONTINUE", "WAIT_MEDIA", "WAIT_APPROVAL", "WAIT_PROOF", "WAIT_RESOURCES", "RETRY"}


def connect(path=QUEUE):
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    os.chmod(path, 0o600)
    db.execute("PRAGMA journal_mode=WAL")
    db.executescript(SCHEMA)
    return db


def register(db, specs, now):
    with db:
        db.executemany("""
            INSERT INTO jobs (name,group_name,priority,interval,due) VALUES(?,?,?,?,?)
            ON CONFLICT(name) DO UPDATE SET group_name=excluded.group_name,
                priority=excluded.priority, interval=excluded.interval
            WHERE jobs.group_name!=excluded.group_name OR jobs.priority!=excluded.priority
                OR jobs.interval!=excluded.interval
        """, ((name, group, priority, interval, now + delay)
              for name, (group, priority, interval, delay) in specs.items()))


def wake(db, group, now):
    with db:
        db.execute("""UPDATE jobs SET due=min(due,?) WHERE group_name=? AND state='DONE'
                   AND last_finished + interval/2 <= ?""", (now, group, now))


def database_job_names():
    return {f"projekt-datenbank/{i}": f"projekt-db-archiv/{i}"
            for i in range(len(tasks.project_backup_jobs.DATABASES))}


def wake_database(db, name, now):
    """Advance exactly one completed, already eligible capture; preserve all progress."""
    if name not in database_job_names():
        raise ValueError("unknown database capture")
    with db:
        return db.execute("""UPDATE jobs SET due=min(due,?)
            WHERE name=? AND group_name='backups' AND state='DONE'
            AND last_finished + interval/2 <= ? AND due>?""",
            (now,name,now,now)).rowcount


def advance_backup_dependency(db, job, state, progress, now):
    """Part of finish's existing atomic queue transaction. No direct dispatch."""
    if state != "DONE":
        return
    name=job["name"]
    mapping=database_job_names()
    target=None
    if name in mapping:
        target=mapping[name]
    elif name in mapping.values() and progress.get("restore_verified") is True:
        target="projekt-kontrollarchiv"
    elif name=="projekt-kontrollarchiv":
        previous=json.loads(job["progress"])
        old=previous.get("missing")
        new=progress.get("missing")
        verified=progress.get("restore_verified")
        if (type(old) is list and type(new) is list
                and all(type(x) is str for x in old+new)
                and type(verified) is int and verified>0
                and progress.get("coverage") in ("PARTIAL","VERIFIED_ARTIFACTS_COMPLETE")
                and isinstance(progress.get("manifest"),str)):
            missing=lambda rows: {i for i in range(len(mapping))
                if f"compressed-database-{i}" in rows or f"compressed-database-{i}-stale" in rows}
            updates=progress.get("cloud_database_updates")
            reference=progress.get("cloud_reference_generation")
            cloud=db.execute("SELECT state,progress FROM jobs WHERE name=?",
                             ("projekt-cloud/JoData-Kontrollzustand",)).fetchone()
            fresh=False
            if (cloud and cloud["state"]=="DONE" and type(updates) is list and updates
                    and all(type(i) is int and 0<=i<len(mapping) for i in updates)
                    and len(updates)==len(set(updates)) and isinstance(reference,str)):
                proof=json.loads(cloud["progress"])
                fresh=(proof.get("generation")==reference and proof.get("external_verified") is True
                       and proof.get("restore_verified") is True)
            if missing(old)-missing(new) or fresh:
                # Earlier upload only when coverage actually improves. Never reset
                # an unfinished/pinned generation, a failure, or an approval.
                db.execute("""UPDATE jobs SET due=min(due,?) WHERE name=?
                    AND group_name='backups' AND state='DONE'""",
                    (now,"projekt-cloud/JoData-Kontrollzustand"))
    if (name.startswith("projekt-cloud/") and progress.get("external_verified") is True
            and progress.get("restore_verified") is True and isinstance(progress.get("generation"),str)
            and progress["generation"]!=json.loads(job["progress"]).get("generation")):
        db.execute("""UPDATE jobs SET due=min(due,?) WHERE name='projekt-transportcache'
            AND group_name='backups' AND state='DONE'""",(now,))
    if target:
        db.execute("""UPDATE jobs SET due=min(due,?) WHERE name=?
            AND group_name='backups' AND state IN ('DONE','WAIT_PROOF')""",(now,target))


def recover(db, now):
    """Called only after gaining the lock held for the entire worker tick."""
    with db:
        return db.execute("""
            UPDATE jobs SET state='RETRY', due=?, interrupted=interrupted+1
            WHERE state='RUNNING'
        """, (now,)).rowcount


MIGRATION_WINDOW_JOB = "migration-hash/WD30_RO"


def productive_io_pause(progress):
    """Scheduling hint only: a fresh, successful block commit before IO pause."""
    if not isinstance(progress,dict) or progress.get("reason")!="IO_PRESSURE":
        return False
    t=progress.get("migration_timing")
    if not isinstance(t,dict) or type(t.get("version")) is not int or t["version"]!=1:
        return False
    budget,read,committed,blocks=(t.get(k) for k in
        ("budget_bytes","read_bytes","committed_bytes","committed_blocks"))
    return (all(type(v) is int for v in (budget,read,committed,blocks))
            and budget in (128*1024**2,256*1024**2,512*1024**2)
            and 0<blocks<=32 and 0<committed<=read<=budget
            and committed<=blocks*16*1024**2)


def migration_window_candidate(db, now, *, competing=True):
    """Prefer a productive IO-paused migration without excluding aged work."""
    attempts = db.execute("SELECT coalesce(sum(attempts),0) FROM jobs").fetchone()[0]
    job = db.execute("SELECT * FROM jobs WHERE name=?", (MIGRATION_WINDOW_JOB,)).fetchone()
    if not job or job["group_name"] != "analyse" or job["priority"] != 2:
        return None
    if job["state"] not in {"READY","CONTINUE","WAIT_RESOURCES"}:
        return None
    try:
        previous=json.loads(job["progress"])
    except (ValueError,TypeError):
        return None
    # A productive pause can be reconsidered after one ordinary timer
    # interval, only with the full existing resource admission open.
    # With competing nonzero work, a real ordinary claim must intervene;
    # priority-zero safety jobs alone cannot satisfy that fairness rule.
    if (job["state"]=="WAIT_RESOURCES" and job["last_finished"] is not None
            and job["last_finished"]<=now-20 and productive_io_pause(previous)):
        if not competing:
            return job
        if attempts%2:
            return None
        if job["last_started"] is None:
            return None
        ordinary=db.execute("""SELECT 1 FROM jobs WHERE name!=? AND priority!=0
                    AND last_started>? LIMIT 1""",(MIGRATION_WINDOW_JOB,job["last_started"])).fetchone()
        return job if ordinary else None
    # Keep the original one-in-three preference and one-minute minimum
    # for all other cases, including zero-progress IO pauses.
    if attempts%3:
        return None
    if job["due"] <= now:
        return job
    if (job["state"]=="WAIT_RESOURCES" and job["last_finished"] is not None
            and job["last_finished"]<=now-60
            and isinstance(previous,dict) and previous.get("reason")=="IO_PRESSURE"):
        return job
    return None


def due_cache_under_pressure(db, now):
    """Offer one already due cache slot, without changing due dates or grants."""
    row = db.execute("""SELECT * FROM jobs WHERE name='projekt-transportcache'
        AND group_name='backups' AND priority=2 AND due<=?
        AND state IN ('READY','CONTINUE','DONE')""", (now,)).fetchone()
    if row is None:
        return None
    if row["state"]=="DONE":
        try:idle=cache_idle_signature(json.loads(row["progress"]))
        except (ValueError,TypeError):idle=None
        if idle is not None:
            # A known idle cache scan must not displace useful ordinary work.
            # It remains due through the ordinary aging rule.
            return None
    if row["last_started"] is not None:
        ordinary = db.execute("""SELECT name FROM jobs WHERE priority!=0
            AND name NOT IN ('projekt-transportcache',?) AND last_started>?
            LIMIT 2""", (MIGRATION_WINDOW_JOB, row["last_started"])).fetchall()
        if len(ordinary) < 2:
            return None
    for wait in db.execute("""SELECT progress FROM jobs WHERE group_name='backups'
            AND name!='projekt-transportcache' AND state='WAIT_RESOURCES'"""):
        try:
            progress = json.loads(wait[0])
        except (ValueError, TypeError):
            continue
        if isinstance(progress, dict) and progress.get("reason") == CAPACITY_WAIT_REASON:
            return row
    return None


def newly_authorized_recovery(db, now, reports):
    """Offer one first slot for an exact new recovery grant, never authority.

    Called only by the owner-locked normal tick. No persisted priority change,
    journal mutation, or retry acceleration. The executor revalidates all
    approvals, content, references and resource gates independently.
    """
    row = db.execute("""SELECT * FROM jobs WHERE name='dubletten-ausfuehrung'
        AND group_name='none' AND priority=3 AND due<=?
        AND state IN ('READY','CONTINUE','WAIT_PROOF','WAIT_RESOURCES','WAIT_APPROVAL')""",
        (now,)).fetchone()
    if row is None:
        return None
    try:
        current, protected, _, _ = dubletten_zyklen.context(reports)
        batch = genehmigte_dublettencharge
        env = batch.approval.read_envelope(batch.approval_path(current),
                                          max_manifest_bytes=batch.MAX_MANIFEST)
        if env is None:
            return None
        pin, raw = env
        entries = batch.exact_plan(raw, pin)["entries"]
        if batch.read_private(current/dubletten_zyklen.MANIFEST) != raw:
            return None
        import cycle7_manifest_gate as gate
        if not gate.prepared_mode(current, raw, pin):
            return None
        if any(e["source"] in protected for e in entries):
            return None
        attempts, latest, count = batch.recovery_history(current, pin, entries)
        if not count:
            return None
        grant = batch.recovery_grant_path(current, count)
        st = grant.lstat()
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid()
                or st.st_mode & 0o077 or st.st_nlink != 1
                or not (row["last_started"] if row["last_started"] is not None else -1)
                       < int(st.st_mtime) <= now):
            return None
        if not any(attempt == latest and not os.path.lexists(batch.journal_path(current, attempt, i))
                   for i, attempt in attempts.items()):
            return None
        return row
    except (OSError, ValueError, TypeError, KeyError, sqlite3.Error):
        return None


def approved_cleanup_window(db,now,reports,*,resource_window):
    """Offer the existing exact, uncompleted cleanup first in a quiet window.

    A short quiet period after IO pressure prevents the scheduler itself from
    immediately starting another heavy scan. No new authority, state reset,
    media access or weakening of the executor's independent checks.
    """
    row=db.execute("""SELECT * FROM jobs WHERE name='dubletten-ausfuehrung'
        AND group_name='none' AND priority=3
        AND state IN ('READY','CONTINUE','WAIT_APPROVAL','WAIT_PROOF','WAIT_RESOURCES','RETRY')""").fetchone()
    if row is None:return None,False
    try:
        previous=json.loads(row["progress"])
        if not isinstance(previous,dict):return None,False
        io_wait=(row["state"]=="WAIT_RESOURCES" and previous.get("reason")=="IO_PRESSURE"
                 and row["last_finished"] is not None)
        elapsed=now-row["last_finished"] if io_wait else None
        due=row["due"]<=now
        early=io_wait and 20<=elapsed and resource_window
        quiet=io_wait and 0<=elapsed<60 and not early and not due
        if not (due or early or quiet):return None,False
        current,protected,_,_=dubletten_zyklen.context(reports)
        batch=genehmigte_dublettencharge
        env=batch.approval.read_envelope(batch.approval_path(current),max_manifest_bytes=batch.MAX_MANIFEST)
        if env is None:return None,False
        pin,raw=env
        if io_wait and previous.get("manifest_sha256")!=pin:return None,False
        if batch.read_private(current/dubletten_zyklen.MANIFEST)!=raw:return None,False
        import cycle7_manifest_gate as gate
        if not gate.prepared_mode(current,raw,pin):return None,False
        entries=batch.exact_plan(raw,pin)["entries"]
        if any(e["source"] in protected for e in entries):return None,False
        attempts=batch.recovery_authority(current,pin,entries)
        from jodata_core.execution import receipt_observation
        def ready(i,e):
            attempt,path=batch.effective_journal(current,pin,i,attempts)
            if not os.path.lexists(path):return True
            return (e.get("source_role")=="NVMe_OS" and batch.media_scope_hint(e) and
                    receipt_observation(batch,path,pin,attempt,i,e)["state"]=="SAFE_ABORT")
        if not any(ready(i,e) for i,e in enumerate(entries)):
            return None,False
        if quiet:return None,True
        # The exact approval is still checked by the executor. This only
        # chooses its slot, including a due attempt that records resource wait.
        return row,False
    except (OSError,ValueError,TypeError,KeyError,sqlite3.Error):
        return None,False


def claim(db, now, *, migration_window=False, recovery_reports=None):
    with db:
        job = db.execute("""
            SELECT * FROM jobs WHERE due<=? AND state!='RUNNING'
            ORDER BY CASE WHEN priority=0 THEN 0 ELSE 1 END, (priority * 45 + due), due, name LIMIT 1
        """, (now,)).fetchone()
        recovery = (newly_authorized_recovery(db, now, recovery_reports)
                    if recovery_reports is not None and (job is None or job["priority"] != 0)
                    else None)
        cleanup,quiet=(None,False)
        if recovery is None and recovery_reports is not None and (job is None or job["priority"]!=0):
            cleanup,quiet=approved_cleanup_window(db,now,recovery_reports,resource_window=migration_window)
        if recovery is not None:
            job = recovery
        elif quiet:
            # Priority-zero health/reserve jobs are already excluded above.
            # Leave every ordinary due date intact for at most 60 seconds.
            return None
        elif cleanup is not None:
            # Preserve ordinary progress: after four cleanup attempts, offer
            # one ordinary already-due slot if it exists. No migration boost.
            if cleanup["attempts"]%5==4:
                ordinary=db.execute("""SELECT * FROM jobs WHERE due<=? AND state!='RUNNING'
                    AND name!='dubletten-ausfuehrung'
                    ORDER BY CASE WHEN priority=0 THEN 0 ELSE 1 END,(priority*45+due),due,name LIMIT 1""",(now,)).fetchone()
                if (ordinary is not None and cleanup["last_started"] is not None
                        and db.execute("""SELECT 1 FROM jobs WHERE name!='dubletten-ausfuehrung'
                            AND priority!=0 AND last_started>? LIMIT 1""",(cleanup["last_started"],)).fetchone() is None):
                    job=ordinary
                else:job=cleanup
            else:job=cleanup
        elif (job is not None and job["priority"] != 0
                and job["name"] != "projekt-transportcache"):
            job = due_cache_under_pressure(db, now) or job
        if recovery is None and cleanup is None and migration_window and (job is None or job["priority"] != 0):
            preferred = migration_window_candidate(db,now,competing=job is not None and job["name"]!=MIGRATION_WINDOW_JOB)
            if preferred is not None:
                job = preferred
        if job:
            db.execute("""
                UPDATE jobs SET state='RUNNING',attempts=attempts+1,last_started=? WHERE name=?
            """, (now, job["name"]))
    return job


def work_metrics(job, state, progress):
    operation = job["name"].split("/", 1)[0]
    if state not in {"DONE", "CONTINUE"} and not (
            state == "WAIT_RESOURCES" and operation in {"sha256", "inhalt"} and progress.get("cursor",0)>0):
        return {}
    if operation == "inventur":
        return {"inventoried": progress.get("new_metadata_entries", progress.get("indexed", 0))}
    if operation in {"export-temp-aufraeumen","projekt-transportcache"}:
        return {"reclaimed_bytes": progress.get("reclaimed_bytes", 0)}
    if operation not in {"sha256", "inhalt"}:
        return {}
    previous = json.loads(job["progress"])
    field = "confirmed" if operation == "sha256" else "classified"
    baseline = previous.get(field, 0) if previous.get("cursor") else 0
    return {field: progress.get(field, 0) - baseline}


CAPACITY_WAIT_REASON = "20-GiB-Zwischenspeicherbudget erreicht; keine automatische Loeschung"

def capacity_wait_backoff(job, state, progress, delay):
    """Repeated hard-capacity waits are not errors. Keep the queue available.

    Only existing backup jobs with the exact store ceiling reason receive
    longer polling intervals; no admission, proof or authorization changes.
    """
    progress = dict(progress)
    progress.pop("capacity_wait_streak", None)
    if (state != "WAIT_RESOURCES" or job["group_name"] != "backups"
            or job["name"] == "projekt-transportcache"
            or progress.get("reason") != CAPACITY_WAIT_REASON):
        return delay, progress
    prior = json.loads(job["progress"])
    count = 1
    if job["state"] == "WAIT_RESOURCES" and prior.get("reason") == CAPACITY_WAIT_REASON:
        previous = prior.get("capacity_wait_streak", 1)
        if type(previous) is not int or not 1 <= previous <= 4:
            previous = 1
        count = min(4, previous + 1)
    progress["capacity_wait_streak"] = count
    return (300, 900, 1800, 3600)[count-1], progress

def cache_idle_signature(progress):
    """Recognize only a completed inventory or single failed proof with no gain."""
    if not isinstance(progress,dict) or type(progress.get("reclaimed_bytes")) is not int or progress["reclaimed_bytes"]!=0:
        return None
    reason=progress.get("reason");matching=progress.get("matching_layout")
    skipped=progress.get("without_layout");cursor=progress.get("cursor")
    if type(matching) is not int or type(skipped) is not int or skipped<0 or type(cursor) is not str:
        return None
    empty=(reason in {"NO_TRANSPORT_PACKS","NO_MATCHING_TRANSPORT_LAYOUT"}
           and matching==0 and progress.get("proof_attempted") is False and cursor=="")
    single=(reason=="PROTECTED_OR_NOT_READY" and matching==1
            and progress.get("proof_attempted") is True and bool(cursor))
    if not (empty or single):
        return None
    return (reason,matching,skipped,cursor)


def idle_cache_backoff(job,state,progress,delay):
    """Reduce repeated no-gain polls; never defer untried matching packs."""
    if job["name"]!="projekt-transportcache" or job["group_name"]!="backups":
        return delay,progress
    progress=dict(progress);progress.pop("cache_idle_streak",None)
    signature=cache_idle_signature(progress) if state=="DONE" else None
    if signature is None:
        return delay,progress
    prior=json.loads(job["progress"])
    count=1
    if job["state"]=="DONE" and cache_idle_signature(prior)==signature:
        previous=prior.get("cache_idle_streak",0)
        if type(previous) is int and 0<=previous<=3:
            count=min(3,previous+1)
    progress["cache_idle_streak"]=count
    return max(delay,(300,900,1800)[count-1]),progress


def advance_duplicate_dependency(db,job,state,progress,now):
    """Wake only the existing preparation after newly completed durable work."""
    if job["name"]!="dubletten-ausfuehrung" or job["group_name"]!="none" or state!="DONE":
        return
    total=progress.get("completed_files_all_cycles")
    removed=progress.get("removed")
    if type(total) is not int or type(removed) is not int or not 0<removed<=total:
        return
    previous=json.loads(job["progress"]).get("completed_files_all_cycles",0)
    if type(previous) is not int or not 0<=previous<total:
        return
    db.execute("""UPDATE jobs SET due=min(due,?) WHERE name='dubletten-pruefung'
        AND group_name='analyse' AND state IN ('DONE','WAIT_PROOF')""",(now,))


def finish(db, job, state, progress, now):
    if state not in STATES:
        raise ValueError("invalid job outcome")
    failures = job["failures"] + 1 if state == "RETRY" else 0
    delay = {
        "DONE": job["interval"], "CONTINUE": 1, "WAIT_MEDIA": 180,
        "WAIT_APPROVAL": 900, "WAIT_PROOF": 300, "WAIT_RESOURCES": 300,
        "RETRY": min(3600, 30 * 2 ** min(failures, 7)),
    }[state]
    delay, progress = capacity_wait_backoff(job, state, progress, delay)
    delay, progress = idle_cache_backoff(job, state, progress, delay)
    if state=="WAIT_APPROVAL" and job["name"] in {"migration-ausfuehrung","bereinigung-ausfuehrung"}:
        delay = 3600
    if job["name"]=="datenzentrale" and state=="RETRY":
        delay = max(delay, min(21600, 900 * 2 ** min(failures-1, 5)))
    with db:
        db.execute("""
            UPDATE jobs SET state=?,due=?,failures=?,last_finished=?,progress=? WHERE name=?
        """, (state, now + delay, failures, now, json.dumps(progress, ensure_ascii=False),
              job["name"]))
        advance_backup_dependency(db,job,state,progress,now)
        advance_duplicate_dependency(db,job,state,progress,now)
        day = time.strftime("%Y-%m-%d", time.localtime(now))
        db.executemany("""
            INSERT INTO daily_work(day,metric,value) VALUES(?,?,?)
            ON CONFLICT(day,metric) DO UPDATE SET value=daily_work.value+excluded.value
        """, ((day, metric, value) for metric, value in work_metrics(job, state, progress).items()
              if value > 0))


def snapshot(db):
    rows = []
    for row in db.execute("SELECT * FROM jobs ORDER BY priority,name"):
        value = dict(row)
        value["progress"] = json.loads(value["progress"])
        if value["name"] in {"medien-foto-pruefung","medien-audio-pruefung"}:
            # Full private evidence remains in the existing queue DB. Only
            # aggregate progress is displayed in the status reports.
            value["progress"].pop("results",None)
        rows.append(value)
    day = time.strftime("%Y-%m-%d")
    metrics = dict(db.execute("SELECT metric,value FROM daily_work WHERE day=?", (day,)))
    return {"updated": autopilot.stamp(), "jobs": rows, "daily_work": {"day": day, **metrics}}


def report(db, reports=REPORTS):
    value = snapshot(db)
    autopilot.atomic_private(reports / "dauerbetrieb.json",
                             json.dumps(value, ensure_ascii=False, indent=2) + "\n")
    labels = {
        "READY": "Bereit", "RUNNING": "Läuft", "CONTINUE": "Wird fortgesetzt",
        "DONE": "Letzte Etappe fertig", "WAIT_MEDIA": "Wartet auf Medium",
        "WAIT_APPROVAL": "Wartet auf Freigabe", "WAIT_PROOF": "Wartet auf Nachweis", "WAIT_RESOURCES": "Wartet auf Systemressourcen",
        "RETRY": "Erneuter Versuch geplant",
    }
    rows = []
    for row in value["jobs"]:
        when = time.strftime("%d.%m. %H:%M", time.localtime(row["due"]))
        progress = escape(json.dumps(row["progress"], ensure_ascii=False))
        rows.append(f'<tr><th scope="row">{escape(row["name"])}</th>'
                    f'<td>{labels[row["state"]]}</td><td>{when}</td>'
                    f'<td>{row["attempts"]} / {row["interrupted"]}</td>'
                    f'<td class="details">{progress}</td></tr>')
    page = """<!doctype html><html lang="de"><meta charset="utf-8">
<meta http-equiv="refresh" content="30"><meta name="viewport" content="width=device-width">
<title>JoData Dauerbetrieb</title><style>
body{font:16px system-ui,sans-serif;margin:2rem auto;padding:0 1rem;max-width:86rem}
a{color:inherit}table{border-collapse:collapse;width:100%}
th,td{border-bottom:1px solid #a4aeb7;padding:.42rem;text-align:left;vertical-align:top}
.details{overflow-wrap:anywhere;font-size:.84rem}
</style><h1>JoData Dauerbetrieb</h1>
<nav><a href="zentrale.html">Datenzentrale</a> · <a href="Betriebszentrale_2026-11-27.html">Betriebszentrale</a>
 · <a href="katalogsuche.html">Katalogsuche</a> · <a href="dubletten_dauerbetrieb.json">SHA-256-Kandidaten</a>
 · <a href="MIGRATION_ROLLIEREND_2026-11-27.md">Migrationsplan</a> · <a href="backup_bereitschaft.html">Sicherungsnachweise</a></nav>
<p>Lokaler Volltextindex über <code>python3 dauerbetrieb.py search &quot;Suchwort&quot;</code>.</p>
<p>Priorisierte Aufgaben mit gespeichertem Fortschritt. Berichtstand """ + escape(value["updated"]) + """.</p>
<table><thead><tr><th>Aufgabe</th><th>Zustand</th><th>Frühestens</th>
<th>Versuche / Unterbrechungen</th><th>Letztes Ergebnis</th></tr></thead><tbody>"""
    autopilot.atomic_private(reports / "dauerbetrieb.html", page + "".join(rows) + "</tbody></table></html>\n")


def tick(db, dispatch, now=time.time, *, on_claim=None, migration_window=False, recovery_reports=None):
    recover(db, int(now()))
    job = claim(db, int(now()), migration_window=migration_window, recovery_reports=recovery_reports)
    if not job:
        return None
    if on_claim:
        on_claim(db)
    progress = json.loads(job["progress"])
    if job["name"]==MIGRATION_WINDOW_JOB:
        progress.pop("migration_timing",None)
    try:
        state, progress = dispatch(job["name"], progress)
        if state not in STATES:
            raise ValueError("invalid job outcome")
    except (OSError, ValueError, RuntimeError, sqlite3.Error, subprocess.SubprocessError) as error:
        state = "RETRY"
        progress["last_error"] = type(error).__name__
    finish(db, job, state, progress, int(now()))
    return job["name"], state


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("tick", "wake", "status", "search", "approve-copy", "approve-cleanup", "approve-batch", "approve-batch-recovery"))
    parser.add_argument("argument", nargs="?")
    parser.add_argument("--sha256")
    args = parser.parse_args()
    if args.action == "search" and (not args.argument or not 1 <= len(args.argument) <= 160):
        parser.error("Suchbegriff mit 1–160 Zeichen erforderlich")
    if args.action.startswith("approve-") and (not args.argument or not args.sha256):
        parser.error("Ein Manifest und dessen SHA-256 sind erforderlich")
    return guarded_entry(args, parser)


def blocked(reason, action):
    print(json.dumps({"coordination": reason, "advanced": 0}))
    return 0 if reason == "OWNER_LOCK_BUSY" and action in {"tick", "wake"} else 75


def guarded_entry(args, parser):
    reason = maintenance_reason()
    if reason is not None:
        return blocked(reason, args.action)
    # Scope the exception handler to lock acquisition, not producer errors.
    from contextlib import ExitStack
    with ExitStack() as stack:
        try:
            lock = stack.enter_context(owner_lock())
        except BlockingIOError:
            return blocked("OWNER_LOCK_BUSY", args.action)
        except OSError:
            return blocked("MAINTENANCE_LOCK_UNKNOWN", args.action)
        reason = maintenance_reason()
        if reason is not None:
            return blocked(reason, args.action)
        load_runtime()
        return run_locked(args, parser, lock)


def run_locked(args, parser, lock):
    """All CLI paths (including reads) serialized with the maintenance lock."""
    if args.action == "search":
        print(json.dumps(tasks.search(args.argument), ensure_ascii=False))
        return 0
    if args.action == "status":
        print((REPORTS / "dauerbetrieb.json").read_text(), end="")
        return 0
    autopilot.private_reports()
    if args.action.startswith("approve-"):
        manifest = Path(args.argument)
        if args.action == "approve-copy":
            genehmigte_kopie.register(REPORTS, manifest, args.sha256)
            job = "migration-ausfuehrung"
        elif args.action in {"approve-batch","approve-batch-recovery"}:
            register_batch = (dubletten_zyklen.register_recovery if args.action == "approve-batch-recovery" else dubletten_zyklen.register)
            register_batch(REPORTS,manifest,args.sha256)
            job = "dubletten-ausfuehrung"
        else:
            genehmigte_kopie.register(REPORTS, manifest, args.sha256,
                                     validate=genehmigte_nvme_bereinigung.exact_plan,
                                     target_path=genehmigte_nvme_bereinigung.approval_path)
            job = "bereinigung-ausfuehrung"
        with closing(connect()) as db:
            register(db, tasks.SPECS, int(time.time()))
            with db:
                db.execute("UPDATE jobs SET due=? WHERE name=? AND state!='RUNNING'",
                           (int(time.time()), job))
        return 0
    if args.action == "wake":
        if args.argument in database_job_names():
            if workload_guard.reason() is not None or tasks.project_backup_jobs.media_ready() is not None:
                print(json.dumps({"result":"WAIT_RESOURCES","advanced":0}))
                return 0
            with closing(connect()) as db:
                changed=wake_database(db,args.argument,int(time.time()))
            print(json.dumps({"result":"TARGETED_DATABASE_WAKE","advanced":changed}))
            return 0
        if args.argument not in {"inventory", "backups", "nvme", "tools"}:
            parser.error("Unbekannte Aufgabengruppe")
        with closing(connect()) as db:
            register(db, tasks.SPECS, int(time.time()))
            wake(db, args.argument, int(time.time()))
        return 0
    residual = workload_guard.reason()
    if residual is not None:
        reason = residual if residual in (workload_guard.BUSY, workload_guard.UNKNOWN) else workload_guard.UNKNOWN
        print(json.dumps({"coordination": reason}))
        return 0
    with closing(connect()) as db:
        register(db, tasks.SPECS, int(time.time()))
        try:
            migration_window = tasks.analysis_pressure_reason() is None
        except (OSError,ValueError):
            migration_window = False
        slot_started=time.monotonic_ns()
        timing_log={}
        def measured_dispatch(name,progress):
            if name == "export-temp-aufraeumen":
                return tasks.dispatch(name, progress, cache_lock=lock, queue=db)
            state,result=tasks.dispatch(name,progress,cache_lock=lock)
            if name==MIGRATION_WINDOW_JOB and "migration_timing" in result:
                timing_log["migration_timing"]=result["migration_timing"]
            return state,result
        def measured_report(db):
            started=time.monotonic_ns()
            report(db)
            timing_log["claim_report_us"]=(time.monotonic_ns()-started)//1000
        outcome = tick(db, measured_dispatch,on_claim=measured_report,migration_window=migration_window,recovery_reports=REPORTS)
        if outcome or not (REPORTS / "dauerbetrieb.html").exists():
            started=time.monotonic_ns()
            report(db)
            timing_log["final_report_us"]=(time.monotonic_ns()-started)//1000
        timing_log["slot_us"]=(time.monotonic_ns()-slot_started)//1000
    if outcome:
        print(json.dumps({"job": outcome[0], "state": outcome[1],
                          **(timing_log if outcome[0]==MIGRATION_WINDOW_JOB else {})}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
