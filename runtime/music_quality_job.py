"""Cooperative JoData music review; private evidence, never deletion authority."""
from contextlib import closing
import json, os, sqlite3, stat, subprocess, time
from pathlib import Path

DB_NAME = "musik-quality.local.sqlite"
ROLES = ("NVMe_OS", "Toshiba_SATA", "WD1003")
MAX_BYTES = 64 * 1024**2

def init(db):
    db.execute("""CREATE TABLE IF NOT EXISTS live_evidence(
        path TEXT PRIMARY KEY, status TEXT NOT NULL, attempts INTEGER NOT NULL,
        size INTEGER NOT NULL, mtime_ns INTEGER NOT NULL, device INTEGER NOT NULL,
        proof TEXT, reason TEXT)""")
    db.commit()

def select_row(db, device, suffixes, protected, mount):
    marks = ",".join("?" for _ in suffixes)
    rows = db.execute(f"""SELECT q.path,f.root,f.size,f.mtime_ns,s.device
        FROM queue q JOIN inventory.files f ON q.path=f.path
        JOIN inventory.scopes s ON f.root=s.root AND f.generation=s.generation
        LEFT JOIN live_evidence r ON r.path=q.path
        WHERE f.category='Musik' AND s.device=? AND f.size BETWEEN 1 AND ?
        AND q.extension IN ({marks}) AND
        (r.path IS NULL OR r.size!=f.size OR r.mtime_ns!=f.mtime_ns OR r.device!=s.device
         OR (r.status='RETRY' AND r.attempts<3))
        ORDER BY CASE WHEN r.size=f.size AND r.mtime_ns=f.mtime_ns AND r.device=s.device THEN r.attempts ELSE 0 END,
                 q.priority,q.path""",(device,MAX_BYTES,*suffixes))
    for row in rows:
        path,root,*_ = row
        if path not in protected and Path(root).is_relative_to(mount) and Path(path).is_relative_to(root):
            return row
    return None

def store(db,row,proof=None,reason=None):
    path,root,size,mtime,device=row
    status="TECHNICAL_PREFIX_ONLY" if proof is not None else "RETRY"
    with db:
        db.execute("""INSERT INTO live_evidence VALUES(?,?,1,?,?,?,?,?)
        ON CONFLICT(path) DO UPDATE SET status=excluded.status,
        attempts=CASE WHEN size=excluded.size AND mtime_ns=excluded.mtime_ns AND device=excluded.device
                      THEN attempts+1 ELSE 1 END,
        size=excluded.size,mtime_ns=excluded.mtime_ns,device=excluded.device,
        proof=excluded.proof,reason=excluded.reason""",
        (path,status,size,mtime,device,json.dumps(proof) if proof is not None else None,reason))

def summary(db):
    counts=dict(db.execute("SELECT status,count(*) FROM live_evidence GROUP BY status"))
    return {"total":db.execute("SELECT count(*) FROM queue").fetchone()[0],
            "technical_evidence":counts.get("TECHNICAL_PREFIX_ONLY",0),
            "retry":counts.get("RETRY",0),
            "retry_exhausted":db.execute("SELECT count(*) FROM live_evidence WHERE status='RETRY' AND attempts>=3").fetchone()[0],
            "quality_proven":False,"recording_identity_proven":False,"authorizes_deletion":False,"data_action":"NONE"}

def step(progress, *, reports, catalog_path, mounted, host_health, load_reason, workload_reason, lock):
    import media_review as media
    import duplicate_review_cycle7 as health
    import genehmigte_dublettencharge as batch
    import dubletten_zyklen as cycles
    def waiting(reason,state="WAIT_RESOURCES"):
        return state,{**progress,"reason":reason,"quality_proven":False,"authorizes_deletion":False}
    if not health.held_lock(lock,reports):return waiting("OWNER_LOCK_REQUIRED")
    def ready():return workload_reason() or load_reason() or health.io_reason()
    why=ready()
    if why:return waiting(why)
    p=reports/DB_NAME
    if not p.exists():return waiting("PRIVATE_CATALOG_MISSING","WAIT_PROOF")
    st=p.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode & 0o077:
        return waiting("PRIVATE_CATALOG_UNSAFE","WAIT_PROOF")
    cycle,protected,_,_=cycles.context(reports);protected=set(protected)
    manifest=cycle/cycles.MANIFEST
    if manifest.exists():
        import hashlib
        raw=batch.read_private(manifest)
        protected.update(e["source"] for e in batch.exact_plan(raw,hashlib.sha256(raw).hexdigest())["entries"])
    end=time.monotonic()+35
    with closing(sqlite3.connect(p,timeout=2)) as db, closing(sqlite3.connect(catalog_path.as_uri()+"?mode=ro",uri=True,timeout=2)) as catalog:
        catalog.execute("PRAGMA query_only=ON")
        db.execute("ATTACH DATABASE ? AS inventory",(catalog_path.as_uri()+"?mode=ro",))
        init(db)
        start=int(progress.get("next_role",0))%len(ROLES)
        for offset in range(len(ROLES)):
            i=(start+offset)%len(ROLES);role=ROLES[i]
            why=ready()
            if why:return "WAIT_RESOURCES",{**summary(db),"reason":why,"next_role":i}
            if time.monotonic()>end-8:break
            medium=mounted(role)
            if medium is None or not health.health_ok({role},host_health):continue
            row=select_row(db,medium[2],tuple(media.FORMATS),protected,medium[0])
            if row is None:continue
            path,root,size,mtime,device=row
            if time.monotonic()>end-8:break
            if mounted(role)!=medium:return "WAIT_MEDIA",{**summary(db),"reason":"MEDIA_CHANGED","next_role":i}
            try:
                meta,fp=media.audio_read({"role":role,"path":path,"bytes":size},catalog,mounted,end)
                why=ready()
                if why:return "WAIT_RESOURCES",{**summary(db),"reason":why,"next_role":i}
                if mounted(role)!=medium:return "WAIT_MEDIA",{**summary(db),"reason":"MEDIA_CHANGED","next_role":i}
                identity=meta.get("identity",[])
                if len(identity)!=5 or (identity[0],identity[2],identity[3])!=(device,size,mtime):
                    return "WAIT_PROOF",{**summary(db),"reason":"CATALOG_IDENTITY_CHANGED","next_role":i}
                proof={**meta,"prefix_words":list(fp),"prefix_seconds":45,"recording_identity_proven":False}
                store(db,row,proof)
            except (OSError,ValueError,TimeoutError,subprocess.SubprocessError) as exc:
                why=ready()
                if why:return "WAIT_RESOURCES",{**summary(db),"reason":why,"next_role":i}
                if mounted(role)!=medium:return "WAIT_MEDIA",{**summary(db),"reason":"MEDIA_CHANGED","next_role":i}
                store(db,row,reason=type(exc).__name__)
            return "CONTINUE",{**summary(db),"next_role":(i+1)%len(ROLES)}
        return "WAIT_MEDIA",{**summary(db),"reason":"NO_ELIGIBLE_CURRENT_FILE_OR_SLICE_END","next_role":(start+1)%len(ROLES)}
