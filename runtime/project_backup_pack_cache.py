"""Bounded disposable transport cache lifecycle; never touches originals or CAS.
Caller: the existing JoData owner, with its tick lock held. No standalone CLI.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import time

import project_backup_store as cas
from project_backup_cloud import MAX_MANIFEST as PARENT_LIMIT
from jodata_export import unused
import rclone_jodata_oauth as oauth

MAX_PACK = 36 * 1024**2
MAX_SOURCE = 32 * 1024**2
GRANT = {"schema": "jodata-transport-cache-approval-v1", "enabled": True,
         "scope": "verified_regenerable_transport_packs_only", "max_packs_per_tick": 1,
         "max_archive_bytes": MAX_PACK}
def need(ok):
    if not ok:
        raise ValueError("CACHE_PROOF_REQUIRED")
def identity(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_nlink)
def physical(p):
    p = Path(p)
    need(p.is_absolute() and p.resolve() == p)
    return p
def private_file(p, limit):
    p = physical(p)
    s = p.lstat()
    need(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and not s.st_mode & 0o077
         and s.st_nlink == 1 and 0 < s.st_size <= limit)
    return s
def read_json(p, limit=4*1024**2):
    s = private_file(p, limit)
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        need(identity(os.fstat(f.fileno())) == identity(s))
        raw = f.read(limit+1)
        need(len(raw) == s.st_size and identity(os.fstat(f.fileno())) == identity(s))
    need(identity(p.lstat()) == identity(s))
    def unique(pairs):
        d = {}
        for k,v in pairs:
            need(k not in d)
            d[k] = v
        return d
    return json.loads(raw, object_pairs_hook=unique), hashlib.sha256(raw).hexdigest()
def lock_ok(lock, reports):
    need(lock is not None and not lock.closed)
    s = os.fstat(lock.fileno())
    p = physical(reports/"dauerbetrieb.lock")
    need(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid()
         and os.path.samestat(s, p.lstat()))
    # Existing owner passes the same open description, never a second lock.
    fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
def approved(reports):
    try:
        g,_ = read_json(reports/"transport-cache-approval.json", 2048)
        return (g == GRANT and type(g["enabled"]) is bool
                and type(g["max_packs_per_tick"]) is int and type(g["max_archive_bytes"]) is int)
    except (OSError,ValueError,TypeError,KeyError):
        return False

def verify_local(store, reports, project, pack, deadline):
    need(re.fullmatch(r"[A-Za-z0-9_-]+", project) is not None)
    root = physical(store/"packs"/project)
    pack = physical(pack)
    need(pack.parent == root and re.fullmatch(r"[0-9a-f]{32}\.tar\.gz",pack.name) is not None)
    initial = private_file(pack,MAX_PACK)
    generation = pack.name[:-7]
    parent_root = physical(store/"manifests"/project)
    receipt_root = physical(reports/"projektsicherung"/"cloud-parts"/project)
    # Locate the unique receipt and exact corresponding part using the fixed layout.
    matches = []
    count = 0
    for p in (parent_root/"parts").glob("*/layout-v2/*.json"):
        count += 1
        need(count <= 4096 and time.monotonic() < deadline)
        if p.is_symlink() or p.parent.is_symlink() or p.parent.parent.is_symlink():
            continue
        m,mhash = read_json(p)
        if m.get("generation") == generation:
            matches.append((p,m,mhash))
    need(len(matches)==1)
    mp,m,mhash = matches[0]
    parent = m.get("parent_generation")
    idx = m.get("part_index")
    need(isinstance(parent,str) and re.fullmatch("[0-9a-f]{32}",parent) is not None
         and type(idx) is int and 0 <= idx < 10000 and mp.name == f"{idx}.json"
         and mp.parent.parent.name == parent and m.get("project")==project
         and m.get("schema")=="jodata-project-cas-v1" and m.get("restore_verified") is True
         and m.get("layout_version")==2 and m.get("coverage_scope")=="PART_OF_PROJECT_GENERATION"
         and generation==hashlib.sha256(f"{parent}:layout-v2:{idx}".encode()).hexdigest()[:32])
    rp=receipt_root/parent/"layout-v2"/f"{idx}.json"
    receipt,rhash=read_json(rp)
    need(receipt.get("schema")=="jodata-cloud-receipt-v1"
         and receipt.get("project")==project and receipt.get("generation")==generation
         and all(receipt.get(k) is True for k in ("external_verified","restore_verified","owner_only_checked"))
         and receipt.get("remote_path")==f"JoData-Projektarchive/{project}/{pack.name}"
         and type(receipt.get("archive_bytes")) is int and receipt["archive_bytes"]==initial.st_size)
    # Pin original parent and immutable part manifest; no receipt-only deletion.
    parents=[]
    for p in parent_root.glob("*.json"):
        need(time.monotonic()<deadline)
        if parent in p.name:
            d,h=read_json(p, PARENT_LIMIT)
            if d.get("generation")==parent:
                parents.append((p,d,h))
    need(len(parents)==1 and parents[0][1].get("project")==project
         and parents[0][1].get("restore_verified") is True
         and parents[0][2]==m.get("parent_manifest_sha256"))
    # Only the full producer manifest uses the producer's size ceiling.
    # Part, receipt, pack and uncompressed limits remain unchanged.
    original = parents[0][1]
    need(original.get("schema") == "jodata-project-cas-v1"
         and type(original.get("files")) is list)
    cas._validate_entries(original["files"])
    need(time.monotonic() < deadline)
    files=m.get("files")
    need(type(files) is list and 0 < len(files)<=1024
         and all(type(e.get("size")) is int for e in files)
         and sum(e["size"] for e in files)<=MAX_SOURCE
         and type(receipt.get("files")) is int and receipt.get("files")==len(files))
    cas._validate_entries(files)
    need(cas._digest(pack, expected=cas._identity(initial))==(receipt.get("sha256"),initial.st_size))
    expected={e["sha256"]:e["size"] for e in files}
    need(all(expected[e["sha256"]]==e["size"] for e in files))
    # Check the immutable pack's own manifest and members without extracting.
    with tarfile.open(pack,"r:gz") as archive:
        first=archive.next()
        need(first is not None and first.name=="MANIFEST.json" and first.isfile()
             and 0<first.size<=4*1024**2)
        need(json.loads(archive.extractfile(first).read(first.size+1))==m)
        seen=set()
        for member in archive:
            if member.offset==first.offset and member.name==first.name:
                continue
            need(time.monotonic()<deadline)
            sha=member.name.removeprefix("objects/")
            need(member.isfile() and member.name=="objects/"+sha and sha in expected
                 and sha not in seen and member.size==expected[sha])
            h=hashlib.sha256();size=0
            with archive.extractfile(member) as f:
                while data:=f.read(1024**2):
                    need(time.monotonic()<deadline)
                    size+=len(data);h.update(data)
            need((h.hexdigest(),size)==(sha,expected[sha]))
            seen.add(sha)
        need(seen==set(expected))
    source_identities={}
    for sha,size in expected.items():
        need(time.monotonic()<deadline)
        obj=physical(store/"objects"/sha)
        st=obj.lstat()
        need(cas._digest(obj,expected=cas._identity(st))==(sha,size))
        source_identities[obj]=identity(st)
    need(time.monotonic()<deadline and identity(pack.lstat())==identity(initial))
    return dict(pack=pack, identity=identity(initial), receipt=receipt, receipt_path=rp,
                receipt_hash=rhash, manifest_path=mp, manifest=m, manifest_hash=mhash, parent_path=parents[0][0],
                parent_hash=parents[0][2], source_identities=source_identities, allocated=initial.st_blocks*512)

from jodata_core.site_config import local as _site_config
_SITE = _site_config()
_WORKER = _SITE["worker"]

def remote_probe(receipt, timeout):
    # Read-only metadata; existing configured remote, no credentials exported.
    binary=Path(_WORKER["pack_rclone"])
    path=receipt["remote_path"]; folder,name=path.rsplit("/",1)
    flags=["--config",str(oauth.CONFIG),"--tpslimit","1","--retries","1","--low-level-retries","1",
           "--contimeout","4s","--timeout","8s"]
    env={k:v for k,v in os.environ.items() if not k.startswith("RCLONE_")}
    result=subprocess.run([str(binary),"lsjson",oauth.REMOTE+":"+folder,
        "--max-depth","1","--files-only","--include",name,"--metadata",
        "--drive-metadata-permissions","read","--drive-metadata-owner","read","--hash",*flags],
        stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,
        timeout=timeout)
    need(result.returncode==0 and len(result.stdout)<=65536)
    return json.loads(result.stdout)
def verify_remote(rows,receipt):
    need(type(rows) is list and len(rows)==1 and type(rows[0]) is dict)
    v=rows[0];meta=v.get("Metadata",{});permissions=json.loads(meta.get("permissions","[]"))
    need(v.get("Path")==receipt["remote_path"].rsplit("/",1)[1]
         and v.get("IsDir") is False and v.get("Size")==receipt["archive_bytes"]
         and isinstance(v.get("ID"),str) and bool(v["ID"])
         and v.get("Hashes",{}).get("sha256")==receipt["sha256"]
         and isinstance(meta.get("owner"),str) and bool(meta["owner"])
         and type(permissions) is list and len(permissions)==1
         and permissions[0].get("type")=="user" and permissions[0].get("role")=="owner"
         and permissions[0].get("emailAddress")==meta["owner"])

def check_candidate(store,reports,project,pack,*,probe=remote_probe,seconds=20):
    deadline=time.monotonic()+seconds
    evidence=verify_local(store,reports,project,pack,deadline)
    remaining=deadline-time.monotonic()
    need(remaining>1)
    rows=probe(evidence["receipt"], min(12,remaining))
    verify_remote(rows,evidence["receipt"])
    evidence["remote_id"]=rows[0]["ID"]
    need(time.monotonic()<deadline)
    evidence["deadline"]=deadline
    return evidence

def journal_clear(reports):
    """Hold the cache job on an ambiguous interruption, including a lost done record."""
    try:
        journal = physical(reports/"transport-cache-audit")
        if not journal.exists():
            return True
        st = journal.lstat()
        need(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and not st.st_mode & 0o077)
        pairs = {}
        for count, path in enumerate(journal.iterdir(), 1):
            need(count <= 8192)
            match = re.fullmatch(r"([0-9a-f]{32})[.](intent|done)[.]json", path.name)
            need(match is not None)
            pairs.setdefault(match[1], {})[match[2]] = path
        for pair in pairs.values():
            before, _ = read_json(pair["intent"], 8192)
            after, _ = read_json(pair["done"], 8192)
            need(before.get("schema") == "jodata-pack-cache-audit-v1"
                 and before.get("state") == "INTENT"
                 and type(after.get("removed_unix")) is int
                 and after == dict(before, state="REMOVED", removed_unix=after["removed_unix"]))
        return identity(st) == identity(journal.lstat())
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError):
        return False


def reclaim_one(store,reports,project,lock,*,probe=remote_probe,pack=None):
    """Only existing owner calls this after its resource and media gate."""
    if not approved(reports):
        return 0
    try:
        lock_ok(lock,reports)
        import project_backup_role as role
        active_role = role.require(store) if store == role.STORE else None
        need(journal_clear(reports))
        root=physical(store/"packs"/project)
        if not root.is_dir():
            return 0
        if pack is None:
            paths=sorted(p for p in root.iterdir() if re.fullmatch(r"[0-9a-f]{32}\.tar\.gz",p.name))
            need(len(paths)<=256)
            if not paths:
                return 0
            pick=paths[0]
        else:
            pick=Path(pack)
            need(pick.parent==root and re.fullmatch(r"[0-9a-f]{32}\.tar\.gz",pick.name) is not None)
        e=check_candidate(store,reports,project,pick,probe=probe)
        lock_ok(lock,reports)
        need(approved(reports))
        current,h=read_json(e["receipt_path"])
        manifest,mhash=read_json(e["manifest_path"])
        need(h==e["receipt_hash"] and current==e["receipt"] and manifest==e["manifest"]
             and mhash==e["manifest_hash"]) 
        _,parent_hash=read_json(e["parent_path"], PARENT_LIMIT)
        need(parent_hash==e["parent_hash"])
        need(all(identity(p.lstat())==v for p,v in e["source_identities"].items()))
        need(time.monotonic()<e["deadline"])
        # Intent is durably recorded BEFORE unlink. Incomplete intents are evidence,
        # not authority to delete later; every new attempt needs fresh proofs.
        journal=physical(reports/"transport-cache-audit")
        if not journal.exists():
            journal.mkdir(mode=0o700)
            rfd=os.open(reports,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:os.fsync(rfd)
            finally:os.close(rfd)
        jst=journal.lstat()
        need(stat.S_ISDIR(jst.st_mode) and jst.st_uid==os.getuid() and not jst.st_mode&0o077)
        import uuid
        audit=dict(schema="jodata-pack-cache-audit-v1",project=project,archive=pick.name,
                   archive_sha256=e["receipt"]["sha256"],receipt_sha256=h,remote_id=e["remote_id"],
                   allocated_bytes=e["allocated"],observed_unix=int(time.time()))
        key=uuid.uuid4().hex
        def record(suffix,row):
            cas._write(journal/(key+suffix),cas._json_bytes(row),immutable=True)
            jfd=os.open(journal,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:os.fsync(jfd)
            finally:os.close(jfd)
        need(journal_clear(reports) and approved(reports))
        if store == role.STORE:
            need(role.require(store) == active_role)
        need(unused(pick) and time.monotonic() < e["deadline"])
        intent = dict(audit,state="INTENT")
        record(".intent.json",intent)
        need(approved(reports) and time.monotonic()<e["deadline"])
        if store == role.STORE:
            need(role.require(store) == active_role)
        # Scope is one exact regular, single-link file in an already opened cache directory.
        fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            need(os.path.samestat(os.fstat(fd),root.lstat()))
            need(read_json(e["receipt_path"])[1] == e["receipt_hash"])
            need(read_json(e["manifest_path"]) == (e["manifest"], e["manifest_hash"]))
            need(read_json(e["parent_path"], PARENT_LIMIT)[1] == e["parent_hash"])
            need(unused(pick))
            lock_ok(lock, reports)
            need(read_json(journal/(key+'.intent.json'),8192)[0] == intent)
            need(not os.path.lexists(journal/(key+'.done.json')))
            need(all(identity(physical(p).lstat()) == v for p,v in e["source_identities"].items()))
            need(os.path.samestat(os.fstat(fd),physical(root).lstat()))
            if store == role.STORE:
                need(role.require(store) == active_role)
            need(approved(reports) and time.monotonic() < e["deadline"])
            need(identity(os.stat(pick.name,dir_fd=fd,follow_symlinks=False))==e["identity"]) 
            os.unlink(pick.name,dir_fd=fd)
            os.fsync(fd)
        finally:
            os.close(fd)
        record(".done.json",dict(audit,state="REMOVED",removed_unix=int(time.time())))
        return e["allocated"]
    except (OSError,ValueError,KeyError,TypeError,AttributeError,RuntimeError,EOFError,tarfile.TarError,subprocess.SubprocessError):
        return 0


def layout_candidates(store, project, paths, deadline):
    """Negative prefilter only. No path or eligibility comes from the index."""
    if not paths:
        return []
    parts = physical(store/"manifests"/project/"parts")
    possible = set()
    for count, item in enumerate(parts.glob("*/layout-v2/*.json"), 1):
        need(count <= 4096 and time.monotonic() < deadline)
        parent = item.parent.parent.name
        if not (re.fullmatch("[0-9a-f]{32}", parent)
                and re.fullmatch("0|[1-9][0-9]{0,3}", item.stem)):
            continue
        key = hashlib.sha256(f"{parent}:layout-v2:{item.stem}".encode()).hexdigest()[:32]
        possible.add(key+".tar.gz")
    # Return only existing paths. A matching name is never deletion proof.
    return [p for p in paths if p.name in possible]


def tick(jobs, progress, lock, *, probe=remote_probe):
    # Same scheduler and lock; this job never uploads, and never starts another job.
    if not approved(jobs.REPORTS):
        return "WAIT_APPROVAL",{"reason":"TRANSPORT_CACHE_APPROVAL_REQUIRED"}
    if lock is None:
        return "WAIT_PROOF",{"reason":"EXISTING_OWNER_LOCK_REQUIRED"}
    try:lock_ok(lock,jobs.REPORTS)
    except (OSError,ValueError,TypeError):return "WAIT_PROOF",{"reason":"EXISTING_OWNER_LOCK_REQUIRED"}
    if not journal_clear(jobs.REPORTS):
        return "WAIT_PROOF", {"reason":"TRANSPORT_CACHE_RECONCILIATION_REQUIRED"}
    if jobs.media_ready(cloud_scratch=True) is not None:
        return "WAIT_RESOURCES",{"reason":"TRANSPORT_CACHE_MEDIA_WAIT"}
    if not jobs.own_client_ready():
        return "WAIT_PROOF",{"reason":"OWN_DRIVE_CLIENT_REQUIRED"}
    projects=tuple(sorted(set(jobs.PROJECTS)|{"JoData-Kontrollzustand"}))
    candidates=[]
    skipped = 0
    matching = 0
    deadline = time.monotonic()+2
    for project in projects:
        root=physical(jobs.STORE/"packs"/project)
        if root.is_dir():
            paths=[p for p in root.iterdir() if re.fullmatch(r"[0-9a-f]{32}\.tar\.gz",p.name)]
            need(len(paths)<=256)
            try:
                relevant = layout_candidates(jobs.STORE, project, paths, deadline)
            except (OSError, RuntimeError, ValueError):
                return "WAIT_PROOF", {"reason":"CACHE_LAYOUT_INDEX_UNAVAILABLE"}
            relevant = set(relevant)
            skipped += len(paths)-len(relevant)
            matching += len(relevant)
            if relevant:
                # Preserve cursor positions within mixed projects, but never
                # spend a proof attempt on a known layout miss.
                candidates.extend((project+"/"+p.name,project,p,p in relevant) for p in paths)
    if not candidates and skipped:
        return "DONE", {"cursor":"","reclaimed_bytes":0,"without_layout":skipped,
                        "matching_layout":0,"proof_attempted":False,
                        "reason":"NO_MATCHING_TRANSPORT_LAYOUT"}
    if not candidates:
        return "DONE",{"cursor":"","reclaimed_bytes":0,"without_layout":0,
                       "matching_layout":0,"proof_attempted":False,"reason":"NO_TRANSPORT_PACKS"}
    candidates.sort()
    cursor=progress.get("cursor","")
    if type(cursor) is not str or len(cursor)>256:
        cursor=""
    selected=next((x for x in candidates if x[0]>cursor),None)
    key,project,pack,has_layout=selected or candidates[0]
    result=dict(cursor=key,project=project,reclaimed_bytes=0,without_layout=skipped,
                matching_layout=matching,proof_attempted=has_layout,
                cursor_wrapped=selected is None)
    if not has_layout:
        return "DONE",dict(result,reason="CANDIDATE_WITHOUT_LAYOUT")
    amount=reclaim_one(jobs.STORE,jobs.REPORTS,project,lock,probe=probe,pack=pack)
    if not amount and not journal_clear(jobs.REPORTS):
        return "WAIT_PROOF", {"reason":"TRANSPORT_CACHE_RECONCILIATION_REQUIRED"}
    # A failed proof advances the existing persisted cursor too; no starvation.
    return "CONTINUE" if amount else "DONE",dict(result,reclaimed_bytes=amount,
            reason="VERIFIED_CACHE_REMOVED" if amount else "PROTECTED_OR_NOT_READY")
