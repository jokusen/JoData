"""Compare the historical Seagate gaps against catalogues and identified copies."""

import collections
import contextlib
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import sqlite3
import stat
import subprocess
import tempfile
import time

from reconstruct import HASH, SOURCE_ROOT, normalized_path, relative_path


from jodata_core.site_config import local as _site_config
_SITE = _site_config()
_WORKER = _SITE["worker"]

REPORTS = Path(_WORKER["reports"])
JOSTAGE = Path(_WORKER["historical_manifests"])
GAPS = REPORTS / "Seagate_Historische_Luecken_2026-11-27.sqlite3"
RECONSTRUCTED = REPORTS / "Seagate_Originalstruktur_2026-11-27.sqlite3"
INVENTORY = REPORTS / "Inventur_2026-11-27.sqlite3"
HISTORICAL = JOSTAGE / "datei-index.sqlite3"
WD1003 = _SITE["media"]["WD1003"][0]
VOLUMES = {key:tuple(value) for key,value in _WORKER["compare_volumes"].items()}
CONTROL_GROUP = "_Seagate_Kontrolliert_"
LEGACY_DIRECTORY = "_Seagate_Sicherung_20261011-131718"
LEGACY_MANIFESTS = JOSTAGE / "seagate-wd2tb-20261011-131718"
OPTS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
DIR = OPTS | os.O_DIRECTORY
SCHEMA = """
CREATE TABLE gaps (path TEXT PRIMARY KEY, size INTEGER NOT NULL, history_sha256 TEXT, known_incomplete INTEGER NOT NULL);
CREATE TABLE evidence (
    gap TEXT NOT NULL REFERENCES gaps(path), role TEXT NOT NULL, candidate TEXT NOT NULL,
    method TEXT NOT NULL, origin TEXT NOT NULL, size INTEGER NOT NULL, historical_candidate_sha256 TEXT,
    PRIMARY KEY (gap, role, candidate, method, origin)
);
CREATE TABLE live (
    gap TEXT NOT NULL REFERENCES gaps(path), role TEXT NOT NULL, candidate TEXT NOT NULL,
    relation TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT,
    PRIMARY KEY (gap, role, candidate)
);
CREATE TABLE results (gap TEXT PRIMARY KEY REFERENCES gaps(path), state TEXT NOT NULL);
CREATE TABLE summary (metric TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


def readonly(path):
    return contextlib.closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True))


def role_of(location):
    if not isinstance(location, str):
        return None
    for role, (mount, _) in VOLUMES.items():
        if location.startswith(mount + "/"):
            return role
    return None


def add(db, gap, role, candidate, method, origin, size, digest=None):
    db.execute("INSERT OR IGNORE INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?)",
               (gap, role, candidate, method, origin, size, digest))


def indexes(db, gaps, names, counts):
    with readonly(HISTORICAL) as source:
        for size, selected in names.items():
            for path, digest in source.execute(
                "SELECT path,sha256 FROM files WHERE size=? AND volume!='Seagate'", (size,)
            ):
                role = role_of(path)
                if not role:
                    continue
                name = PurePosixPath(path).name.casefold()
                for gap in selected.get(name, ()):
                    relation = "relative_path_suffix" if path.endswith("/" + gap) else "basename_and_size"
                    add(db, gap, role, path, relation, "JoStage_index", size, digest)
    with readonly(INVENTORY) as source:
        for gap, size, *_ in gaps:
            for path, evidence_hash in source.execute("""
                SELECT f.path, e.hash_sha256 FROM files f LEFT JOIN file_evidence e ON e.path=f.path
                WHERE f.name_fold=? AND f.size=? LIMIT 41
            """, (PurePosixPath(gap).name.casefold(), size)):
                role = role_of(path)
                if role:
                    relation = "relative_path_suffix" if path.endswith("/" + gap) else "basename_and_size"
                    add(db, gap, role, path, relation, "JoData_inventory", size, evidence_hash)
    known = {row[0] for row in gaps}
    with readonly(RECONSTRUCTED) as source:
        for gap in known:
            for path, size, digest, target in source.execute(
                "SELECT a.path, a.size, a.sha256, m.target_root FROM attempts a JOIN manifests m ON m.id=a.manifest_id WHERE a.path=?",
                (gap,)
            ):
                role = role_of(target)
                if role:
                    method = "historical_verified" if digest else "historical_incomplete"
                    add(db, gap, role, target + "/" + path, method, "reconstruction", size, digest)
        for path, size, digest, target in source.execute("SELECT path,size,sha256,target_path FROM verified_copies"):
            if size not in names or path in known:
                continue
            role = role_of(target)
            if role:
                for gap in names[size].get(PurePosixPath(path).name.casefold(), ()):
                    add(db, gap, role, target, "basename_and_size", "verified_manifest", size, digest)
    for filename in ("seagate-overlap-sha-audit-20261015.jsonl", "seagate-old-duplicates-deletion-20261015.jsonl"):
        with (JOSTAGE / filename).open("rb") as stream:
            for line in stream:
                try:
                    row = json.loads(line)
                except ValueError:
                    counts["malformed_historical_audit_rows"] += 1
                    continue
                gap = row.get("path")
                if gap in known:
                    counts["historical_audit_rows_for_gap_paths"] += 1
    expected_sizes = {gap: size for gap, size, *_ in gaps}
    legacy_target = VOLUMES["WD20SDRW"][0] + "/" + LEGACY_DIRECTORY
    for part in range(4):
        manifest = LEGACY_MANIFESTS / f"{part}-manifest.jsonl"
        with manifest.open("rb") as stream:
            for line in stream:
                try:
                    row = json.loads(line)
                    gap = relative_path(row["path"], SOURCE_ROOT)
                    size = row["size"]
                except (ValueError, KeyError, TypeError):
                    counts["malformed_legacy_rows"] += 1
                    continue
                if gap in expected_sizes and expected_sizes[gap] == size:
                    counts["legacy_manifest_matches"] += 1
                    checked = part < 3 and all(
                        (LEGACY_MANIFESTS / f"{part}-checksum.{kind}").stat().st_size == 0
                        for kind in ("diff", "err")
                    )
                    origin = "legacy_rsync_checksum_tree" if checked else "legacy_rsync_incomplete_tree"
                    add(db, gap, "WD20SDRW", legacy_target + "/" + gap, "relative_path_suffix",
                        origin, size)


def mount_identity(root, expected):
    command = ["findmnt", "-J", "-o", "TARGET,SOURCE,UUID,OPTIONS"]
    command += ["--target" if root == VOLUMES["NVMe"][0] else "--mountpoint", root]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode:
        return None
    mounts = json.loads(result.stdout).get("filesystems", [])
    if len(mounts) != 1:
        return None
    mount = mounts[0]
    if mount["uuid"] != expected or "ro" not in mount["options"].split(","):
        return None
    return mount["source"]


@contextlib.contextmanager
def beneath(rootfd, relative, mode):
    path = normalized_path(relative)
    if path.startswith("/"):
        raise ValueError("absolute path")
    fds = []
    parent = rootfd
    device = os.fstat(rootfd).st_dev
    try:
        parts = path.split("/")
        for index, part in enumerate(parts):
            parent = os.open(part, mode if index == len(parts) - 1 else DIR, dir_fd=parent)
            fds.append(parent)
            if os.fstat(parent).st_dev != device:
                raise OSError("unexpected device")
        yield parent
    finally:
        for fd in reversed(fds):
            os.close(fd)


def record_live(db, gap, role, path, relation, size):
    db.execute("""
        INSERT INTO live(gap,role,candidate,relation,size) VALUES (?,?,?,?,?)
        ON CONFLICT(gap,role,candidate) DO UPDATE SET relation=excluded.relation
        WHERE live.relation='alternate' AND excluded.relation='exact'
    """, (gap, role, path, relation, size))


def search_tree(db, fd, trie, role, absolute, device, counts):
    for part, child in trie.items():
        if part is None:
            continue
        candidate = absolute + "/" + part
        try:
            if None in child:
                counts["leaf_metadata_checks"] += 1
                info = os.stat(part, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISREG(info.st_mode) and info.st_dev == device:
                    record_live(db, child[None], role, candidate, "exact", info.st_size)
            if any(key is not None for key in child):
                counts["ancestor_metadata_checks"] += 1
                nextfd = os.open(part, DIR, dir_fd=fd)
                try:
                    if os.fstat(nextfd).st_dev == device:
                        search_tree(db, nextfd, child, role, candidate, device, counts)
                finally:
                    os.close(nextfd)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError:
            counts["lookup_errors"] += 1


def exact_on_volume(db, rootfd, role, root, trie, counts):
    if role == "NVMe":
        return
    data_device = os.fstat(rootfd).st_dev
    search_tree(db, rootfd, trie, role, root, data_device, counts)
    bases = [""]
    if role == "WD1003":
        bases.append("_Seagate_Rettung_20261015")
    for base in bases:
        basefd = rootfd
        try:
            if base:
                basefd = os.open(base, DIR, dir_fd=rootfd)
                if os.fstat(basefd).st_dev != data_device:
                    continue
                search_tree(db, basefd, trie, role, root + "/" + base, data_device, counts)
            with os.scandir(basefd) as entries:
                children = sorted(e.name for e in entries if e.is_dir(follow_symlinks=False) and (
                    e.name.startswith(CONTROL_GROUP)
                    or e.name == "Seagate-Originalstruktur"
                    or (role == "WD20SDRW" and e.name == LEGACY_DIRECTORY)
                ))
            for number, name in enumerate(children, 1):
                try:
                    childfd = os.open(name, DIR, dir_fd=basefd)
                    try:
                        if os.fstat(childfd).st_dev == data_device:
                            counts["identified_copy_roots"] += 1
                            prefix = root + "/" + (base + "/" if base else "") + name
                            search_tree(db, childfd, trie, role, prefix, data_device, counts)
                    finally:
                        os.close(childfd)
                except OSError:
                    counts["lookup_errors"] += 1
                if number % 16 == 0:
                    time.sleep(.015)
        finally:
            if basefd != rootfd:
                os.close(basefd)


def inspect_index_paths(db, rootfd, role, root, counts):
    rows = db.execute("""
        SELECT DISTINCT gap,candidate,method FROM evidence WHERE role=?
        AND method IN ('relative_path_suffix','basename_and_size','historical_verified','historical_incomplete')
        ORDER BY gap,candidate,method
    """, (role,))
    for gap, path, method in rows:
        try:
            relative = path.removeprefix(root + "/")
            counts["indexed_live_lookups"] += 1
            with beneath(rootfd, relative, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC) as fd:
                info = os.fstat(fd)
                if stat.S_ISREG(info.st_mode):
                    relation = "alternate" if method == "basename_and_size" else "exact"
                    record_live(db, gap, role, path, relation, info.st_size)
        except (OSError, ValueError):
            counts["indexed_live_unavailable"] += 1


def hash_candidate(db, rootfd, role, root, gap, path, size, counts):
    try:
        with beneath(rootfd, path.removeprefix(root + "/"), os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC) as ref:
            before = os.fstat(ref)
            if not stat.S_ISREG(before.st_mode) or before.st_size != size:
                return 0
            fd = os.open(f"/proc/self/fd/{ref}", os.O_RDONLY | os.O_CLOEXEC)
            try:
                if os.fstat(fd) != before:
                    return 0
                counts["hashed_bytes_budget_used"] += size
                digest = hashlib.sha256()
                remaining = size
                while remaining:
                    data = os.read(fd, min(remaining, 262144))
                    if not data:
                        break
                    digest.update(data)
                    remaining -= len(data)
                after = os.fstat(fd)
                if not remaining and (before.st_size, before.st_mtime_ns, before.st_ctime_ns) == (
                    after.st_size, after.st_mtime_ns, after.st_ctime_ns
                ):
                    db.execute("UPDATE live SET sha256=? WHERE gap=? AND role=? AND candidate=?",
                               (digest.hexdigest(), gap, role, path))
                return size
            finally:
                os.close(fd)
    except (OSError, ValueError):
        counts["sample_read_errors"] += 1
        return size


def sample(db, rootfd, role, root, counts, budget):
    query = """SELECT l.gap,l.candidate,l.size FROM live l JOIN gaps g ON g.path=l.gap
               WHERE l.role=? AND l.size=g.size AND l.size>0 AND l.size<=?
               ORDER BY (l.relation='exact') DESC,l.size,l.gap,l.candidate LIMIT 8"""
    hits = db.execute(query, (role, 8 * 1024**2)).fetchall()
    selected = sorted(hits, key=lambda row: hashlib.sha256(row[0].encode()).digest())[:2]
    for gap, path, size in selected:
        if size <= budget:
            budget -= hash_candidate(db, rootfd, role, root, gap, path, size, counts)
    return budget


def paired_sample(db, budget, counts):
    pair = db.execute("""
        SELECT g.path,g.size,a.role,a.candidate,b.role,b.candidate FROM gaps g
        JOIN live a ON a.gap=g.path AND a.relation='exact' AND a.size=g.size
        JOIN live b ON b.gap=g.path AND b.relation='alternate' AND b.size=g.size AND a.role!=b.role
        WHERE g.size>0 AND 2*g.size<=? ORDER BY g.size,g.path,a.candidate,b.candidate LIMIT 1
    """, (budget,)).fetchone()
    if not pair:
        return
    gap, size, first, first_path, second, second_path = pair
    for role, path in ((first, first_path), (second, second_path)):
        root, uuid = VOLUMES[role]
        identity = mount_identity(root, uuid)
        if not identity:
            return
        rootfd = os.open(root, DIR)
        try:
            hash_candidate(db, rootfd, role, root, gap, path, size, counts)
        finally:
            os.close(rootfd)
        if mount_identity(root, uuid) != identity:
            db.execute("UPDATE live SET sha256=NULL WHERE gap=? AND role=? AND candidate=?", (gap, role, path))
            return
    hashes = db.execute(
        "SELECT sha256 FROM live WHERE gap=? AND candidate IN (?,?) AND sha256 IS NOT NULL",
        (gap, first_path, second_path),
    ).fetchall()
    if len(hashes) == 2:
        counts["paired_samples_matching" if hashes[0] == hashes[1] else "paired_samples_distinct"] += 1


def main():
    private = Path(tempfile.mkdtemp(prefix="jodata-gap-abgleich-", dir="/tmp"))
    path = private / "Abgleich.sqlite3"
    os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
    with contextlib.closing(sqlite3.connect(path)) as db, readonly(GAPS) as source:
        db.execute("PRAGMA foreign_keys=ON")
        db.executescript(SCHEMA)
        gaps = source.execute("SELECT path,size,sha256,existing_tree_node FROM gaps ORDER BY path").fetchall()
        if len(gaps) != 860:
            raise ValueError("unexpected gap count")
        trie = {}
        names = collections.defaultdict(lambda: collections.defaultdict(list))
        for gap, size, digest, _ in gaps:
            if normalized_path(gap) != gap or gap.startswith("/") or (digest and not HASH.fullmatch(digest)):
                raise ValueError("invalid historical gap")
            node = trie
            for part in gap.split("/"):
                node = node.setdefault(part, {})
            node[None] = gap
            names[size][PurePosixPath(gap).name.casefold()].append(gap)
        db.executemany("INSERT INTO gaps VALUES (?,?,?,?)", gaps)
        counts = collections.Counter()
        indexes(db, gaps, names, counts)
        db.commit()
        print(json.dumps({"gap_count": len(gaps), "indexed_candidate_gaps": db.execute(
            "SELECT count(DISTINCT gap) FROM evidence WHERE method!='historical_incomplete'"
        ).fetchone()[0]}, sort_keys=True), flush=True)
        budget = 36 * 1024**2
        for role, (root, uuid) in VOLUMES.items():
            identity = mount_identity(root, uuid)
            if not identity:
                counts["unconfirmed_mount_" + role] += 1
                continue
            rootfd = os.open(root, DIR)
            try:
                exact_on_volume(db, rootfd, role, root, trie, counts)
                inspect_index_paths(db, rootfd, role, root, counts)
                budget = sample(db, rootfd, role, root, counts, budget)
            finally:
                os.close(rootfd)
            if mount_identity(root, uuid) != identity:
                db.execute("DELETE FROM live WHERE role=?", (role,))
                counts["mount_changed_" + role] += 1
            else:
                counts["confirmed_mount_" + role] += 1
        paired_sample(db, budget, counts)
        db.execute("""
            INSERT INTO results
            SELECT g.path, CASE
            WHEN EXISTS (SELECT 1 FROM live l WHERE l.gap=g.path AND l.sha256=g.history_sha256 AND l.size=g.size)
                THEN 'VERIFIED_AGAINST_HISTORICAL_HASH'
            WHEN (SELECT count(DISTINCT l.sha256) FROM live l WHERE l.gap=g.path AND l.size=g.size)>1
                THEN 'DISTINCT_CURRENT_CONTENT_CANDIDATES'
            WHEN EXISTS (SELECT 1 FROM live l WHERE l.gap=g.path AND l.relation='exact' AND l.size=g.size)
                THEN 'EXACT_PATH_SIZE_CANDIDATE'
            WHEN EXISTS (SELECT 1 FROM live l WHERE l.gap=g.path AND l.relation='alternate' AND l.size=g.size)
                THEN 'ALTERNATE_PATH_SIZE_CANDIDATE'
            WHEN EXISTS (SELECT 1 FROM live l WHERE l.gap=g.path AND l.relation='exact' AND l.size!=g.size)
                THEN 'DIFFERENT_SIZE_AT_EXACT_PATH'
            WHEN EXISTS (SELECT 1 FROM evidence e WHERE e.gap=g.path AND e.method!='historical_incomplete')
                THEN 'INDEX_CANDIDATE_NOT_CONFIRMED_LIVE'
            ELSE 'NO_CANDIDATE_IN_CHECKED_SCOPES' END
            FROM gaps g
        """)
        stats = dict(db.execute("SELECT state,count(*) FROM results GROUP BY state"))
        state_bytes = dict(db.execute("SELECT r.state,sum(g.size) FROM results r JOIN gaps g ON g.path=r.gap GROUP BY r.state"))
        live_coverage = db.execute("""
            SELECT role,relation,count(DISTINCT l.gap),count(l.sha256) FROM live l JOIN gaps g ON g.path=l.gap
            WHERE l.size=g.size GROUP BY role,relation ORDER BY role,relation
        """).fetchall()
        counts["different_size_exact_paths"] = db.execute("""
            SELECT count(DISTINCT l.gap) FROM live l JOIN gaps g ON g.path=l.gap
            WHERE l.relation='exact' AND l.size!=g.size
        """).fetchone()[0]
        counts["same_size_multiple_live_candidates"] = db.execute("""
            SELECT count(*) FROM (SELECT l.gap FROM live l JOIN gaps g ON g.path=l.gap
            WHERE l.size=g.size GROUP BY l.gap HAVING count(*)>1)
        """).fetchone()[0]
        report = {"gap_count": len(gaps), "history_sha256_count": sum(bool(g[2]) for g in gaps),
                  "states": stats, "state_bytes": state_bytes, "live_coverage": live_coverage,
                  "metrics": dict(counts)}
        db.executemany("INSERT INTO summary VALUES (?,?)", ((key,json.dumps(value,sort_keys=True)) for key,value in report.items()))
        db.commit()
        if db.execute("PRAGMA quick_check").fetchone() != ("ok",) or db.execute("PRAGMA foreign_key_check").fetchone():
            raise RuntimeError("database integrity check failed")
    print(json.dumps({"database": str(path), **report}, sort_keys=True))


if __name__ == "__main__":
    main()
