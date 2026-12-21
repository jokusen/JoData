"""Build a private SQLite catalog from JoStage Seagate rescue manifests."""

from collections import Counter
import argparse
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import tempfile
import unicodedata


from jodata_core.site_config import local as _site_config
_SITE = _site_config()
_WORKER = _SITE["worker"]

SOURCE_ROOT = _WORKER["reconstruct_source"]
TARGET_PARENTS = set(_WORKER["reconstruct_targets"])
MANIFEST_PATTERN = "seagate-usb-controlled-*.jsonl"
HASH = re.compile(r"[0-9a-fA-F]{64}")
SCHEMA = """
CREATE TABLE manifests (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, target_root TEXT);
CREATE TABLE attempts (
    manifest_id INTEGER NOT NULL REFERENCES manifests(id),
    begin_line INTEGER NOT NULL,
    path TEXT,
    target_partial TEXT,
    size INTEGER,
    verified_line INTEGER,
    sha256 TEXT,
    PRIMARY KEY (manifest_id, begin_line)
);
CREATE TABLE tree (
    path TEXT PRIMARY KEY, parent TEXT, name TEXT NOT NULL, folded TEXT NOT NULL,
    is_directory INTEGER NOT NULL, is_file INTEGER NOT NULL, has_verified_copy INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE summary (metric TEXT PRIMARY KEY, value INTEGER NOT NULL) WITHOUT ROWID;
CREATE VIEW verified_copies AS
    SELECT a.path, a.size, a.sha256, m.name AS manifest, a.begin_line, a.verified_line,
           m.target_root || '/' || a.path AS target_path
    FROM attempts a JOIN manifests m ON m.id = a.manifest_id
    WHERE a.verified_line IS NOT NULL;
CREATE VIEW versions AS
    SELECT path, size, sha256, count(*) AS observations
    FROM verified_copies GROUP BY path, size, sha256;
"""


def normalized_path(raw):
    if not isinstance(raw, str) or not raw or "\x00" in raw:
        raise ValueError("invalid path")
    raw.encode("utf-8")
    parts = [part for part in raw.split("/") if part not in ("", ".")]
    if not parts or ".." in parts:
        raise ValueError("invalid path components")
    return ("/" if raw.startswith("/") else "") + "/".join(parts)


def relative_path(raw, *roots):
    path = normalized_path(raw)
    if not path.startswith("/"):
        return path
    for root in roots:
        if path.startswith(root + "/"):
            return path[len(root) + 1:]
    raise ValueError("path outside expected root")


def byte_size(value):
    if type(value) is not int or not 0 <= value <= 2**63 - 1:
        raise ValueError("invalid size")
    return value


def read_rows(db, manifest_id, stream, counts):
    pending = None
    root = None
    for line_number, line in enumerate(stream, 1):
        try:
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError("invalid event")
        except (ValueError, UnicodeError):
            counts["malformed_rows"] += 1
            pending = None
            if line_number == 1:
                break
            continue
        event = row.get("event")
        if line_number == 1:
            try:
                candidate = normalized_path(row.get("target"))
                parent, _, name = candidate.rpartition("/")
                if event != "START" or parent not in TARGET_PARENTS or not name.startswith("_Seagate_Kontrolliert_"):
                    raise ValueError("invalid target")
                root = candidate
            except (ValueError, UnicodeError):
                break
            db.execute("UPDATE manifests SET target_root = ? WHERE id = ?", (root, manifest_id))
            continue
        if event == "BEGIN":
            pending = None
            try:
                source = relative_path(row.get("source"), SOURCE_ROOT)
                partial = relative_path(row.get("target"), root)
                size = byte_size(row.get("size"))
                if partial != source + ".partial":
                    raise ValueError("partial target does not match source")
                pending = (line_number, source, size)
            except (ValueError, UnicodeError):
                counts["invalid_begins"] += 1
                source = partial = size = None
            db.execute("INSERT INTO attempts VALUES (?, ?, ?, ?, ?, NULL, NULL)",
                       (manifest_id, line_number, source, partial, size))
        elif event == "VERIFIED":
            try:
                path = relative_path(row.get("path"), root, SOURCE_ROOT)
                size = byte_size(row.get("bytes"))
                digest = row.get("sha256")
                if not isinstance(digest, str) or not HASH.fullmatch(digest):
                    raise ValueError("invalid SHA-256")
                if pending is None or (path, size) != pending[1:]:
                    counts["unmatched_verified_rows"] += 1
                else:
                    db.execute("UPDATE attempts SET verified_line = ?, sha256 = ? WHERE manifest_id = ? AND begin_line = ?",
                               (line_number, digest.lower(), manifest_id, pending[0]))
            except (ValueError, UnicodeError):
                counts["invalid_verified_rows"] += 1
            pending = None
        elif event in ("START", "STOP", "DONE"):
            pending = None
    counts["valid_manifests" if root else "invalid_manifest_starts"] += 1


def tree_rows(db):
    seen_directories = set()
    yield ("", None, "", "", 1, 0, 0)
    files = db.execute("SELECT path, max(verified_line IS NOT NULL) FROM attempts WHERE path IS NOT NULL GROUP BY path")
    for path, verified in files:
        parent, _, name = path.rpartition("/")
        yield (path, parent, name, unicodedata.normalize("NFC", path).casefold(), 0, 1, verified)
        while parent and parent not in seen_directories:
            seen_directories.add(parent)
            path = parent
            parent, _, name = path.rpartition("/")
            yield (path, parent, name, unicodedata.normalize("NFC", path).casefold(), 1, 0, 0)


def reconstruct(manifest_dir, *, temp_dir="/tmp"):
    private = Path(tempfile.mkdtemp(prefix="jodata-seagate-", dir=temp_dir))
    database = private / "sollbaum.sqlite3"
    os.close(os.open(database, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
    counts = Counter(dict.fromkeys((
        "manifests_found", "valid_manifests", "invalid_manifest_starts", "malformed_rows",
        "symlink_or_special_manifests", "unreadable_or_changed_manifests", "invalid_begins",
        "unmatched_verified_rows", "invalid_verified_rows",
    ), 0))
    db = sqlite3.connect(database)
    try:
        db.execute("PRAGMA foreign_keys=ON")
        db.executescript(SCHEMA)
        db.execute("BEGIN")
        for manifest in sorted(Path(manifest_dir).glob(MANIFEST_PATTERN)):
            counts["manifests_found"] += 1
            meta = manifest.lstat()
            if not stat.S_ISREG(meta.st_mode):
                counts["symlink_or_special_manifests"] += 1
                continue
            db.execute("SAVEPOINT single_manifest")
            sample = Counter()
            try:
                fd = os.open(manifest, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
                with os.fdopen(fd, "rb") as stream:
                    if os.fstat(stream.fileno()) != meta:
                        raise OSError("manifest changed before read")
                    manifest_id = db.execute("INSERT INTO manifests(name) VALUES (?)", (manifest.name,)).lastrowid
                    read_rows(db, manifest_id, stream, sample)
                    after = os.fstat(stream.fileno())
                    if (after.st_size, after.st_mtime_ns, after.st_ctime_ns) != (meta.st_size, meta.st_mtime_ns, meta.st_ctime_ns):
                        raise OSError("manifest changed during read")
                counts.update(sample)
            except OSError:
                db.execute("ROLLBACK TO single_manifest")
                counts["unreadable_or_changed_manifests"] += 1
            finally:
                db.execute("RELEASE single_manifest")
        db.execute("CREATE INDEX attempts_path ON attempts(path) WHERE path IS NOT NULL")
        db.executemany("""
            INSERT INTO tree VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(path) DO UPDATE SET is_directory = max(is_directory, excluded.is_directory),
                is_file = max(is_file, excluded.is_file),
                has_verified_copy = max(has_verified_copy, excluded.has_verified_copy)
        """, tree_rows(db))
        db.execute("CREATE INDEX tree_parent ON tree(parent, name)")
        db.execute("CREATE INDEX tree_folded ON tree(folded)")
        for label, sql in {
            "begin_rows": "SELECT count(*) FROM attempts",
            "incomplete_begins": "SELECT count(*) FROM attempts WHERE verified_line IS NULL",
            "verified_observations": "SELECT count(*) FROM verified_copies",
            "verified_observation_bytes": "SELECT coalesce(sum(size), 0) FROM verified_copies",
            "verified_unique_paths": "SELECT count(*) FROM tree WHERE has_verified_copy",
            "known_paths_without_verified_copy": "SELECT count(*) FROM tree WHERE is_file AND NOT has_verified_copy",
            "directories": "SELECT count(*) FROM tree WHERE is_directory AND path != ''",
            "verified_path_versions": "SELECT count(*) FROM versions",
            "verified_path_version_bytes": "SELECT coalesce(sum(size), 0) FROM versions",
            "version_conflicts": "SELECT count(*) FROM (SELECT path FROM versions GROUP BY path HAVING count(*) > 1)",
            "path_spelling_collision_groups": "SELECT count(*) FROM (SELECT folded FROM tree GROUP BY folded HAVING count(*) > 1)",
            "file_directory_conflicts": "SELECT count(*) FROM tree WHERE is_file AND is_directory",
        }.items():
            counts[label] = db.execute(sql).fetchone()[0]
        db.executemany("INSERT INTO summary VALUES (?, ?)", sorted(counts.items()))
        if db.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
            raise RuntimeError("SQLite integrity check failed")
        db.commit()
    except BaseException:
        db.close()
        database.unlink()
        private.rmdir()
        raise
    else:
        db.close()
    return database, dict(counts)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifests", type=Path, default=Path(_WORKER["historical_manifests"]))
    args = parser.parse_args()
    if not args.manifests.is_dir():
        parser.error("Manifestverzeichnis fehlt.")
    database, counts = reconstruct(args.manifests)
    print(json.dumps({"database": str(database), **counts}, sort_keys=True))


if __name__ == "__main__":
    main()
