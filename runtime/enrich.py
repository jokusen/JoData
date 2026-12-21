#!/usr/bin/env python3
"""JoData Inhaltsprüfung: lokaler, begrenzter SHA-256- und Text/PDF-Pilot.

Verwendet ausschließlich die von JoData inventarisierten Quellpfade.
Schreibt Ergebnisse nur in die private JoData-SQLite, keine Quelldateiänderungen.
"""
import hashlib
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import time

from jodata import kind, suggestion

MAX_CANDIDATE_BYTES = 8 * 1024 * 1024
MAX_TEXT_BYTES = 2 * 1024 * 1024
TEXT_TYPES = {".txt", ".md", ".csv", ".xml", ".json", ".qxf", ".qxw", ".pdf"}
POLICY = "READ_ONLY_EVIDENCE_NO_DELETE_NO_MOVE_NO_BACKUP_APPROVAL"


class EvidenceStopped(Exception):
    """Zeit- oder Bytebudget ausgeschöpft."""


def setup(db):
    db.execute("""CREATE TABLE IF NOT EXISTS file_evidence (
        path TEXT PRIMARY KEY,
        root TEXT NOT NULL,
        device INTEGER NOT NULL,
        inode INTEGER NOT NULL,
        size INTEGER NOT NULL,
        mtime_ns INTEGER NOT NULL,
        ctime_ns INTEGER NOT NULL,
        hash_sha256 TEXT,
        content_category TEXT,
        content_proof TEXT,
        verified_utc TEXT NOT NULL
    )""")
    db.execute("CREATE INDEX IF NOT EXISTS evidence_hash ON file_evidence(hash_sha256,size)")
    db.commit()


from jodata_core.file_proof import open_checked


def evidence_matches(row, st, need_hash=False, need_content=False):
    if not row:
        return False
    fingerprint = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    if tuple(row[:5]) != fingerprint:
        return False
    if need_hash and not row[5]:
        return False
    if need_content and not row[6]:
        return False
    return True


def read_check(fd, before, *, full_hash, content_type, deadline):
    """Bis 8 MiB lesen, ggf. auch für lokale PDF-Textprobe puffern."""
    hash_value = hashlib.sha256() if full_hash else None
    text_bytes = bytearray()
    max_text = 8192 if content_type == "Text" else MAX_TEXT_BYTES
    size_total = 0
    while True:
        if time.monotonic() >= deadline:
            raise EvidenceStopped("Time budget")
        chunk = os.read(fd, 256 * 1024)
        if not chunk:
            break
        size_total += len(chunk)
        if hash_value:
            hash_value.update(chunk)
        if content_type is not None and len(text_bytes) < max_text:
            text_bytes.extend(chunk[:max_text - len(text_bytes)])
        if size_total > MAX_CANDIDATE_BYTES:
            raise EvidenceStopped("File too large")
    after = os.fstat(fd)
    fields = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    if fields(before) != fields(after) or size_total != before.st_size:
        raise ValueError("File changed while reading")
    return hash_value.hexdigest() if hash_value else None, bytes(text_bytes)


def classify_content(path, data, timeout=4):
    """Nur Kategorie und Beweismethode speichern, keine Originaltextkopie."""
    suffix = Path(path).suffix.lower()
    if suffix == ".pdf":
        try:
            result = subprocess.run(["pdftotext", "-f", "1", "-l", "3", "-", "-"],
                                    input=data, capture_output=True, timeout=timeout,
                                    check=True)
            words = result.stdout[:8192].decode("utf-8", "replace")
            method = "PDF_TEXT_3_PAGES" if words.strip() else "PDF_NO_TEXT"
        except (OSError, subprocess.SubprocessError):
            words, method = "", "PDF_TEXT_UNAVAILABLE"
    else:
        words, method = data[:8192].decode("utf-8", "replace"), "TEXT_FIRST_8192_BYTES"
    category, note = suggestion(kind(Path(path)), Path(path).name, words)
    if method in ("PDF_NO_TEXT", "PDF_TEXT_UNAVAILABLE"):
        return category, method + "_NOT_OCR_VERIFIED"
    return category, method


def outdated(verified_utc):
    if not verified_utc:
        return True
    try:
        date = datetime.fromisoformat(verified_utc)
        return date.tzinfo is None or datetime.now(timezone.utc) - date >= timedelta(days=7)
    except (ValueError, TypeError):
        return True


def candidates(db, max_files, roots=None):
    """Halbe Charge Hash-Kandidaten, halbe Charge Dokumente."""
    # Noch nicht vollendete Inventuren dürfen trotzdem sichere kleinere
    # Vorschauen liefern. Die Quelle ist immer der aktuelle Scope-Zyklus.
    if roots is not None and not roots:
        return []
    root_filter = " AND f.root IN ("+",".join("?" for _ in roots)+")" if roots is not None else ""
    root_args = tuple(roots or ())
    query = """
        SELECT f.path,f.root,s.device,f.size,f.mtime_ns,
               e.device,e.inode,e.size,e.mtime_ns,e.ctime_ns,
               e.hash_sha256,e.content_category,e.verified_utc
        FROM files f JOIN scopes s ON f.root=s.root AND f.generation=s.generation
        LEFT JOIN file_evidence e ON f.path=e.path
        WHERE f.size BETWEEN 1 AND ?""" + root_filter + """
        AND (f.name_fold, f.size) IN (
            SELECT name_fold,size FROM files
            WHERE size BETWEEN 1 AND ?
            GROUP BY name_fold,size HAVING COUNT(*) > 1
        )
        ORDER BY f.size ASC, f.path
        LIMIT 600
    """
    rows = db.execute(query,(MAX_CANDIDATE_BYTES,*root_args,MAX_CANDIDATE_BYTES)).fetchall()
    hash_rows = []
    for r in rows:
        prev = r[5:]
        if (not prev[5] or prev[0] != r[2] or prev[2] != r[3]
                or prev[3] != r[4] or outdated(r[12])):
            hash_rows.append((r,"hash"))
        if len(hash_rows) >= max_files//2:
            break
    text_rows = []
    sql = """SELECT f.path,f.root,s.device,f.size,f.mtime_ns,
             e.device,e.inode,e.size,e.mtime_ns,e.ctime_ns,
             e.hash_sha256,e.content_category,e.verified_utc
             FROM files f JOIN scopes s ON f.root=s.root AND f.generation=s.generation
             LEFT JOIN file_evidence e ON f.path=e.path
             WHERE f.size BETWEEN 1 AND ?""" + root_filter + " AND (" + " OR ".join(
                 "lower(f.path) LIKE ?" for _ in TEXT_TYPES
             ) + ") ORDER BY f.size ASC, f.path LIMIT 2500"
    # SQL filtert nur echte Dateiendungen; Python prüft nochmals den Suffix,
    # damit Punkte in Verzeichnisnamen keine falsche Auswahl auslösen.
    for r in db.execute(sql,(MAX_TEXT_BYTES,*root_args,*('%'+ext for ext in sorted(TEXT_TYPES)))):
        if Path(r[0]).suffix.lower() not in TEXT_TYPES:
            continue
        if (r[11] is not None and r[5] == r[2] and r[7] == r[3]
                and r[8] == r[4] and not outdated(r[12])):
            continue
        text_rows.append((r,"content"))
        if len(text_rows)>=max_files-len(hash_rows):
            break
    selected = {}
    for row,mode in [*hash_rows,*text_rows]:
        selected.setdefault(row[0],(row,set()))[1].add(mode)
    return list(selected.values())[:max_files]


def run(db, max_files=12, max_seconds=12, max_mib=48, *, roots=None):
    if not 1 <= max_files <= 40 or not 1 <= max_seconds <= 40 or not 1 <= max_mib <= 128:
        raise ValueError("Enrichment budget exceeded")
    setup(db)
    deadline = time.monotonic() + max_seconds
    budget = max_mib * 1024 * 1024
    total, hashes, inspected, errors = 0, 0, 0, []
    for row, modes in candidates(db,max_files,roots):
        if time.monotonic() >= deadline:
            break
        path,root,device,size,mtime = row[:5]
        if size > budget:
            continue
        fd = None
        try:
            fd,before = open_checked(root,path,device,size,mtime)
            current = db.execute(
                """SELECT device,inode,size,mtime_ns,ctime_ns,
                   hash_sha256,content_category,content_proof
                   FROM file_evidence WHERE path=?""",(path,)
            ).fetchone()
            valid = evidence_matches(current,before)
            proof_time = row[12]
            want_hash = "hash" in modes and (outdated(proof_time) or
                not evidence_matches(current,before,need_hash=True))
            want_content = "content" in modes and (outdated(proof_time) or
                not evidence_matches(current,before,need_content=True))
            if not want_hash and not want_content:
                continue
            digest,data = read_check(fd,before,full_hash=want_hash,
                                     content_type=("PDF" if Path(path).suffix.lower()==".pdf"
                                                   else "Text") if want_content else None,
                                     deadline=deadline)
            category,method = (classify_content(path,data) if want_content else (None,None))
            after = os.fstat(fd)
            attrs = lambda s: (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
            if attrs(before)!=attrs(after):
                raise ValueError("Changed after classification")
            from datetime import datetime, timezone
            db.execute("""INSERT INTO file_evidence
                (path,root,device,inode,size,mtime_ns,ctime_ns,hash_sha256,
                 content_category,content_proof,verified_utc)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(path) DO UPDATE SET
                 root=excluded.root,device=excluded.device,inode=excluded.inode,
                 size=excluded.size,mtime_ns=excluded.mtime_ns,ctime_ns=excluded.ctime_ns,
                 hash_sha256=excluded.hash_sha256,
                 content_category=excluded.content_category,
                 content_proof=excluded.content_proof,
                 verified_utc=excluded.verified_utc""",
                (path,root,*attrs(before),
                 digest if want_hash else (current[5] if valid else None),
                 category if want_content else (current[6] if valid else None),
                 method if want_content else (current[7] if valid else None),
                 datetime.now(timezone.utc).isoformat()))
            db.commit()
            total += size
            budget -= size
            hashes += int(want_hash)
            inspected += int(want_content)
        except EvidenceStopped:
            break
        except (OSError, ValueError, sqlite3.Error) as exc:
            errors.append({"type":type(exc).__name__})  # no personal paths in stdout
        finally:
            if fd is not None:
                os.close(fd)
    return {"policy":POLICY,"files_hashed":hashes,
            "files_content_categorized":inspected,
            "bytes_read":total,"errors":errors[:8],
            "remaining_budget_bytes":budget}


def summary(db):
    setup(db)
    current_sql = """FROM file_evidence e JOIN files f ON e.path=f.path
          JOIN scopes s ON s.root=f.root AND s.generation=f.generation
          WHERE e.device=s.device AND e.size=f.size AND e.mtime_ns=f.mtime_ns"""
    hashed=db.execute("SELECT COUNT(*) "+current_sql+" AND e.hash_sha256 IS NOT NULL").fetchone()[0]
    categorized=db.execute("SELECT COUNT(*) "+current_sql+" AND e.content_category IS NOT NULL").fetchone()[0]
    parsed=db.execute("SELECT COUNT(*) "+current_sql+
        " AND e.content_proof IN ('TEXT_FIRST_8192_BYTES','PDF_TEXT_3_PAGES')").fetchone()[0]
    groups=db.execute("""SELECT count(*) FROM (
        SELECT e.hash_sha256,e.size FROM file_evidence e
        JOIN files f ON e.path=f.path
        JOIN scopes s ON s.root=f.root AND s.generation=f.generation
        WHERE e.device=s.device AND e.size=f.size AND e.mtime_ns=f.mtime_ns
        AND e.hash_sha256 IS NOT NULL
        GROUP BY e.hash_sha256,e.size HAVING COUNT(*)>1
    )""").fetchone()[0]
    return {"hashed_files_index_fingerprint":hashed,
            "content_classified_files_index_fingerprint":categorized,
            "files_with_actual_text_sample":parsed,
            "historically_sha256_matching_groups_not_backup_proof":groups,
            "deletion_approved":False,"migration_approved":False,
            "warning":"Index-Metadaten ersetzen keine live erneute Quellprüfung. Gleiche Hashwerte erlauben keine Löschung."}
