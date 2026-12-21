#!/usr/bin/env python3
"""Bounded, local topic catalog pilot. The SQLite inventory is opened read-only."""

import argparse
from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import resource
import signal
import sqlite3
import subprocess
import sys
import time
import zipfile

PROJECT = Path.home() / "JoData"
if PROJECT.is_dir():
    sys.path.append(str(PROJECT))

import autopilot
import enrich
import jodata

DEFAULT_ROOTS = tuple(autopilot.DEFAULT_ROOTS[:3])
CLASSES = {
    "PDF": jodata.PDF,
    "Bild": jodata.IMAGE,
    "Audio": jodata.AUDIO,
    "Video": jodata.VIDEO,
    "Technik": {".qxf", ".qxw", ".xml", ".json"},
    "Archiv": {".zip"},
}
MAX_FILE_BYTES = 8 * 1024**2
MAX_BATCH_BYTES = 96 * 1024**2
MAX_BATCH_SECONDS = 75
MAX_FILE_SECONDS = 28


def catalog_candidates(db, kind, roots=DEFAULT_ROOTS):
    root_params = ", ".join("?" for _ in roots)
    extensions = sorted(CLASSES[kind])
    suffix_filter = " OR ".join("f.name_fold LIKE ?" for _ in extensions)
    return db.execute(f"""
        SELECT f.path, f.root, s.device, f.size, f.mtime_ns
        FROM files f JOIN scopes s ON s.root=f.root AND s.generation=f.generation
        WHERE f.root IN ({root_params}) AND f.size BETWEEN 1 AND ? AND ({suffix_filter})
        ORDER BY
            CASE WHEN f.name_fold LIKE '%.qxf' OR f.name_fold LIKE '%.qxw' THEN 0
                 WHEN f.size >= 1024 THEN 1 ELSE 2 END,
            f.size, f.path LIMIT 8
        """, (*roots, MAX_FILE_BYTES, *("%" + extension for extension in extensions)))


def _local_media_args(args):
    if args[0] not in {"ffmpeg", "ffprobe"}:
        return args
    # Exclude network and playlist demuxers, including when a suffix is misleading.
    return [args[0], "-protocol_whitelist", "file,pipe", "-format_whitelist",
            "mov,matroska,avi,mp3,flac,wav,ogg", *args[1:]]


def _read_signals(kind, fd, *, include_text=False):
    # Limit memory available to parser code, including ZIP central directory reads.
    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    limit = 1024**3 if soft == resource.RLIM_INFINITY else min(soft, 1024**3)
    resource.setrlimit(resource.RLIMIT_AS, (limit, hard))
    # External decoders open the worker's validated descriptor via procfs.
    source = Path(f"/proc/{os.getpid()}/fd/{fd}")
    media_command, frame_command = jodata.command, jodata.ocr_frame
    jodata.command = lambda args, timeout=9: media_command(_local_media_args(args), timeout)
    jodata.ocr_frame = lambda args: frame_command(_local_media_args(args))

    if kind == "Archiv":
        with os.fdopen(os.dup(fd), "rb") as stream, zipfile.ZipFile(stream) as archive:
            members = archive.infolist()
            sample = "\n".join(member.filename[:256] for member in members[:128])
            method = "ZIP-Zentralverzeichnis, Stichprobe der Eintragsnamen"
            content_read = True
    else:
        sample, method = jodata.content(source, "Text" if kind == "Technik" else kind)
        content_read = bool(sample.strip())
        if kind in {"Audio", "Video"} and not content_read:
            streams = jodata.command(["ffprobe", "-v", "error", "-show_entries",
                                      "stream=codec_type", "-of", "json", str(source)])
            content_read = bool(streams and json.loads(streams).get("streams"))
            if content_read:
                method += " und FFprobe-Streamdaten"
        if kind == "Bild" and not content_read:
            from PIL import Image
            with Image.open(source) as image:
                content_read = image.width > 0 and image.height > 0
                method += " und Bildheader"

    topics = [label for label, pattern in jodata.RULES if re.search(pattern, sample, re.I)]
    result = {"topics": topics, "method": method, "content_read": content_read}
    if include_text:
        result["text"] = sample[:8192].replace("\0", " ")
    return result


def inspect_file(kind, row, timeout=MAX_FILE_SECONDS, *, include_text=False):
    path, root, device, size, mtime_ns = row
    allowed = CLASSES.get(kind, {".txt", ".md", ".csv", ".log", ".ini"} if kind == "Text" else set())
    if Path(path).suffix.lower() not in allowed or not 0 < size <= MAX_FILE_BYTES:
        raise ValueError("Unsupported file")
    fd, before = enrich.open_checked(root, path, device, size, mtime_ns)
    try:
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "OMP_THREAD_LIMIT": "2"}
        with subprocess.Popen(
            [sys.executable, str(Path(__file__).resolve()), "--read-fd", kind, str(fd),
             *(["--index-text"] if include_text else [])],
            pass_fds=(fd,), env=env, start_new_session=True,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        ) as worker:
            try:
                output, _ = worker.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(worker.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                worker.communicate()
                raise TimeoutError("Content analysis timed out") from None
            if worker.returncode:
                raise ValueError("Local parser failed")
        after = os.fstat(fd)
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_size, after.st_mtime_ns, after.st_ctime_ns
        ):
            raise ValueError("File changed")
        return {"kind": kind, "path": path, **json.loads(output)}
    finally:
        os.close(fd)


def create_report(database, classes, per_class):
    items = []
    attempted = Counter()
    unreadable = Counter()
    remaining = MAX_BATCH_BYTES
    deadline = time.monotonic() + MAX_BATCH_SECONDS
    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
        db.execute("PRAGMA query_only=ON")
        db.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
        for kind in classes:
            if time.monotonic() >= deadline:
                break
            accepted = []
            fallback = []
            try:
                candidates = list(catalog_candidates(db, kind))
            except sqlite3.OperationalError:
                if time.monotonic() >= deadline:
                    break
                raise
            for row in candidates:
                timeout = min(MAX_FILE_SECONDS, deadline - time.monotonic())
                if len(accepted) >= per_class or timeout <= 0:
                    break
                if row[3] > remaining:
                    continue
                remaining -= row[3]
                attempted[kind] += 1
                try:
                    item = inspect_file(kind, row, timeout)
                except (OSError, ValueError):
                    unreadable[kind] += 1
                    continue
                if item["content_read"]:
                    accepted.append(item)
                else:
                    fallback.append(item)
            items.extend((accepted + fallback)[:per_class])
    return {
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "attempted_by_kind": dict(attempted),
        "unreadable_by_kind": dict(unreadable),
        "bytes_in_candidates": MAX_BATCH_BYTES - remaining,
        "files": items,
    }


def write_new_report(path, report):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(report, stream, ensure_ascii=False, indent=2)
        stream.write("\n")


def main():
    # Raw text is returned only through the local worker pipe for the private index.
    if len(sys.argv) in (4, 5) and sys.argv[1] == "--read-fd":
        print(json.dumps(_read_signals(sys.argv[2], int(sys.argv[3]),
                                      include_text=sys.argv[4:] == ["--index-text"])))
        return 0
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--database", type=Path, default=autopilot.DATABASE)
    parser.add_argument("--kind", choices=CLASSES, action="append")
    parser.add_argument("--per-class", type=int, choices=(1, 2), default=1)
    options = parser.parse_args()
    try:
        report = create_report(options.database, dict.fromkeys(options.kind or CLASSES), options.per_class)
        write_new_report(options.output, report)
    except (OSError, sqlite3.Error):
        print("Katalog oder Ausgabedatei konnte nicht verarbeitet werden.", file=sys.stderr)
        return 1
    print(json.dumps({
        "attempted_by_kind": report["attempted_by_kind"],
        "unreadable_by_kind": report["unreadable_by_kind"],
        "content_read_by_kind": dict(Counter(item["kind"] for item in report["files"] if item["content_read"])),
        "topics": dict(Counter(topic for item in report["files"] for topic in item["topics"])),
    }))
    return 0


if __name__ == "__main__":
    sys.exit(main())
