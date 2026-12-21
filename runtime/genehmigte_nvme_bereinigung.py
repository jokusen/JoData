"""Removes one explicitly authorized NVMe duplicate within the established retention plan."""

from contextlib import closing
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import time

import autopilot
import backup_verify
import genehmigte_kopie
import media_catalog
import nvme_retire_verified_batch_20261127 as previous

LIMIT = 384 * 1024 ** 2
SMART = Path("/var/lib/smartmontools")
from jodata_core.site_config import local as _site_config
HEALTH_FILES = dict(_site_config()["worker"]["health_files"])


def cached_health(name):
    try:
        with (SMART / name).open("rb") as file:
            file.seek(max(0, file.seek(0, os.SEEK_END) - 4096))
            rows = file.read().decode().splitlines()
        if not rows:
            return {"state": "KEIN_PASSIVER_SMART_BELEG"}
        stamp, *fields = rows[-1].rstrip(";").split(";")
        recorded = datetime.fromisoformat(stamp).astimezone()
        age = (datetime.now().astimezone() - recorded).total_seconds()
        fields = [field.strip() for field in fields]
        if name.endswith(".ata.csv"):
            attrs = dict(zip(fields[::3], fields[2::3]))
            keys = ("5", "197", "198", "199")
            spare_ok = True
        else:
            attrs = dict(zip(fields[::2], fields[1::2]))
            keys = ("critical-warning", "media-errors")
            spare_ok = int(attrs.get("available-spare", "-1")) >= int(attrs.get("available-spare-threshold", "101"))
        observed = {key: attrs[key] for key in keys if key in attrs}
        if len(observed) != len(keys):
            state = "BELEG_UNVOLLSTAENDIG"
        elif not 0 <= age <= 3700:
            state = "BELEG_AELTER_ALS_EINE_STUNDE"
        elif spare_ok and all(value == "0" for value in observed.values()):
            state = "AKTUELLE_INDIKATOREN_UNAUFFAELLIG"
        else:
            state = "WARNINDIKATOR"
        return {"state": state, "recorded": recorded.isoformat(), "indicators": observed}
    except (OSError, ValueError):
        return {"state": "KEIN_PASSIVER_SMART_BELEG"}


def fresh_health():
    return all(cached_health(name)["state"] == "AKTUELLE_INDIKATOREN_UNAUFFAELLIG"
               for name in HEALTH_FILES.values())


def unreferenced(path):
    home = Path.home()
    roots = [p for p in (home/"JoStage", home/"JoTasks", home/"JoHome", home/".config/vlc",
                         home/".local/share/vlc", home/".config/QLC+", home/".mixxx") if p.is_dir()]
    if not roots:
        return False
    patterns = {str(path).casefold(), path.name.casefold()}
    result = subprocess.run(
        ["rg", "--no-filename", "-i", "-q", "-F", "-f", "-", "--max-filesize", "2M",
         "-g", "*.m3u", "-g", "*.m3u8", "-g", "*.xspf", "-g", "*.pls", "-g", "*.qxw",
         "-g", "*.qxf", "-g", "*.toml", "-g", "*.yaml", "-g", "*.yml", "-g", "!storage-management/**",
         "-g", "!node_modules/**", "-g", "!.git/**", "--", *map(str, roots)],
        input="\n".join(sorted(patterns)) + "\n", text=True, capture_output=True, timeout=20)
    if result.returncode != 1 or result.stderr:
        return False
    music_db = (home / ".mixxx/mixxxdb.sqlite").as_uri() + "?mode=ro"
    with closing(sqlite3.connect(music_db, uri=True, timeout=4)) as db:
        for location, in db.execute("SELECT location FROM track_locations"):
            if isinstance(location, str) and {location.casefold(), Path(location).name.casefold()} & patterns:
                return False
    return True


def exact_plan(raw, pin):
    if len(raw) > 32768 or not genehmigte_kopie.SHA256.fullmatch(pin) or hashlib.sha256(raw).hexdigest() != pin:
        raise ValueError("Freigabe passt nicht zum Bereinigungsmanifest")
    plan = json.loads(raw)
    fields = {"source", "copy_paths", "bytes", "sha256", "source_fingerprint"}
    if not isinstance(plan, dict) or set(plan) != fields:
        raise ValueError("Ungültiges Bereinigungsmanifest")
    if (type(plan["bytes"]) is not int or not 0 < plan["bytes"] <= LIMIT
            or not isinstance(plan["sha256"], str) or not genehmigte_kopie.SHA256.fullmatch(plan["sha256"])
            or not isinstance(plan["copy_paths"], dict) or set(plan["copy_paths"]) != set(previous.KEEPERS)
            or not isinstance(plan["source_fingerprint"], list) or len(plan["source_fingerprint"]) != 5
            or not all(type(value) is int for value in plan["source_fingerprint"])):
        raise ValueError("Umfang oder Sicherungsrollen weichen ab")
    locations = {**plan["copy_paths"], "NVMe_OS": plan["source"]}
    for role, value in locations.items():
        if not isinstance(value, str) or any(c in value for c in "\0\r\n"):
            raise ValueError("Ungültiger Pfad")
        path = Path(value)
        root = previous.ROOT if role == "NVMe_OS" else Path(backup_verify.MEDIA[role][0])
        if path == root or not path.is_relative_to(root) or ".." in path.parts:
            raise ValueError("Pfad liegt außerhalb des registrierten Bereichs")
    return plan


def approval_path(reports):
    return reports / "freigaben" / "naechste-nvme-bereinigung.json"


def run(reports, reserve):
    current_state, current = reserve()
    if current_state == "WAIT_MEDIA":
        return current_state, current
    if not current["missing_bytes"]:
        return "DONE", {"reason": "Keine Bereinigung zur Einhaltung der aktuellen Warnschwelle erforderlich", **current}
    envelope = genehmigte_kopie.read_envelope(approval_path(reports))
    if envelope is None:
        return "WAIT_APPROVAL", {"reason": "Kein offener, exakt freigegebener Löschauftrag", **current}
    pin, raw = envelope
    plan = exact_plan(raw, pin)
    source = Path(plan["source"])
    receipt = approval_path(reports).parent / (pin + ".jsonl")
    if receipt.exists() or receipt.is_symlink():
        if receipt.is_symlink() or not receipt.is_file() or receipt.stat().st_size > 4096:
            return "WAIT_PROOF", {"reason": "Ausführungsnachweis unklar"}
        with receipt.open() as stream:
            records = [json.loads(line) for line in stream]
        if records and records[-1].get("event") == "REMOVED":
            return "DONE", {"manifest_sha256": pin, **current, **records[-1]}
        return "WAIT_PROOF", {"reason": "Unterbrochene Änderung anhand des Journals prüfen",
                              "manifest_sha256": pin}
    if any(media_catalog.mounted_identity(role) is None for role in previous.KEEPERS):
        return "WAIT_MEDIA", {"manifest_sha256": pin}
    baseline = previous.assert_identity()
    if not fresh_health():
        return "WAIT_PROOF", {"reason": "Aktuelle passive Gesundheitsnachweise fehlen", **current}
    if not unreferenced(source):
        return "WAIT_PROOF", {"reason": "Programmabhängigkeiten ungeklärt", **current}
    deadline = time.monotonic() + 65
    paths = {**plan["copy_paths"], "NVMe_OS": str(source)}
    for role, candidate in paths.items():
        medium = baseline[role]
        got, _ = backup_verify.checked_digest(candidate, medium["root"], plan["bytes"], deadline,
                                               medium["device"], max_single_bytes=LIMIT)
        if got != plan["sha256"]:
            return "WAIT_PROOF", {"reason": "Vollständiger SHA-256-Abgleich weicht ab", **current}
    if previous.assert_identity() != baseline or not fresh_health():
        return "WAIT_PROOF", {"reason": "Datenträgerzustand änderte sich", **current}
    with autopilot.scoped_directory(previous.ROOT, source.parent, baseline["NVMe_OS"]["device"]) as parent:
        use = subprocess.run(["/usr/bin/fuser", "-s", str(source)], capture_output=True, timeout=4)
        info = os.stat(source.name, dir_fd=parent, follow_symlinks=False)
        if (use.returncode != 1 or use.stderr or not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid() or info.st_nlink != 1
                or previous.inode_fields(info) != tuple(plan["source_fingerprint"])
                or previous.inode_fields(source.lstat()) != previous.inode_fields(info)):
            return "WAIT_PROOF", {"reason": "Datei geändert, geöffnet oder mehrfach verlinkt", **current}
        if info.st_blocks * 512 > LIMIT:
            return "WAIT_PROOF", {"reason": "Allokation überschreitet die Auftragsgrenze", **current}
        before = previous.free_bytes()
        if before >= previous.GOAL:
            return "DONE", {"available_bytes": before, "reason": "Reserve inzwischen erreicht"}
        fd = os.open(receipt, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            previous.audit(stream, "INTENT", manifest_sha256=pin, available_bytes=before)
            with autopilot.scoped_directory(reports, receipt.parent, receipt.parent.stat().st_dev) as audit_parent:
                os.fsync(audit_parent)
            os.unlink(source.name, dir_fd=parent)
            os.fsync(parent)
            after = previous.free_bytes()
            result = {"available_bytes": after, "actual_delta_available_bytes": after - before}
            previous.audit(stream, "REMOVED", **result)
    return "DONE", {"manifest_sha256": pin, **result}
