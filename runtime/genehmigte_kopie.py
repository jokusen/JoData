"""Execute one explicitly approved JoData file transfer without overwriting data."""

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time

import backup_readiness
import backup_verify
import enrich

MAX_FILE_BYTES = 1024 ** 3
SHA256 = re.compile(r"[0-9a-f]{64}")
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def exact_plan(raw, pin):
    if len(raw) > 32768 or not SHA256.fullmatch(pin) or hashlib.sha256(raw).hexdigest() != pin:
        raise ValueError("Freigabe passt nicht zum Kopiermanifest")
    plan = json.loads(raw)
    fields = {"source_role", "source_uuid", "source", "target_role", "target_uuid",
              "relative_target", "bytes", "sha256"}
    if not isinstance(plan, dict) or set(plan) != fields:
        raise ValueError("Ungültiges Kopiermanifest")
    if any(not isinstance(plan[key], str) for key in fields - {"bytes"}):
        raise ValueError("Ungültiger Feldtyp im Kopiermanifest")
    relative = Path(plan["relative_target"])
    if (relative.is_absolute() or relative.as_posix() != plan["relative_target"]
            or not relative.parts or any(part in (".", "..") or "\x00" in part for part in relative.parts)
            or relative.name.endswith(".jodata-partial")):
        raise ValueError("Ungültiger relativer Zielpfad")
    if (type(plan["bytes"]) is not int or not 0 <= plan["bytes"] <= MAX_FILE_BYTES
            or not SHA256.fullmatch(plan["sha256"]) or plan["source_role"] == plan["target_role"]):
        raise ValueError("Ungültiger Prüfumfang")
    if (plan["source_role"] not in backup_verify.MEDIA
            or plan["target_role"] not in backup_verify.MEDIA):
        raise ValueError("Unbekannte Laufwerksrolle")
    source = Path(plan["source"])
    if not source.is_absolute() or ".." in source.parts or "\x00" in str(source):
        raise ValueError("Ungültiger Quellpfad")
    return plan


def approved_path(reports):
    return reports / "freigaben" / "naechster-kopierauftrag.json"


def register(reports,manifest,pin,*,validate=exact_plan,target_path=approved_path,max_manifest_bytes=32768):
    from jodata_core import approval_io
    return approval_io.register(reports,manifest,pin,validate=validate,target_path=target_path,max_manifest_bytes=max_manifest_bytes)


from jodata_core.approval_io import read_envelope


@contextmanager
def new_tree(mount, parts, device):
    fds = []
    try:
        fds.append(os.open(mount, DIR_FLAGS))
        for part in parts:
            if os.fstat(fds[-1]).st_dev != device:
                raise ValueError("Zielgerätwechsel")
            try:
                os.mkdir(part, mode=0o700, dir_fd=fds[-1])
                os.fsync(fds[-1])
            except FileExistsError:
                pass
            fds.append(os.open(part, DIR_FLAGS, dir_fd=fds[-1]))
        if os.fstat(fds[-1]).st_dev != device:
            raise ValueError("Zielgerätwechsel")
        yield fds[-1]
    finally:
        for fd in reversed(fds):
            os.close(fd)


def verify_at(parent, name, expected_size, digest, device, deadline):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                 dir_fd=parent)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or (before.st_size, before.st_dev) != (expected_size, device):
            return False
        hasher = hashlib.sha256()
        while block := os.read(fd, 1024 * 1024):
            if time.monotonic() >= deadline:
                raise TimeoutError("Rücklesebudget erschöpft")
            hasher.update(block)
        after = os.fstat(fd)
        return ((before.st_dev, before.st_ino, before.st_ctime_ns, before.st_mtime_ns) ==
                (after.st_dev, after.st_ino, after.st_ctime_ns, after.st_mtime_ns)
                and hasher.hexdigest() == digest)
    finally:
        os.close(fd)


def exists_at(parent, name):
    try:
        os.stat(name, dir_fd=parent, follow_symlinks=False)
        return True
    except FileNotFoundError:
        return False


def publish(source_root, source, source_device, mtime, target, target_device, parts,
            size, digest, identity_still_confirmed):
    deadline = time.monotonic() + 70
    final = parts[-1]
    partial = final + ".jodata-partial"
    if not identity_still_confirmed():
        return "WAIT_MEDIA", {}
    with new_tree(target, parts[:-1], target_device) as parent:
        if exists_at(parent, final):
            if verify_at(parent, final, size, digest, target_device, deadline) and identity_still_confirmed():
                return "DONE", {"verified_bytes": size, "existing_verified_destination": True}
            return "WAIT_PROOF", {"reason": "Zieldatei belegt oder abweichend"}
        if not exists_at(parent, partial):
            fd, before = enrich.open_checked(source_root, source, source_device, size, mtime)
            try:
                with os.fdopen(os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                       0o600, dir_fd=parent), "wb") as out:
                    hasher = hashlib.sha256()
                    while block := os.read(fd, 1024 * 1024):
                        if time.monotonic() >= deadline:
                            raise TimeoutError("Kopierbudget erschöpft")
                        hasher.update(block)
                        out.write(block)
                    out.flush()
                    os.fsync(out.fileno())
                after = os.fstat(fd)
            finally:
                os.close(fd)
            if (before.st_ctime_ns, before.st_mtime_ns, before.st_size) != (
                    after.st_ctime_ns, after.st_mtime_ns, after.st_size) or hasher.hexdigest() != digest:
                return "WAIT_PROOF", {"reason": "Quellinhalt weicht vom freigegebenen Hash ab"}
        if not verify_at(parent, partial, size, digest, target_device, deadline):
            return "WAIT_PROOF", {"reason": "Unvollständige oder abweichende Teilkopie. Ziel bleibt unveröffentlicht"}
        if not identity_still_confirmed():
            return "WAIT_MEDIA", {}
        os.link(partial, final, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
        os.fsync(parent)
        os.unlink(partial, dir_fd=parent)
        os.fsync(parent)
    return "DONE", {"verified_bytes": size, "existing_verified_destination": False}


def run(db, reports, mounted, roots_for, progress):
    envelope = read_envelope(approved_path(reports))
    if envelope is None:
        return "WAIT_APPROVAL", {"reason": "Kein exakt freigegebener Kopierauftrag"}
    pin, raw = envelope
    plan = exact_plan(raw, pin)
    if progress.get("manifest_sha256") == pin and "verified_bytes" in progress:
        return "DONE", progress
    source_role, target_role = plan["source_role"], plan["target_role"]
    source_media, target_media = mounted(source_role), mounted(target_role)
    if not source_media or not target_media:
        return "WAIT_MEDIA", {"manifest_sha256": pin}
    if (source_media[1], target_media[1]) != (plan["source_uuid"], plan["target_uuid"]):
        return "WAIT_PROOF", {"reason": "Manifest-UUIDs stimmen nicht"}
    if source_media[2] == target_media[2]:
        return "WAIT_PROOF", {"reason": "Physische Unabhängigkeit fehlt"}
    verified = backup_verify.verify_media({target_role: backup_verify.MEDIA[target_role]})
    gate = backup_readiness.assess_target(target_role, verified)
    if (not gate["new_backup_target_approved"] or target_role not in verified
            or verified[target_role]["read_only"] or gate["approved_write_bytes"] < plan["bytes"]):
        return "WAIT_PROOF", {"reason": "Qualifizierte und freigegebene Zielbytes fehlen",
                              "manifest_sha256": pin}
    source = Path(plan["source"])
    roots = roots_for(db, source_role, source_media[0], source_media[2])
    scope = next((root for root in roots if source != Path(root) and source.is_relative_to(root)), None)
    if scope is None:
        return "WAIT_PROOF", {"reason": "Quelle liegt außerhalb bestätigter Inventurbereiche"}
    device = source_media[2]
    digest, fingerprint = backup_verify.checked_digest(
        str(source), scope, plan["bytes"], time.monotonic() + 30, device,
        max_single_bytes=MAX_FILE_BYTES)
    if digest != plan["sha256"]:
        return "WAIT_PROOF", {"reason": "Quellhash weicht ab", "manifest_sha256": pin}
    parts = ("JoData_Transfers", pin, *Path(plan["relative_target"]).parts)
    state, data = publish(scope, str(source), device, fingerprint["mtime_ns"], target_media[0],
                          target_media[2], parts, plan["bytes"], digest,
                          lambda: mounted(source_role) == source_media and mounted(target_role) == target_media)
    return state, {"manifest_sha256": pin, **data}
