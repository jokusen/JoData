"""Private append-only file snapshots; no network, scheduler or original writes.

Regular-file contents and their exact relative path set are verified. Symlinks,
special files, foreign mounts and requested exclusions are explicit omissions.
This is a same-disk staging store, never independent backup evidence.
"""

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import tempfile
import time
import uuid


def _safe_relative(value):
    if not isinstance(value, str) or not value or "\\" in value or ":" in value:
        raise ValueError("unsafe relative path")
    path = PurePosixPath(value)
    if path.is_absolute() or any(p in ("", ".", "..") for p in value.split("/")):
        raise ValueError("unsafe relative path")
    return Path(*path.parts)


def _physical(path):
    path = Path(os.path.abspath(path))
    if path.resolve() != path or path.is_symlink():
        raise ValueError("symlink path rejected")
    return path


def _private_dir(path):
    path = _physical(path)
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not path.is_dir():
        raise ValueError("directory required")
    os.chmod(path, 0o700)
    return path


def _json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()


def _write(path, data, *, immutable=False):
    _private_dir(path.parent)
    if path.is_symlink():
        raise ValueError("symlink destination")
    temporary = path.parent / (".tmp-" + uuid.uuid4().hex)
    try:
        fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if immutable:
            os.link(temporary, path)  # Atomic no-overwrite publication.
        else:
            os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink()  # Only this invocation's uncommitted temp file.


def _identity(info):
    # Windows path-stat and fd-stat can report different legacy ctime values.
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns if os.name == "posix" else 0]


def _scan(source, exclusions):
    def failed(error):
        raise error

    expected_device = source.stat().st_dev
    rows, skipped = [], []
    root_identity = _identity(source.stat())[:2]
    for current, dirs, names in os.walk(source, followlinks=False, onerror=failed):
        for name in sorted(dirs + names):
            path = Path(current) / name
            relative = path.relative_to(source).as_posix()
            _safe_relative(relative)
            info = path.lstat()
            omitted = next((e for e in exclusions if
                           ("/" not in e and name == e) or
                           relative == e or relative.startswith(e + "/")), None)
            if omitted:
                reason = "excluded"
            elif stat.S_ISLNK(info.st_mode):
                reason = "symlink"
            elif info.st_dev != expected_device:
                reason = "foreign_mount"
            elif stat.S_ISREG(info.st_mode):
                rows.append({"path": relative, "identity": _identity(info), "size": info.st_size})
                continue
            elif stat.S_ISDIR(info.st_mode):
                continue
            else:
                reason = "special_file"
            skipped.append({"path": relative, "reason": reason})
            if name in dirs:
                dirs.remove(name)
    rows.sort(key=lambda r: r["path"])
    skipped.sort(key=lambda r: r["path"])
    return {"root_identity": root_identity, "entries": rows, "omissions": skipped}


def _digest(path, *, expected=None, copy_to=None):
    path = _physical(path)
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or (expected and _identity(before) != expected):
        raise ValueError("source changed or not regular")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    digest, size = hashlib.sha256(), 0
    with os.fdopen(fd, "rb") as stream:
        if _identity(os.fstat(stream.fileno())) != _identity(before):
            raise ValueError("opened source identity changed")
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
            size += len(chunk)
            if size > before.st_size:
                raise ValueError("source grew past admitted size")
            if copy_to:
                copy_to.write(chunk)
        if size != before.st_size or _identity(os.fstat(stream.fileno())) != _identity(before):
            raise ValueError("source changed while reading")
    if _identity(path.lstat()) != _identity(before):
        raise ValueError("source changed after reading")
    return digest.hexdigest(), size


def _capture(source, store, entry):
    objects = _physical(store / "objects")
    original = source / _safe_relative(entry["path"])
    sha, size = _digest(original, expected=entry["identity"])
    if size != entry["size"]:
        raise ValueError("capture size changed")
    destination = _physical(objects / sha)
    if destination.exists():
        if _digest(destination) != (sha, size):
            raise ValueError("existing object is corrupt")
        return {"path": entry["path"], "size": size, "sha256": sha}, False
    temporary = objects / (".tmp-" + uuid.uuid4().hex)
    try:
        fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as output:
            if _digest(original, expected=entry["identity"], copy_to=output) != (sha, size):
                raise ValueError("source changed between capture reads")
            output.flush()
            os.fsync(output.fileno())
        destination = objects / sha
        try:
            os.link(temporary, destination)
            new = True
        except FileExistsError:
            if _digest(destination) != (sha, size):
                raise ValueError("existing object is corrupt")
            new = False
        return {"path": entry["path"], "size": size, "sha256": sha}, new
    finally:
        if temporary.exists():
            temporary.unlink()


def _validate_entries(entries):
    seen = set()
    for entry in entries:
        relative = _safe_relative(entry["path"])
        if relative in seen or not re.fullmatch("[0-9a-f]{64}", entry["sha256"]):
            raise ValueError("duplicate path or invalid digest")
        if type(entry["size"]) is not int or entry["size"] < 0:
            raise ValueError("invalid size")
        seen.add(relative)


def _restore_file(store, root, entry):
    destination = root / _safe_relative(entry["path"])
    source = _physical(store / "objects" / entry["sha256"])
    before = source.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_size != entry['size']:
        raise ValueError('restore source size or type mismatch')
    _private_dir(destination.parent)
    fd = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as output:
        observed = _digest(source, expected=_identity(before), copy_to=output)
        output.flush()
        os.fsync(output.fileno())
    expected = entry["sha256"], entry["size"]
    if observed != expected or _digest(destination) != expected:
        raise ValueError("restore checksum or size mismatch")


def _restore_set(root, entries):
    observed = _scan(root, ())
    if observed["omissions"] or {r["path"] for r in observed["entries"]} != {r["path"] for r in entries}:
        raise ValueError("restored file set mismatch")


def _summary(state):
    omissions = state["scan"]["omissions"]
    return {"phase": state["phase"], "generation": state["runid"],
            "captured": len(state["files"]), "files": len(state["scan"]["entries"]),
            "bytes": sum(e["size"] for e in state["files"]),
            "new_objects": state["new_objects"], "restore_verified": state.get("restored", 0),
            "coverage": "PARTIAL" if omissions else "REGULAR_FILES_COMPLETE",
            "excluded_entries": sum(e["reason"] == "excluded" for e in omissions),
            "skipped_symlinks": sum(e["reason"] == "symlink" for e in omissions),
            "other_omissions": sum(e["reason"] not in ("excluded", "symlink") for e in omissions),
            "local_only": True}


def restore_verify(store, manifest):
    """Restore all regular files into a fresh private directory and reread SHA256."""
    store = _physical(store)
    manifest = _physical(manifest)
    data = json.loads(manifest.read_text(encoding="utf-8"))
    entries = data["files"]
    _validate_entries(entries)
    with tempfile.TemporaryDirectory(prefix="verify-", dir=_private_dir(store / "staging")) as temporary:
        root = _private_dir(Path(temporary))
        for entry in entries:
            _restore_file(store, root, entry)
        _restore_set(root, entries)
    return {"files": len(entries), "bytes": sum(e["size"] for e in entries), "verified": True}


def list_manifests(store, project):
    if not re.fullmatch(r"[A-Za-z0-9_-]+", project):
        raise ValueError("unsafe project name")
    folder = _physical(Path(store) / "manifests" / project)
    return [_physical(p) for p in sorted(folder.glob("*.json"))] if folder.exists() else []


def run_slice(source, store, project, progress, *, max_files=64,
              max_bytes=64 * 1024 ** 2, seconds=20, exclusions=(), store_generation=None):
    """Perform one resumable bounded capture/restore step. Caller owns scheduling.

    WAIT_RESOURCES includes required_bytes when a single file exceeds max_bytes.
    RETRY resets only this project's checkpoint; immutable objects stay untouched.
    Deadline is checked between files, so one file read can exceed seconds.
    """
    source, store = _physical(source), _physical(store)
    if store == source or store.is_relative_to(source) or source.is_relative_to(store):
        raise ValueError("source and store must be disjoint")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", project):
        raise ValueError("unsafe project name")
    if max_files < 1 or max_bytes < 1 or seconds <= 0:
        raise ValueError("positive budgets required")
    exclusions = tuple(sorted(set(e.rstrip("/") for e in exclusions)))
    for exclusion in exclusions:
        _safe_relative(exclusion)
    _private_dir(store)
    _private_dir(store / "objects")
    staging = _private_dir(store / "staging")
    checkpoint = staging / (project + ".json")
    config = {"source": str(source), "project": project, "exclusions": list(exclusions)}
    if store_generation is not None:
        config['store_generation'] = store_generation
    def save_checkpoint(value):
        raw = _json_bytes(value)
        if len(raw) > 32*1024**2:
            raise ValueError('HDD checkpoint metadata budget exceeded' if store_generation is not None
                             else 'checkpoint metadata budget exceeded')
        _write(checkpoint, raw)
    state, published = None, False
    deadline = time.monotonic() + seconds
    try:
        if checkpoint.exists():
            state = json.loads(_physical(checkpoint).read_text(encoding="utf-8"))
        if not state or state.get("phase") == "done" or state.get("config") != config:
            state = {"config": config, "runid": uuid.uuid4().hex, "phase": "capture",
                     "scan": _scan(source, exclusions), "files": [], "new_objects": 0, "restored": 0}
            save_checkpoint(state)
        used, count = 0, 0
        while state["phase"] == "capture" and len(state["files"]) < len(state["scan"]["entries"]):
            entry = state["scan"]["entries"][len(state["files"])]
            if entry["size"] > max_bytes:
                save_checkpoint(state)
                return "WAIT_RESOURCES", {**_summary(state), "required_bytes": entry["size"]}
            if count and (count >= max_files or used + entry["size"] > max_bytes or time.monotonic() >= deadline):
                save_checkpoint(state)
                return "CONTINUE", _summary(state)
            captured, new = _capture(source, store, entry)
            state["files"].append(captured)
            state["new_objects"] += int(new)
            count, used = count + 1, used + entry["size"]
        if state["phase"] == "capture":
            if _scan(source, exclusions) != state["scan"]:
                raise ValueError("source changed before restore")
            state["phase"] = "restore"
            state["restore_dir"] = str(_private_dir(staging / ("restore-" + project + "-" + state["runid"])))
            save_checkpoint(state)
        root = _physical(Path(state["restore_dir"]))
        if root.parent != staging or root.name != "restore-" + project + "-" + state["runid"]:
            raise ValueError("invalid restore checkpoint")
        _validate_entries(state["files"])
        while state["restored"] < len(state["files"]):
            entry = state["files"][state["restored"]]
            if entry["size"] > max_bytes:
                save_checkpoint(state)
                return "WAIT_RESOURCES", {**_summary(state), "required_bytes": entry["size"]}
            if count and (count >= max_files or used + entry["size"] > max_bytes or time.monotonic() >= deadline):
                save_checkpoint(state)
                return "CONTINUE", _summary(state)
            destination = root / _safe_relative(entry["path"])
            if destination.exists():  # Recover after restore completed but checkpoint did not.
                if _digest(destination) != (entry["sha256"], entry["size"]):
                    raise ValueError("interrupted restore is corrupt")
            else:
                _restore_file(store, root, entry)
            state["restored"] += 1
            count, used = count + 1, used + entry["size"]
        _restore_set(root, state["files"])
        if _scan(source, exclusions) != state["scan"]:
            raise ValueError("source changed before publication")
        data = {"schema": "jodata-project-cas-v1", "project": project, "source": str(source),
                "created_unix": time.time(), "generation": state["runid"], "files": state["files"],
                "omissions": state["scan"]["omissions"], "exclusions": list(exclusions),
                "restore_verified": True, "local_only": True}
        manifests = list_manifests(store, project)
        # The cloud adapter selects the latest manifest. Reverting to an older
        # file set needs a fresh current manifest, but reuses the same objects.
        matching = None
        if manifests:
            latest = manifests[-1]
            previous = json.loads(latest.read_text(encoding="utf-8"))
            generation = previous.get("generation")
            if (isinstance(generation, str) and re.fullmatch('[0-9a-f]{32}', generation)
                    and latest.name.endswith('-' + generation + '.json')
                    and previous.get('restore_verified') is True
                    and previous.get('local_only') is True
                    and all(previous.get(k) == data[k] for k in
                            ('schema', 'project', 'source', 'files', 'omissions', 'exclusions'))):
                _validate_entries(previous['files'])
                matching = latest
        manifest = matching or store / "manifests" / project / (f"{time.time_ns()}-{state['runid']}.json")
        shutil.rmtree(root)  # Only the exact private temporary restore created above.
        if matching is None:
            _write(manifest, _json_bytes(data), immutable=True)
        published = True
        state["phase"] = "done"
        save_checkpoint(state)
        return "DONE", {**_summary(state), "manifest": manifest.relative_to(store).as_posix(),
                        "generation": json.loads(manifest.read_text(encoding="utf-8"))["generation"],
                        "unchanged": matching is not None, "restore_verified": len(state["files"])}
    except (OSError, ValueError, KeyError, TypeError) as error:
        save_checkpoint(None)
        return "RETRY", {"phase": "rescan", "error": type(error).__name__,
                         "reason": str(error), "local_only": True, "manifest_published": published}
