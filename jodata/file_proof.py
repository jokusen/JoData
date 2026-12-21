"""Read-only file and media proofs. Local role registry is required."""
import os,stat,time,hashlib,subprocess
from pathlib import Path
from contextlib import contextmanager
from .reference_checks import no_link_dir

def within(child, parent):
    try:
        Path(child).relative_to(Path(parent))
        return True
    except ValueError:
        return False

def inode_fields(info):
    return (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns)

def open_checked(root, path, device, expected_size, expected_mtime):
    """Alle Pfadkomponenten einzeln mit O_NOFOLLOW öffnen.

    Die Inventur selbst ist nur ein Metadatenindex; sie erteilt keine Freigabe
    und darf nicht das Überschreiten von Symlinks/Mounts ermöglichen.
    """
    rp = Path(root)
    if not rp.is_absolute() or ".." in rp.parts:raise ValueError("Invalid root")
    rel = Path(path).relative_to(rp)
    parts = rel.parts
    if not parts or any(p in (".", "..", "") for p in parts):
        raise ValueError("Path outside scope")
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    owned = []
    try:
        # Auch Symlinks in übergeordneten Verzeichnissen sind ausgeschlossen.
        fd = os.open("/", dir_flags)
        owned.append(fd)
        for part in rp.parts[1:]:
            fd = os.open(part, dir_flags, dir_fd=fd)
            owned.append(fd)
        if os.fstat(fd).st_dev != device:
            raise ValueError("Root device changed")
        root_index = len(owned)-1
        for part in parts[:-1]:
            fd = os.open(part, dir_flags, dir_fd=fd)
            owned.append(fd)
            if os.fstat(fd).st_dev != device:
                raise ValueError("Device boundary")
        filefd = os.open(parts[-1], flags, dir_fd=fd)
        owned.append(filefd)
        st = os.fstat(filefd)
        if (not stat.S_ISREG(st.st_mode) or st.st_dev != device
                or st.st_size != expected_size or st.st_mtime_ns != expected_mtime):
            raise ValueError("File changed or device mismatch")
        for directory_fd in owned[root_index:-1]:
            if os.fstat(directory_fd).st_dev != device:
                raise ValueError("Scope device changed")
        return os.dup(filefd), st
    finally:
        for fd in reversed(owned):
            os.close(fd)

def checked_digest(path, media_root, expected_size, deadline, expected_device,
                   *, max_single_bytes, open_checked=open_checked):
    if not Path(path).is_absolute() or ".." in Path(path).parts or not within(path,media_root) or not no_link_dir(media_root):
        raise ValueError("OUTSIDE_ALLOWED_ROOT")
    if time.monotonic()>deadline:
        raise TimeoutError("BUDGET_TIME")
    # stat(... no follow) ist nur ein Preflight, das FD und ctime vor/nach
    # dem Hash wird gesondert geprüft; alle Pfadkomponenten O_NOFOLLOW.
    st=os.lstat(path)
    if (not stat.S_ISREG(st.st_mode) or st.st_dev!=expected_device
            or st.st_size!=expected_size):
        raise ValueError("MISSING_OR_CHANGED")
    fd=None
    try:
        fd,before=open_checked(media_root,path,expected_device,
                                     expected_size,st.st_mtime_ns)
        if (st.st_ino,st.st_ctime_ns)!=(before.st_ino,before.st_ctime_ns):
            raise ValueError("RACE_DETECTED")
        digest=hashlib.sha256()
        done=0
        while True:
            if time.monotonic()>=deadline:
                raise TimeoutError("BUDGET_TIME")
            part=os.read(fd,256*1024)
            if not part:break
            done+=len(part)
            if done>expected_size or done>max_single_bytes:
                raise ValueError("SIZE_EXCEEDED")
            digest.update(part)
        after=os.fstat(fd)
        fingerprint=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        if done!=expected_size or fingerprint(before)!=fingerprint(after):
            raise ValueError("CHANGED_DURING_READ")
        return digest.hexdigest(),{
            "device":after.st_dev,"inode":after.st_ino,
            "size":after.st_size,"mtime_ns":after.st_mtime_ns,
            "ctime_ns":after.st_ctime_ns
        }
    finally:
        if fd is not None:
            os.close(fd)

@contextmanager
def scoped_directory(root, folder, device):
    """Open every component without following symlinks, including on resume."""
    root = Path(root)
    relative = Path(folder).relative_to(root)
    if not root.is_absolute() or ".." in root.parts or ".." in relative.parts:
        raise ValueError("Invalid directory scope")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for index, part in enumerate((*root.parts[1:], *relative.parts), 1):
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            if index >= len(root.parts) - 1 and os.fstat(fd).st_dev != device:
                raise OSError("directory device changed")
        yield fd
    finally:
        os.close(fd)

def verify_media(media,*,read_only_roles,worker_roles):
    """Nicht über einen Namen /dev/sdX entscheiden; genau UUID+Root+StDev."""
    verified = {}
    for role,(mount,expected_uuid,trust) in media.items():
        if worker_roles is not None and role not in worker_roles:
            continue
        root=Path(mount)
        if not no_link_dir(root):
            continue
        try:
            proc=subprocess.run(
                ["findmnt","-n","-M",str(root),"-o","UUID,OPTIONS"],
                capture_output=True,text=True,timeout=4,check=True
            )
            parts=proc.stdout.strip().split(maxsplit=1)
            if len(parts)!=2 or parts[0].upper()!=expected_uuid.upper():
                continue
            opts=parts[1].split(",")
            if role in read_only_roles and "ro" not in opts:
                continue
            device=root.stat().st_dev
            verified[role]={"root":str(root),"uuid":expected_uuid,
                            "device":device,"role":trust,
                            "read_only":"ro" in opts}
        except (OSError, subprocess.SubprocessError):
            continue
    return verified

def baseline(e,mounted,*,media_registry,verify_media):
    roles={e["source_role"]}|set(e["copy_paths"])
    media={r:mounted(r) for r in roles}
    if any(v is None for v in media.values()) or len({v[2] for v in media.values()})!=3:
        raise ValueError("MEDIA_UNCONFIRMED")
    verified=verify_media({r:media_registry[r] for r in roles})
    if set(verified)!=roles or any(verified[r]["device"]!=v[2] or verified[r]["uuid"]!=v[1] for r,v in media.items()):
        raise ValueError("MEDIA_CHANGED")
    if verified[e["source_role"]]["read_only"]:
        raise ValueError("SOURCE_READ_ONLY")
    return media

def fingerprint(info):
    return [info[k] for k in ("device","inode","size","mtime_ns","ctime_ns")]

def verify_entry(e,mounted,deadline,*,baseline,checked_digest,candidate,max_file):
    media=baseline(e,mounted)
    paths={e["source_role"]:e["source"],**e["copy_paths"]}
    fingerprints={}
    for role,path in paths.items():
        root,uuid,dev=media[role]
        digest,info=checked_digest(path,str(root),e["bytes"],deadline,dev,max_single_bytes=max_file)
        if digest!=e["sha256"]:
            raise ValueError("HASH_CHANGED")
        fingerprints[role]=fingerprint(info)
    if baseline(e,mounted)!=media:
        raise ValueError("MEDIA_CHANGED")
    s=Path(e["source"]).lstat()
    if (not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or s.st_nlink!=1
            or list(inode_fields(s))!=fingerprints[e["source_role"]]
            or s.st_blocks*512!=e["allocated_bytes"]):
        raise ValueError("SOURCE_CHANGED")
    return {**candidate(e),"fingerprints":fingerprints}
