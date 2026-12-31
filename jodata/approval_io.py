"""Private approval and journal IO. Calling register requires explicit operator authority and the owner lock."""
import os,stat,json,tempfile
from datetime import datetime,timezone
from .reference_checks import no_link_dir
DIR_FLAGS=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC

def register(reports, manifest, pin, *, validate, target_path, max_manifest_bytes=32768):
    with os.fdopen(os.open(manifest, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Manifest muss eine reguläre Datei sein")
        raw = stream.read(max_manifest_bytes + 1)
        if len(raw)>max_manifest_bytes:
            raise ValueError("Manifest zu groß")
    validate(raw, pin)
    envelope=json.dumps({"pin":pin,"manifest":raw.decode("utf-8")},ensure_ascii=False).encode("utf-8")
    if len(envelope)>2*max_manifest_bytes+4464:
        raise ValueError("Freigabeumschlag zu groß")
    target = target_path(reports)
    target.parent.mkdir(mode=0o700, exist_ok=True)
    if not no_link_dir(target.parent):
        raise ValueError("Ungültiges Freigabeverzeichnis")
    temp=None
    try:
        with tempfile.NamedTemporaryFile(
                mode="wb", dir=target.parent, prefix=".freigabe-", delete=False) as stream:
            temp=stream.name
            stream.write(envelope)
            stream.flush()
            os.fsync(stream.fileno())
            os.link(temp, target, follow_symlinks=False)
        directory = os.open(target.parent, DIR_FLAGS)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if temp is not None:os.unlink(temp)

def read_envelope(path, *, max_manifest_bytes=32768):
    if not path.is_file() or path.is_symlink() or not no_link_dir(path.parent):
        return None
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        ifile = os.fstat(stream.fileno())
        if (not stat.S_ISREG(ifile.st_mode) or ifile.st_uid != os.getuid()
                or ifile.st_mode & 0o077 or ifile.st_size > 2*max_manifest_bytes+4464):
            raise ValueError("Lokale Freigabedatei ungeschützt")
        raw=stream.read(2*max_manifest_bytes+4465)
        if len(raw)>2*max_manifest_bytes+4464:
            raise ValueError("Lokale Freigabedatei ungeschützt")
        envelope=json.loads(raw)
    if (not isinstance(envelope, dict) or set(envelope) != {"pin", "manifest"}
            or any(not isinstance(value, str) for value in envelope.values())):
        raise ValueError("Ungültige lokale Freigabedatei")
    manifest=envelope["manifest"].encode("utf-8")
    if len(manifest)>max_manifest_bytes:
        raise ValueError("Manifest zu groß")
    return envelope["pin"], manifest

def read_private(path,max_bytes):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or s.st_mode&0o077:
            raise ValueError("PRIVATE_FILE")
        raw=f.read(max_bytes+1)
    if len(raw)>max_bytes:
        raise ValueError("SIZE_LIMIT")
    return raw

def journal_events(path,pin,index):
    if not os.path.lexists(path):
        return None,None
    raw=read_private(path,8192)
    events=[json.loads(line) for line in raw.splitlines()]
    if not all(isinstance(e,dict) and e.get("manifest_sha256")==pin
               and e.get("index")==index for e in events):
        raise ValueError("JOURNAL_BINDING")
    return raw,events

def audit(stream,event,**fields):
    stream.write(json.dumps({'utc':datetime.now(timezone.utc).isoformat(),'event':event,**fields},
                            ensure_ascii=False)+'\n')
    stream.flush()
    os.fsync(stream.fileno())
