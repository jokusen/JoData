"""Read local policy values, never infer authority from a missing configuration.

The configuration is private, not a deployment approval. The caller must still
verify media identity, independent copies, references and the exact grant.
"""
import json
from functools import lru_cache
import os
from pathlib import Path
import re
import stat

from .reference_checks import no_link_dir

MAX_CONFIG = 65536
KEYS = {"schema", "default_roots", "organize_tool", "forbidden_scan_roots",
        "volume_targets", "media", "source_roots", "audit_roots",
        "nvme_serial", "legacy"}


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("SITE_DUPLICATE_KEY")
        result[key] = value
    return result


def absolute(value):
    return (isinstance(value, str) and value.startswith("/") and
            str(Path(value)) == value and ".." not in Path(value).parts
            and not any(ord(ch) < 32 for ch in value))


def paths(values, *, allow_root=False):
    return (isinstance(values, list) and bool(values)
            and all(absolute(v) and (allow_root or v != "/") for v in values)
            and len(set(values)) == len(values))


def validate(config):
    if (not isinstance(config, dict) or set(config) != KEYS
            or config["schema"] != "jodata-site-v1"):
        raise ValueError("SITE_SCHEMA")
    for key in ("default_roots", "forbidden_scan_roots", "audit_roots"):
        if not paths(config[key], allow_root=(key == "forbidden_scan_roots")):
            raise ValueError("SITE_PATHS")
    if "/" not in config["forbidden_scan_roots"] or not absolute(config["organize_tool"]):
        raise ValueError("SITE_SCAN_POLICY")
    volumes, media, sources = (config[k] for k in ("volume_targets", "media", "source_roots"))
    if (not isinstance(volumes, dict) or not volumes or
            not all(isinstance(k, str) and k and absolute(v) for k,v in volumes.items())):
        raise ValueError("SITE_VOLUME")
    if (not isinstance(media, dict) or not media or
            not all(isinstance(k, str) and k and isinstance(v, list) and len(v)==3
                    and absolute(v[0]) and all(isinstance(x,str) and x for x in v[1:])
                    for k,v in media.items())):
        raise ValueError("SITE_MEDIA")
    if (not isinstance(sources, dict) or not sources or not set(sources)<=set(media)
            or not all(paths(v) and all(Path(p).is_relative_to(Path(media[k][0]))
                                       for p in v) for k,v in sources.items())):
        raise ValueError("SITE_SOURCE")
    if not isinstance(config["nvme_serial"],str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}",config["nvme_serial"]):
        raise ValueError("SITE_SERIAL")
    legacy = config["legacy"]
    if (not isinstance(legacy, dict) or set(legacy)!={"project","root","host","uid","pin"}
            or not absolute(legacy["project"]) or not absolute(legacy["root"])
            or not isinstance(legacy["host"], str) or not legacy["host"]
            or type(legacy["uid"]) is not int or legacy["uid"]<=0
            or not isinstance(legacy["pin"],str) or not re.fullmatch(r"[a-f0-9]{64}",legacy["pin"])):
        raise ValueError("SITE_LEGACY")
    return config


def load(path):
    path = Path(path)
    if not path.is_absolute() or not no_link_dir(path.parent):
        raise ValueError("SITE_DIRECTORY")
    parent = path.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid!=os.getuid() or parent.st_mode&0o022:
        raise ValueError("SITE_DIRECTORY")
    fd = os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as stream:
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid()
                or stat.S_IMODE(before.st_mode)!=0o600 or before.st_nlink!=1
                or not 1<=before.st_size<=MAX_CONFIG):
            raise ValueError("SITE_PRIVATE_FILE")
        raw = stream.read(MAX_CONFIG+1)
        after = os.fstat(stream.fileno())
        current = path.lstat()
        def identity(s):
            return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_mode,s.st_uid,s.st_nlink)
        if len(raw)!=before.st_size or identity(before)!=identity(after) or identity(before)!=identity(current):
            raise ValueError("SITE_CHANGED")
    return validate(json.loads(raw,object_pairs_hook=unique))


@lru_cache(maxsize=1)
def local():
    return load(Path(__file__).resolve().parent.parent/"berichte"/"site-config.local.json")
