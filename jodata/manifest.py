"""Pure exact manifest validation; policy supplied by trusted local configuration."""
import hashlib,json,re
from pathlib import Path
SHA256=re.compile(r"[0-9a-f]{64}")

def source_root(role,path,sources):
    return next((p for p in sources.get(role, ()) if path != p and path.is_relative_to(p)), None)

def safe_path(value, root):
    return (isinstance(value,str) and not any(c in value for c in "\0\r\n")
            and Path(value).is_absolute() and str(Path(value))==value and ".." not in Path(value).parts
            and Path(value) != root and Path(value).is_relative_to(root))

def candidate(entry,*,sources,keepers,media,max_file):
    if not isinstance(entry,dict) or not {"source_role","source","bytes","allocated_bytes","sha256","copy_paths"}<=set(entry) or not isinstance(entry.get("source_role"),str) or not isinstance(entry.get("source"),str) or not isinstance(entry.get("sha256"),str):
        raise ValueError("ENTRY_TYPE")
    role=entry["source_role"]
    path=Path(entry["source"])
    root=source_root(role,path,sources)
    if root is None or not safe_path(entry["source"],root):
        raise ValueError("SOURCE_SCOPE")
    if (type(entry["bytes"]) is not int or not 0 < entry["bytes"] <= max_file
            or type(entry["allocated_bytes"]) is not int or not 0 < entry["allocated_bytes"] <= max_file
            or not SHA256.fullmatch(entry["sha256"])):
        raise ValueError("SIZE_OR_HASH")
    copies=entry["copy_paths"]
    if (not isinstance(copies,dict) or len(copies)!=2 or role in copies
            or not set(copies)<=keepers):
        raise ValueError("KEEPER_ROLES")
    for k,v in copies.items():
        if not safe_path(v,Path(media[k][0])):
            raise ValueError("KEEPER_SCOPE")
    return {k:entry[k] for k in ("source_role","source","bytes","allocated_bytes","sha256","copy_paths")}

def check_set(entries,*,max_count,max_bytes):
    if not 0 < len(entries) <= max_count or sum(e["allocated_bytes"] for e in entries)>max_bytes:
        raise ValueError("BATCH_LIMIT")
    sources={e["source"] for e in entries}
    if len(sources)!=len(entries) or sources & {p for e in entries for p in e["copy_paths"].values()}:
        raise ValueError("OVERLAPPING_SOURCE_KEEPER")

def exact_plan(raw,pin,*,candidate,max_manifest,max_count,max_bytes):
    if not isinstance(raw,bytes) or not isinstance(pin,str) or len(raw)>max_manifest or not SHA256.fullmatch(pin) or hashlib.sha256(raw).hexdigest()!=pin:
        raise ValueError("MANIFEST_PIN")
    def unique(pairs):
        result={}
        for k,v in pairs:
            if k in result:raise ValueError("DUPLICATE_JSON_KEY")
            result[k]=v
        return result
    m=json.loads(raw,object_pairs_hook=unique)
    if not isinstance(m,dict) or set(m)!={"schema","entries"} or m["schema"]!="jodata-duplicate-batch-v1":
        raise ValueError("SCHEMA")
    if not isinstance(m["entries"],list):
        raise ValueError("ENTRIES")
    for e in m["entries"]:
        if not isinstance(e,dict):raise ValueError("ENTRY_TYPE")
        c=candidate(e)
        if set(e)!=set(c)|{"fingerprints"} or not isinstance(e["fingerprints"],dict) or set(e["fingerprints"])!=({e["source_role"]}|set(e["copy_paths"])):
            raise ValueError("FINGERPRINT_SCOPE")
        for fp in e["fingerprints"].values():
            if not isinstance(fp,list) or len(fp)!=5 or any(type(v) is not int for v in fp):
                raise ValueError("FINGERPRINT")
        if len({fp[0] for fp in e["fingerprints"].values()})!=3:
            raise ValueError("DEVICE_ALIAS")
    check_set(m["entries"],max_count=max_count,max_bytes=max_bytes)
    return m
