"""Small, consistent, private migration-evidence export; no restore into production."""
import hashlib
import json
import re
import sqlite3
from datetime import datetime, timezone
import migration_hash as m

SCHEMA="jodata-migration-receipts-v1"
TABLES=("migration_block_evidence","migration_previous_evidence")
COLUMNS=("path","binding","blocks","manifest_sha256","checkpoint_sha256","checked_utc")
MAX_BYTES=8*1024**2
MAX_ROWS=2048

def need(ok,reason):
    if not ok:raise ValueError(reason)

def row_check(row):
    need(type(row) is list and len(row)==6,"RECEIPT_ROW")
    path,binding,blocks,manifest,checkpoint,checked=row
    need(all(type(v) is str for v in (path,binding,blocks,checkpoint,checked))
         and 0<len(path)<=8192 and 0<len(binding)<=16384 and 0<len(checked)<=128,"RECEIPT_FIELDS")
    need(manifest is None or type(manifest) is str,"RECEIPT_MANIFEST")
    bound=json.loads(binding)
    hashes,complete=m.validated_checkpoint((binding,blocks,manifest,checkpoint),bound)
    need(path==bound["path"],"RECEIPT_PATH")
    return len(hashes),min(bound["identity"][2],len(hashes)*m.BLOCK),complete is not None

def verify(raw):
    need(type(raw) is bytes and 0<len(raw)<=MAX_BYTES,"EXPORT_SIZE")
    doc=json.loads(raw)
    need(type(doc) is dict and set(doc)=={"schema","captured_utc","source_commit","tables","authority"}
         and doc["schema"]==SCHEMA and doc["authority"]=="HISTORICAL_ONLY_NO_RESTORE_AUTHORITY","EXPORT_SCHEMA")
    need(type(doc["source_commit"]) is str and re.fullmatch("[0-9a-f]{40}",doc["source_commit"]) is not None,"SOURCE_COMMIT")
    need(type(doc["captured_utc"]) is str and datetime.fromisoformat(doc["captured_utc"]).tzinfo is not None,"EXPORT_TIME")
    need(type(doc["tables"]) is dict and set(doc["tables"])==set(TABLES),"EXPORT_TABLES")
    stats={}
    for table in TABLES:
        rows=doc["tables"][table]
        need(type(rows) is list and len(rows)<=MAX_ROWS,"EXPORT_ROWS")
        seen=set();blocks=covered=complete=0
        for row in rows:
            n,size,done=row_check(row)
            need(row[0] not in seen,"DUPLICATE_PATH")
            seen.add(row[0]);blocks+=n;covered+=size;complete+=done
        stats[table]={"rows":len(rows),"blocks":blocks,"covered_bytes":covered,"complete":complete}
    need(raw==m.canonical(doc).encode(),"NONCANONICAL_EXPORT")
    return doc,stats

def capture(db,source_commit):
    """Caller owns the read-only connection; one snapshot across both tables."""
    need(not db.in_transaction,"ALREADY_IN_TRANSACTION")
    db.execute("BEGIN")
    try:
        tables={}
        for table in TABLES:
            n,size=db.execute("SELECT count(*),coalesce(sum(length(CAST(path AS BLOB))+length(CAST(binding AS BLOB))+length(CAST(blocks AS BLOB))+length(CAST(coalesce(manifest_sha256,'') AS BLOB))+length(CAST(checkpoint_sha256 AS BLOB))+length(CAST(checked_utc AS BLOB))),0) FROM "+table).fetchone()
            need(n<=MAX_ROWS and size<=MAX_BYTES,"SOURCE_LIMIT")
            tables[table]=[list(row) for row in db.execute("SELECT "+",".join(COLUMNS)+" FROM "+table+" ORDER BY path")]
            need(len(tables[table])==n,"SOURCE_COUNT")
        raw=m.canonical(dict(schema=SCHEMA,captured_utc=datetime.now(timezone.utc).isoformat(),
            source_commit=source_commit,tables=tables,authority="HISTORICAL_ONLY_NO_RESTORE_AUTHORITY")).encode()
        verify(raw)
        return raw
    finally:
        db.rollback()

def restore_probe(raw):
    """Readback into a new memory DB, never the source or a production queue."""
    doc,stats=verify(raw)
    with sqlite3.connect(":memory:") as dst:
        for table in TABLES:
            dst.execute("CREATE TABLE "+table+"(path TEXT PRIMARY KEY,binding TEXT NOT NULL,blocks TEXT NOT NULL,manifest_sha256 TEXT,checkpoint_sha256 TEXT NOT NULL,checked_utc TEXT NOT NULL)")
            dst.executemany("INSERT INTO "+table+" VALUES(?,?,?,?,?,?)",doc["tables"][table])
            got=[list(r) for r in dst.execute("SELECT "+",".join(COLUMNS)+" FROM "+table+" ORDER BY path")]
            need(got==doc["tables"][table],"RESTORE_ROWS")
        need(dst.execute("PRAGMA quick_check").fetchall()==[("ok",)],"RESTORE_CHECK")
    return {"sha256":hashlib.sha256(raw).hexdigest(),"bytes":len(raw),"tables":stats,"isolated_restore_verified":True}
