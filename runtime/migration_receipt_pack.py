"""Encrypted receipt packs using the existing immutable Drive transport.
No enrollment, scheduling or production authority is granted by this module.
"""
import json
import os
import re
import stat
import tempfile
from pathlib import Path
import project_backup_cloud as cloud
import project_backup_store as cas
import migration_receipt_seal as seal

PROJECT="JoData-Migration-Pruefbelege"
PEAK_BYTES=128*1024**2
PACK_MAX=seal.MAX_CIPHER+1024**2
SHA=re.compile("[0-9a-f]{64}")

def need(ok,reason):
    if not ok:raise ValueError(reason)

def private_file(path):
    path=Path(path)
    st=path.lstat()
    need(path.is_absolute() and path.resolve()==path and stat.S_ISREG(st.st_mode)
         and st.st_uid==os.getuid() and st.st_nlink==1 and not st.st_mode&0o077
         and 0<st.st_size<=PACK_MAX,"SEALED_PACK_IDENTITY")
    return st

def seal_record(record):
    keys={"schema","generation","snapshot_sha256","cipher_sha256","cipher_bytes",
          "recipient_fingerprint","external_verified","offline_restore_verified","authority"}
    need(type(record) is dict and set(record)==keys,"SEAL_RECORD")
    need(record["schema"]=="jodata-sealed-receipt-v1"
         and record["authority"]=="HISTORICAL_ONLY_NO_RESTORE_AUTHORITY"
         and record["external_verified"] is False and record["offline_restore_verified"] is False,
         "SEAL_AUTHORITY")
    for k in ("generation","snapshot_sha256","cipher_sha256"):
        need(type(record[k]) is str and SHA.fullmatch(record[k]),"SEAL_DIGEST")
    need(type(record["cipher_bytes"]) is int and 0<record["cipher_bytes"]<=seal.MAX_CIPHER,"CIPHER_SIZE")
    need(type(record["recipient_fingerprint"]) is str and seal.FPR.fullmatch(record["recipient_fingerprint"]),"SEAL_RECIPIENT")
    return record

def manifest(record):
    r=seal_record(record)
    return dict(schema="jodata-project-cas-v1",project=PROJECT,generation=r["generation"][:32],
        files=[dict(path="migration-receipts.json.gpg",size=r["cipher_bytes"],sha256=r["cipher_sha256"])],
        omissions=[],restore_verified=True,sealed_receipt=r)

def inspect(pack,expected_generation,expected_recipient):
    before=private_file(pack)
    data,verified=cloud.verify_pack(pack)
    record=seal_record(data.get("sealed_receipt"))
    need(data==manifest(record) and verified["verified"] is True and verified["files"]==1,"SEALED_PACK_MANIFEST")
    need(record["generation"]==expected_generation and record["recipient_fingerprint"]==expected_recipient,"SEALED_PACK_BINDING")
    digest,size=cas._digest(pack)
    after=private_file(pack)
    need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)
         ==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),"SEALED_PACK_CHANGED")
    return dict(generation=expected_generation,pack_sha256=digest,pack_bytes=size,seal=record)

def prepare(raw,public_key,policy,folder,*,admit):
    """Prepare or verify the same immutable ciphertext pack before transfer.
    Caller supplies the existing store/medium admission and owner-lock contract.
    The folder is on the admitted storage, not a second store or queue.
    """
    generation=seal.snapshot_id(raw,public_key,policy)
    need(admit(PEAK_BYTES) is True,"SEALED_PACK_CAPACITY")
    root=Path(folder)
    st=root.lstat()
    need(root.is_absolute() and root.resolve()==root and stat.S_ISDIR(st.st_mode)
         and st.st_uid==os.getuid() and not st.st_mode&0o077,"SEALED_PACK_FOLDER")
    pack=root/(generation+".tar.gz")
    recipient=policy["encryption_fingerprint"]
    if os.path.lexists(pack):
        return pack,inspect(pack,generation,recipient)
    with tempfile.TemporaryDirectory(prefix="receipt-pack-",dir=root) as tmp:
        work=Path(tmp)
        cipher,record=seal.seal(raw,public_key,policy,scratch=work)
        need(record["generation"]==generation and record["recipient_fingerprint"]==recipient
             and seal.digest(cipher)==record["cipher_sha256"] and len(cipher)==record["cipher_bytes"],"CIPHER_BINDING")
        data=manifest(record)
        cas._write(work/"objects"/record["cipher_sha256"],cipher,immutable=True)
        meta=work/"manifests"/"sealed.json"
        cas._write(meta,cas._json_bytes(data),immutable=True)
        cloud.build_pack(work,meta,pack)
        fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    return pack,inspect(pack,generation,recipient)

def transfer(pack,prepared,*,admit,upload=cloud.upload):
    """Reuse the pinned ciphertext bytes; caller retains uncertain intents.
    Never report an offline plaintext restore from a ciphertext readback.
    """
    need(admit(PEAK_BYTES) is True,"SEALED_PACK_CAPACITY")
    old=seal_record(prepared["seal"])
    fresh=inspect(pack,prepared["generation"],old["recipient_fingerprint"])
    need(fresh==prepared,"SEALED_PACK_PIN")
    result=upload(pack,seconds=75)
    need(result.get("project")==PROJECT and result.get("generation")==old["generation"][:32]
         and result.get("sha256")==prepared["pack_sha256"] and result.get("archive_bytes")==prepared["pack_bytes"]
         and result.get("files")==1 and result.get("external_verified") is True
         and result.get("restore_verified") is True and result.get("owner_only_checked") is True,
         "SEALED_TRANSFER_PROOF")
    return dict(schema="jodata-sealed-transfer-v1",generation=old["generation"],
                pack_sha256=prepared["pack_sha256"],pack_bytes=prepared["pack_bytes"],
                seal=old,external_verified=True,ciphertext_restore_verified=True,
                offline_restore_verified=False,authority="HISTORICAL_ONLY_NO_RESTORE_AUTHORITY")
