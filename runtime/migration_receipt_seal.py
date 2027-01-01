"""Public-key sealing for the existing receipt export. No key creation or upload."""
import hashlib
import re
import subprocess
import tempfile
from pathlib import Path
import migration_receipt_export as export

MAX_KEY=64*1024
MAX_CIPHER=export.MAX_BYTES+1024**2
FPR=re.compile(r"[A-F0-9]{40}|[A-F0-9]{64}")
SHA=re.compile(r"[a-f0-9]{64}")

def need(ok,reason):
    if not ok:raise ValueError(reason)

def digest(raw):return hashlib.sha256(raw).hexdigest()

def inspect_keys(raw,primary,recipient):
    """Require one exact primary and a usable explicitly pinned encryption key."""
    records=[];pending=None
    for line in raw.decode("utf-8").splitlines():
        fields=line.split(":")
        kind=fields[0]
        need(kind not in ("sec","ssb"),"SECRET_KEY_NOT_ALLOWED")
        if kind in ("pub","sub"):
            need(len(fields)>11 and pending is None,"KEY_RECORD")
            pending=(kind,fields[1],fields[11])
        elif kind=="fpr" and pending is not None:
            need(len(fields)>9 and FPR.fullmatch(fields[9]) is not None,"KEY_FINGERPRINT")
            records.append((*pending,fields[9]));pending=None
    need(pending is None,"KEY_RECORD")
    roots=[r for r in records if r[0]=="pub"]
    need(len(roots)==1 and roots[0][3]==primary and roots[0][1] not in ("r","e","d","i") and "D" not in roots[0][2],"PRIMARY_KEY")
    selected=[r for r in records if r[3]==recipient]
    need(len(selected)==1 and selected[0][1] not in ("r","e","d","i") and "e" in selected[0][2] and "D" not in selected[0][2],"ENCRYPTION_KEY")

def validate_policy(public_key,policy):
    need(type(policy) is dict and set(policy)=={"primary_fingerprint","encryption_fingerprint","public_key_sha256","offline_restore_verified"},"KEY_POLICY")
    for field in ("primary_fingerprint","encryption_fingerprint"):
        need(type(policy[field]) is str and FPR.fullmatch(policy[field]) is not None,"KEY_FINGERPRINT")
    need(policy["offline_restore_verified"] is True,"OFFLINE_KEY_CUSTODY_REQUIRED")
    need(type(public_key) is bytes and 0<len(public_key)<=MAX_KEY,"PUBLIC_KEY_SIZE")
    lines=public_key.strip().splitlines()
    need(bool(lines) and lines[0]==b"-----BEGIN PGP PUBLIC KEY BLOCK-----" and lines[-1]==b"-----END PGP PUBLIC KEY BLOCK-----" and sum(l.startswith(b"-----BEGIN ") for l in lines)==1 and sum(l.startswith(b"-----END ") for l in lines)==1,"PUBLIC_KEY_ARMOR")
    need(type(policy["public_key_sha256"]) is str and SHA.fullmatch(policy["public_key_sha256"]) is not None and digest(public_key)==policy["public_key_sha256"],"PUBLIC_KEY_HASH")

def snapshot_id(raw,public_key,policy):
    """Stable generation identity, excluding capture time; not a remote receipt."""
    validate_policy(public_key,policy)
    doc,_=export.verify(raw)
    from migration_hash import canonical
    return digest(canonical(dict(schema=doc["schema"],source_commit=doc["source_commit"],
        tables=doc["tables"],key_sha256=policy["public_key_sha256"],
        recipient=policy["encryption_fingerprint"])).encode())


def seal(raw,public_key,policy,*,scratch):
    """Only public material in an isolated ephemeral GnuPG home.
    Caller must enforce existing disk/transport admission and enrollment custody.
    """
    proof=export.restore_probe(raw)
    generation=snapshot_id(raw,public_key,policy)
    root=Path(scratch)
    need(root.is_absolute() and root.resolve()==root and root.is_dir(),"SCRATCH_IDENTITY")
    primary=policy["primary_fingerprint"];recipient=policy["encryption_fingerprint"]
    with tempfile.TemporaryDirectory(prefix="receipt-seal-",dir=root) as work:
        home=Path(work)/"gnupg";home.mkdir(mode=0o700)
        base=["/usr/bin/gpg","--no-options","--homedir",str(home),"--batch","--no-tty","--no-auto-key-retrieve","--auto-key-locate","clear"]
        def run(args,data=b""):
            result=subprocess.run(base+args,input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30,check=False)
            need(result.returncode==0,"GPG_OPERATION_FAILED")
            return result.stdout
        listing=["--with-colons","--with-fingerprint","--with-subkey-fingerprint"]
        preview=run(listing+["--import-options","show-only","--dry-run","--import"],public_key)
        inspect_keys(preview,primary,recipient)
        run(["--import"],public_key)
        inspect_keys(run(listing+["--list-keys"]),primary,recipient)
        secret=run(["--with-colons","--list-secret-keys"])
        need(not any(l.startswith((b"sec:",b"ssb:")) for l in secret.splitlines()),"SECRET_KEY_NOT_ALLOWED")
        # Always trust ONLY the independently enrolled exact encryption key.
        cipher=run(["--trust-model","always","--recipient",recipient+"!","--cipher-algo","AES256","--compress-algo","none","--output","-","--encrypt"],raw)
        need(0<len(cipher)<=MAX_CIPHER,"CIPHER_SIZE")
    return cipher,dict(schema="jodata-sealed-receipt-v1",generation=generation,snapshot_sha256=proof["sha256"],
                       cipher_sha256=digest(cipher),cipher_bytes=len(cipher),
                       recipient_fingerprint=recipient,external_verified=False,
                       offline_restore_verified=False,authority="HISTORICAL_ONLY_NO_RESTORE_AUTHORITY")

def verify_download(cipher,receipt):
    need(type(cipher) is bytes and 0<len(cipher)<=MAX_CIPHER,"CIPHER_SIZE")
    need(receipt.get("schema")=="jodata-sealed-receipt-v1" and receipt.get("cipher_bytes")==len(cipher)
         and receipt.get("cipher_sha256")==digest(cipher),"CIPHER_READBACK")
    # Byte-for-byte transfer proof is deliberately not a decrypt/restore proof.
    return {**receipt,"external_verified":True,"offline_restore_verified":False}

def verify_offline_restore(raw,receipt):
    proof=export.restore_probe(raw)
    need(receipt.get("schema")=="jodata-sealed-receipt-v1" and proof["sha256"]==receipt.get("snapshot_sha256"),"RESTORE_BINDING")
    return proof
