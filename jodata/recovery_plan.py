"""Pure recovery-manifest validation; caller supplies trusted journal bytes and events.

Not an approval issuer or executor. The local adapter must independently authenticate
operator authority, validate journal identity and protect the filesystem.
"""
import hashlib
import json

MAX_MANIFEST = 512*1024


def recovery_plan(raw,pin,original_pin,entries,load_journal):
    """Validate a new, explicit grant for original INTENT-only entries.
    The original grant/journals are never replaced or reused for these attempts.
    """
    if len(raw)>MAX_MANIFEST or hashlib.sha256(raw).hexdigest()!=pin:
        raise ValueError("RECOVERY_PIN")
    m=json.loads(raw)
    if (set(m)!={"schema","original_manifest_sha256","entries"}
            or m["schema"]!="jodata-duplicate-recovery-v1"
            or m["original_manifest_sha256"]!=original_pin
            or not isinstance(m["entries"],list) or not m["entries"]):
        raise ValueError("RECOVERY_SCOPE")
    selected={}
    for row in m["entries"]:
        if set(row)!={"index","intent_sha256"}:
            raise ValueError("RECOVERY_ROW")
        i=row["index"]
        if type(i) is not int or not 0<=i<len(entries) or i in selected:
            raise ValueError("RECOVERY_INDEX")
        prior,events=load_journal(original_pin,i)
        if (events is None or [e["event"] for e in events]!=["INTENT"]
                or hashlib.sha256(prior).hexdigest()!=row["intent_sha256"]):
            raise ValueError("RECOVERY_INTENT_CHANGED")
        selected[i]=pin
    return selected
