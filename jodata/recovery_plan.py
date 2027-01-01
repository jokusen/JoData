"""Pure recovery-manifest validation; caller supplies trusted journal bytes and events.

Not an approval issuer or executor. The local adapter must independently authenticate
operator authority, validate journal identity and protect the filesystem.
"""
import hashlib
import json

MAX_MANIFEST = 512*1024


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("RECOVERY_DUPLICATE_KEY")
        obj[key] = value
    return obj


def _valid_intent(prior, events, digest, original_pin, index):
    if (not isinstance(prior, bytes) or hashlib.sha256(prior).hexdigest() != digest
            or not isinstance(events, (list, tuple)) or len(events) != 1
            or not isinstance(events[0], dict) or len(prior.splitlines()) != 1):
        return False
    try:
        record = json.loads(prior.decode('utf-8'), object_pairs_hook=_unique_object)
        if (not isinstance(record, dict) or record.get('event') != 'INTENT'
                or record.get('manifest_sha256') != original_pin
                or type(record.get('index')) is not int or record['index'] != index):
            return False
        # Compare the entire event without treating JSON booleans as integers.
        return (json.dumps(record, sort_keys=True, allow_nan=False)
                == json.dumps(events[0], sort_keys=True, allow_nan=False))
    except (ValueError, TypeError, RecursionError):
        return False


def recovery_plan(raw,pin,original_pin,entries,load_journal):
    """Validate a new, explicit grant for original INTENT-only entries.
    The original grant/journals are never replaced or reused for these attempts.
    """
    if len(raw)>MAX_MANIFEST or hashlib.sha256(raw).hexdigest()!=pin:
        raise ValueError("RECOVERY_PIN")
    m=json.loads(raw, object_pairs_hook=_unique_object)
    if (not isinstance(m,dict) or set(m)!={"schema","original_manifest_sha256","entries"}
            or m["schema"]!="jodata-duplicate-recovery-v1"
            or m["original_manifest_sha256"]!=original_pin
            or not isinstance(m["entries"],list) or not m["entries"]):
        raise ValueError("RECOVERY_SCOPE")
    selected={}
    for row in m["entries"]:
        if not isinstance(row,dict) or set(row)!={"index","intent_sha256"}:
            raise ValueError("RECOVERY_ROW")
        i=row["index"]
        if type(i) is not int or not 0<=i<len(entries) or i in selected:
            raise ValueError("RECOVERY_INDEX")
        prior,events=load_journal(original_pin,i)
        if not _valid_intent(prior,events,row["intent_sha256"],original_pin,i):
            raise ValueError("RECOVERY_INTENT_CHANGED")
        selected[i]=pin
    return selected
