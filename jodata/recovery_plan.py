"""Pure recovery-manifest validation; caller supplies trusted journal bytes and events.

Not an approval issuer or executor. The local adapter must independently authenticate
operator authority, validate journal identity and protect the filesystem.
"""
import hashlib
import json
import re

MAX_MANIFEST = 512*1024


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("RECOVERY_DUPLICATE_KEY")
        obj[key] = value
    return obj


MAX_SAFE_ABORTS = 3
SAFE_ABORT_REASON = "REFERENCE_CHANGED_BEFORE_UNLINK"


def receipt_chain(raw,attempt,index):
    """Bounded append-only journal grammar. A bare INTENT is never retryable."""
    if not isinstance(raw,bytes) or not raw.endswith(b"\n") or len(raw)>8192:
        raise ValueError("RECEIPT_FORMAT")
    lines=raw[:-1].split(b"\n")
    records=[json.loads(line.decode("utf-8"),object_pairs_hook=_unique_object) for line in lines]
    if not 1<=len(records)<=2*MAX_SAFE_ABORTS+2:
        raise ValueError("RECEIPT_LIMIT")
    state="START";aborts=0;prefix=b""
    for line,event in zip(lines,records):
        if (not isinstance(event,dict) or event.get("manifest_sha256")!=attempt
                or type(event.get("index")) is not int or event["index"]!=index):
            raise ValueError("RECEIPT_BINDING")
        name=event.get("event")
        if name=="INTENT" and state in ("START","SAFE_ABORT"):
            state="INTENT_ONLY"
        elif name=="SAFE_ABORT" and state=="INTENT_ONLY":
            if (event.get("reason")!=SAFE_ABORT_REASON or
                    set(event)-{"event","manifest_sha256","index","reason","prior_sha256","utc"} or
                    event.get("prior_sha256")!=hashlib.sha256(prefix).hexdigest() or
                    aborts>=MAX_SAFE_ABORTS):
                raise ValueError("RECEIPT_ABORT")
            aborts+=1;state="SAFE_ABORT"
        elif name=="REMOVED" and state=="INTENT_ONLY":
            state="REMOVED"
        else:
            raise ValueError("RECEIPT_SEQUENCE")
        prefix+=line+b"\n"
    return records,state,aborts


def _valid_intent(prior, events, digest, original_pin, index):
    if (not isinstance(prior, bytes) or hashlib.sha256(prior).hexdigest() != digest
            or not isinstance(events, (list, tuple))):
        return False
    try:
        records,state,_=receipt_chain(prior,original_pin,index)
        if state!="INTENT_ONLY" or len(records)!=len(events):
            return False
        return (json.dumps(records, sort_keys=True, allow_nan=False)
                == json.dumps(list(events), sort_keys=True, allow_nan=False))
    except (ValueError, TypeError, RecursionError, UnicodeError):
        return False


def recovery_plan(raw,pin,original_pin,entries,load_journal,*,previous_pin=None,attempts=None):
    """Validate one explicit grant against the authenticated preceding grants.

    V1 starts the chain. Each V2 grant names the preceding grant and the
    effective attempt for every selected index. The caller retains all other
    selections and revalidates the complete chain on every admission.
    """
    if len(raw)>MAX_MANIFEST or hashlib.sha256(raw).hexdigest()!=pin:
        raise ValueError("RECOVERY_PIN")
    m=json.loads(raw, object_pairs_hook=_unique_object)
    chained=previous_pin is not None
    keys={"schema","original_manifest_sha256","entries"}
    schema="jodata-duplicate-recovery-v1"
    if chained:
        keys.add("previous_recovery_sha256")
        schema="jodata-duplicate-recovery-v2"
        if (not isinstance(previous_pin,str) or not re.fullmatch(r"[a-f0-9]{64}",previous_pin)
                or not isinstance(attempts,dict) or not attempts
                or previous_pin not in attempts.values() or pin==previous_pin):
            raise ValueError("RECOVERY_PREDECESSOR")
    elif attempts:
        raise ValueError("RECOVERY_PREDECESSOR")
    if (not isinstance(m,dict) or set(m)!=keys
            or m["schema"]!=schema
            or (chained and m["previous_recovery_sha256"]!=previous_pin)
            or pin==original_pin or m["original_manifest_sha256"]!=original_pin
            or not isinstance(m["entries"],list) or not m["entries"]):
        raise ValueError("RECOVERY_SCOPE")
    selected={}
    for row in m["entries"]:
        row_keys={"index","intent_sha256"}
        if chained:
            row_keys.add("attempt_sha256")
        if not isinstance(row,dict) or set(row)!=row_keys:
            raise ValueError("RECOVERY_ROW")
        i=row["index"]
        if type(i) is not int or not 0<=i<len(entries) or i in selected:
            raise ValueError("RECOVERY_INDEX")
        attempt=attempts.get(i,original_pin) if chained else original_pin
        if chained and (row["attempt_sha256"]!=attempt or not isinstance(attempt,str)
                        or not re.fullmatch(r"[a-f0-9]{64}",attempt) or attempt==pin):
            raise ValueError("RECOVERY_ATTEMPT")
        prior,events=load_journal(attempt,i)
        if not _valid_intent(prior,events,row["intent_sha256"],attempt,i):
            raise ValueError("RECOVERY_INTENT_CHANGED")
        selected[i]=pin
    return selected
