"""Review one already-verified duplicate catalog page; no new filesystem I/O.

The catalog knows content hashes and observed filesystem identities, not the
operator's original/backup assignments or recovery, use and quality proofs.
Filename suffixes are hints, never authorization or confirmed data classes.
"""
from collections import Counter
import hashlib
from pathlib import PurePosixPath
import re

from jodata_core.retention_policy import Candidate, Kind, review_batch

MAX_GROUPS = 240  # existing duplicate page bound
MAX_FILES = 120  # existing group SQL bound
MAX_BYTES = 4 * 1024**3  # existing review batch bound
MEDIA = frozenset((".mp3", ".flac", ".wav", ".m4a", ".ogg", ".opus",
                   ".mp4", ".mkv", ".mov", ".avi", ".webm"))
PERSONAL = frozenset((".pdf", ".png", ".jpg", ".jpeg", ".webp", ".tif", ".tiff",
                      ".doc", ".docx", ".odt", ".xls", ".xlsx", ".ods"))
SHA = re.compile(r"[0-9a-f]{64}")


def _key(path):
    return hashlib.sha256(path.encode("utf-8", "surrogatepass")).hexdigest()


def _kind(path):
    suffix = PurePosixPath(path).suffix.lower()
    if suffix in MEDIA:
        return Kind.MEDIA
    if suffix in PERSONAL:
        return Kind.PERSONAL
    return Kind.UNCLASSIFIED


def _device(live, role):
    value = live.get(role)
    if not isinstance(value, tuple) or len(value) != 3 or type(value[2]) is not int:
        return None
    return value[2] if value[2] >= 0 else None


def _valid(row):
    return (isinstance(row, dict) and type(row.get("path")) is str
            and 0 < len(row["path"]) <= 4096 and row["path"].startswith("/")
            and not any(c in row["path"] for c in "\0\r\n")
            and ".." not in PurePosixPath(row["path"]).parts
            and str(PurePosixPath(row["path"])) == row["path"]
            and type(row.get("role")) is str
            and type(row.get("standalone_link")) is bool
            and type(row.get("allocated_bytes")) is int
            and 0 <= row["allocated_bytes"] < 2**63)


def review_page(groups, live, *, source_roles, keeper_roles):
    """Observe at most one possible extra copy per group, for proof planning.

    Only previously checked catalog entries are consumed. We deliberately do
    not assert fresh content, recovery, physical independence or protection
    from their metadata. No exact approval or executable manifest is produced.
    """
    if not isinstance(groups, list) or len(groups) > MAX_GROUPS:
        raise ValueError("RETENTION_PAGE_LIMIT")
    source_roles = tuple(source_roles)
    keeper_roles = frozenset(keeper_roles)
    seen_paths = Counter()
    seen_groups = Counter()
    staged = []
    skipped = Counter()
    for group in groups:
        if not isinstance(group, dict):
            skipped["INVALID_GROUP"] += 1
            continue
        files = group.get("files")
        digest, size = group.get("sha256"), group.get("logical_bytes_each")
        if (type(digest) is not str or not SHA.fullmatch(digest)
                or type(size) is not int or not 0 < size < 2**63
                or type(files) is not list or not 2 <= len(files) <= MAX_FILES
                or not all(_valid(row) for row in files)):
            skipped["INVALID_GROUP"] += 1
            continue
        seen_groups[(digest, size)] += 1
        seen_paths.update(row["path"] for row in files)
        choices = []
        hints = {_kind(row["path"]) for row in files}
        kind = hints.pop() if len(hints) == 1 else Kind.UNCLASSIFIED
        for row in files:
            role = row["role"]
            device = _device(live, role)
            if (role not in source_roles or device is None or
                    not row["standalone_link"] or not 0 < row["allocated_bytes"] <= MAX_BYTES):
                continue
            remaining = {other_device for other in files
                         if other["path"] != row["path"]
                         and other["role"] in keeper_roles
                         and (other_device := _device(live, other["role"])) is not None
                         and other_device != device}
            if remaining:
                choices.append((row, len(remaining), device))
        if not choices:
            skipped["NO_OBSERVED_CROSS_DEVICE_REVIEW_SOURCE"] += 1
            continue
        # Prefer the existing source role order (SSD first), then large files.
        row, remaining, device = min(choices, key=lambda x: (
            source_roles.index(x[0]["role"]), -x[0]["allocated_bytes"], x[0]["path"]))
        staged.append((group, row, remaining, device, kind))
    candidates = []
    rows = []
    for group, row, remaining, device, kind in staged:
        digest, size = group["sha256"], group["logical_bytes_each"]
        if seen_groups[(digest, size)] != 1 or any(
                seen_paths[item["path"]] != 1 for item in group["files"]):
            skipped["PAGE_IDENTITY_CONFLICT"] += 1
            continue
        key = _key(row["path"])
        candidate = Candidate(key=key, domain=f"observed-device-{device}",
                              kind=kind, allocated_bytes=row["allocated_bytes"],
                              source_identity_current=True, protected=None,
                              referenced=None)
        candidates.append(candidate)
        missing = ["DATA_CLASS_AND_SCOPE", "PROTECTION_AND_DEPENDENCIES",
                   "FRESH_CONTENT", "PHYSICAL_INDEPENDENCE",
                   "ORIGINAL_AND_BACKUP_ASSIGNMENTS", "REMAINING_RECOVERY_PROOF"]
        if kind is Kind.MEDIA:
            missing.append("BEST_VERSION_AND_RECORDING_IDENTITY")
        rows.append({"candidate_key": key, "content_group_sha256": digest,
                     "logical_bytes_each": size, "source_role": row["role"],
                     "category_hint": kind.value, "category_confirmed": False,
                     "catalog_allocated_bytes": row["allocated_bytes"],
                     "observed_other_devices": remaining,
                     "missing_proofs": missing})
    for row, decision in zip(rows, review_batch(tuple(candidates)), strict=True):
        row.update(decision=decision.decision.value, reason=decision.reason,
                   verified_review_bytes=decision.potential_bytes)
    summary = {
        "groups_seen": len(groups), "review_rows": len(rows),
        "category_hints": dict(Counter(r["category_hint"] for r in rows)),
        "decisions": dict(Counter(r["decision"] for r in rows)),
        "skipped_groups": dict(skipped),
        "catalog_allocated_bytes_upper_bound": sum(r["catalog_allocated_bytes"] for r in rows),
        "verified_review_bytes": sum(r["verified_review_bytes"] for r in rows),
        "approved_reclaim_bytes": 0, "data_action": "NONE",
        "scope": "CURRENT_CATALOG_PAGE_ONLY",
    }
    return {"schema": "jodata-retention-catalog-review-v1", "summary": summary,
            "rows": rows, "authorizes_deletion": False}
