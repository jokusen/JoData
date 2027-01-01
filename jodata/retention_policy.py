"""Read-only retention assessment over evidence supplied by a trusted adapter.

A candidate is a review result, never an execution grant. No paths, disk I/O,
credentials, authority generation or executor calls are accepted here.
"""
from dataclasses import dataclass
from enum import Enum
from collections import Counter


class Kind(str, Enum):
    UNCLASSIFIED = "unclassified"
    PERSONAL = "personal"
    MEDIA = "media"
    OLD_DATABASE_EXPORT = "old_database_export"


class Decision(str, Enum):
    KEEP = "KEEP"
    NEEDS_PROOF = "NEEDS_PROOF"
    REVIEW_CANDIDATE = "REVIEW_CANDIDATE"


@dataclass(frozen=True)
class Keeper:
    key: str
    domain: str  # verified physical/failure domain, never a mount name
    role: str  # primary, backup, current_database, historical_archive
    identity_current: bool = False
    recovery_verified: bool = False
    equivalent: bool = False
    best_version: bool = False
    permanent_target_verified: bool = False


@dataclass(frozen=True)
class Candidate:
    key: str
    domain: str
    kind: Kind
    allocated_bytes: int
    source_identity_current: bool = False
    source_content_verified: bool = False
    independent_domains_verified: bool = False
    dependencies_checked: bool = False
    referenced: bool | None = True
    protected: bool | None = True
    policy_scope_confirmed: bool = False
    quality_comparison_verified: bool = False
    superseded_export: bool = False
    archive_key_access_confirmed: bool = False
    keepers: tuple[Keeper, ...] = ()
    active_use: bool | None = None


@dataclass(frozen=True)
class Assessment:
    decision: Decision
    reason: str
    candidate_key: str
    potential_bytes: int = 0


def _identifier(value):
    return type(value) is str and 0 < len(value) <= 128 and value.isascii() and all(
        c.isalnum() or c in "_-." for c in value)


def _valid_keeper(k):
    return (
        type(k) is Keeper and _identifier(k.key) and _identifier(k.domain)
        and k.role in ("primary", "backup", "current_database", "historical_archive")
        and all(type(v) is bool for v in (
            k.identity_current, k.recovery_verified, k.equivalent, k.best_version, k.permanent_target_verified))
    )


def _valid_candidate(c):
    return (
        type(c) is Candidate and _identifier(c.key) and _identifier(c.domain)
        and type(c.kind) is Kind and type(c.allocated_bytes) is int
        and 0 < c.allocated_bytes < 2**63 and type(c.keepers) is tuple
        and len(c.keepers) <= 32 and all(_valid_keeper(k) for k in c.keepers)
        and all(v is None or type(v) is bool for v in (c.referenced, c.protected, c.active_use))
        and all(type(v) is bool for v in (
            c.source_identity_current, c.source_content_verified,
            c.independent_domains_verified, c.dependencies_checked,
            c.policy_scope_confirmed,
            c.quality_comparison_verified, c.superseded_export,
            c.archive_key_access_confirmed))
    )


def assess(c):
    """Classify a single review item. Unsupported evidence fails closed."""
    key = c.key if type(c) is Candidate and _identifier(c.key) else "invalid"

    def out(decision, reason):
        return Assessment(decision, reason, key,
                          c.allocated_bytes if decision is Decision.REVIEW_CANDIDATE else 0)

    if not _valid_candidate(c):
        return out(Decision.NEEDS_PROOF, "INVALID_EVIDENCE")
    if c.protected is True or c.referenced is True:
        return out(Decision.KEEP, "PROTECTED_OR_REFERENCED")
    if c.protected is None or c.referenced is None:
        return out(Decision.NEEDS_PROOF, "PROTECTION_OR_REFERENCE_UNKNOWN")
    if c.kind is Kind.UNCLASSIFIED:
        return out(Decision.NEEDS_PROOF, "DATA_CLASS_UNKNOWN")
    if not all((c.source_identity_current, c.source_content_verified,
                c.independent_domains_verified, c.dependencies_checked,
                c.policy_scope_confirmed)):
        return out(Decision.NEEDS_PROOF, "REQUIRED_EVIDENCE_MISSING")
    if c.key in {k.key for k in c.keepers} or len({k.key for k in c.keepers}) != len(c.keepers):
        return out(Decision.NEEDS_PROOF, "COPY_IDENTITY_CONFLICT")
    if c.active_use is True:
        return out(Decision.KEEP, "ACTIVE_USE")
    if c.active_use is None:
        return out(Decision.NEEDS_PROOF, "ACTIVE_USE_UNKNOWN")
    copies = [k for k in c.keepers if k.identity_current and k.recovery_verified
              and k.permanent_target_verified]

    if c.kind is Kind.OLD_DATABASE_EXPORT:
        if not c.superseded_export or not c.archive_key_access_confirmed:
            return out(Decision.NEEDS_PROOF, "DATABASE_HISTORY_OR_KEY_UNCONFIRMED")
        current = [k for k in copies if k.role == "current_database"]
        historical = [k for k in copies if k.role == "historical_archive" and k.equivalent
                      and k.domain != c.domain]
        if not any(a.domain != b.domain for a in current for b in historical):
            return out(Decision.NEEDS_PROOF, "CURRENT_AND_INDEPENDENT_HISTORY_REQUIRED")
    else:
        if c.kind is Kind.MEDIA and not c.quality_comparison_verified:
            return out(Decision.NEEDS_PROOF, "QUALITY_OR_RECORDING_UNCONFIRMED")
        equivalent = [k for k in copies if k.equivalent]
        if c.kind is Kind.MEDIA:
            equivalent = [k for k in equivalent if k.best_version]
        primaries = [k for k in equivalent if k.role == "primary"]
        backups = [k for k in equivalent if k.role == "backup"]
        required = 2 if c.kind is Kind.PERSONAL else 1
        if not any(len({b.domain for b in backups if b.domain != p.domain}) >= required
                   for p in primaries):
            return out(Decision.NEEDS_PROOF, "REMAINING_INDEPENDENT_COPIES_REQUIRED")

    return out(Decision.REVIEW_CANDIDATE, "RETENTION_EVIDENCE_SUFFICIENT_FOR_REVIEW")


def review_batch(candidates):
    """Assess one bounded catalog page, without allowing overlapping keepers.

    A conflicting candidate is held, not silently counted as reclaimable.
    The caller must additionally check across pages before a later execution.
    """
    if type(candidates) is not tuple or len(candidates) > 256:
        raise ValueError("PAGE_LIMIT")
    assessments = [assess(c) for c in candidates]
    # Invalid evidence can still identify a source or a keeper on this page.
    counts = Counter()
    keeper_counts = Counter()
    source_domains = {}
    uncertain_sources = set()
    unbounded = False
    for c in candidates:
        if type(c) is not Candidate:
            continue
        if _identifier(c.key):
            counts[c.key] += 1
            # A matching domain cannot resolve missing or stale evidence
            # about the identity or content of a proposed keeper.
            if (_valid_candidate(c) and c.source_identity_current
                    and c.source_content_verified):
                source_domains[c.key] = c.domain
            else:
                uncertain_sources.add(c.key)
        if type(c.keepers) in (tuple, list):
            if len(c.keepers) > 32:
                unbounded = True
                continue
            keeper_counts.update(
                k.key for k in c.keepers if type(k) is Keeper and _identifier(k.key))

    def keeper_conflict(k):
        # A matching source/keeper identity is protected by withholding the
        # keeper itself. Conflicting or ambiguous evidence holds dependents too.
        return (keeper_counts[k.key] > 1 or counts[k.key] > 1
                or k.key in uncertain_sources
                or (k.key in source_domains and source_domains[k.key] != k.domain))

    return tuple(
        Assessment(Decision.NEEDS_PROOF, "PAGE_IDENTITY_CONFLICT", a.candidate_key)
        if a.decision is Decision.REVIEW_CANDIDATE and (
            unbounded or counts[c.key] > 1 or c.key in keeper_counts
            or any(keeper_conflict(k) for k in c.keepers)
        ) else a
        for c, a in zip(candidates, assessments)
    )
