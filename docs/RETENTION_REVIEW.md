# Retention review (first implementation)

This portable module classifies a bounded catalog page using evidence from
trusted local adapters. It is not a scanner, authorization mechanism or
execution interface. It never opens a file, accesses a device or changes data.

The first supported cases are redundant media copies, extra personal document
or photo copies, and superseded database exports. Personal data retain a
primary and two independent backups; media retain the best proven version
and one independent backup; an obsolete database export needs both a
verified current export and an independently recoverable copy of the exact
historical version. Domain IDs must represent verified failure domains rather
than paths, mount aliases or hardlinks. The adapter must supply verified
identity, content, recovery, independence, scope and dependency observations.
Missing or malformed evidence is held. A protected or referenced item is kept.

The page assessment refuses duplicate candidate IDs and candidate/keeper
overlap. Potential bytes are estimates, not actual reclaimed space. The caller
must verify conflicts across pages and freshness before any later operation.
There is no standing permission, manifest writer, executor integration,
production configuration, or data operation in this change.

Next stage: feed read-only evidence into the existing scheduler/catalog and
compare its decisions with the current review results. Keep the existing
executor, exact approval and critical recovery rules unchanged. A future
locally reviewed execution policy requires separate implementation, testing
and authorization, not a bypass of a remote operation restriction.

## Existing catalog integration

The existing duplicate planning job now adds a separate retention review to its current page report and bounded progress. It consumes only already-observed catalog groups; it performs no additional scans or hashes and does not change legacy review batches, approvals, or the executor. The new report identifies one possible review source per group, records file-type hints and missing proofs, and separates the catalog allocation upper bound from verified review bytes and approved reclaim bytes. Metadata cannot establish the original/backup assignments, true failure domains, recovery, dependencies or recording quality; these remain unknown. Unknown protection and unclassified data are explicitly held. The page is not a global total. Database exports, packages and caches require their own evidence adapters; this change does not operate on them.

## Reuse of existing observations

Planning version 6 reuses the already checked open file identity and the exact cached full SHA-256, including size, inode, device, modification and change time, allocation, link count and the existing 30-day observation age. No extra content read is performed. A mismatched, future, naive or stale observation is not reused. Existing per-source backup history is looked up only on an exact source fingerprint, generation and digest match. It is not a current keeper or recovery proof. The existing P0 classifier may conservatively hold a file, but cannot prove absence of protection. Reports still require fresh content, dependency, role and recovery evidence before any later authorized operation. No new authorization, executor, backup copy, service or queue is introduced.

## Dependency hints and exact byte-restore observations

Planning version 7 uses the existing read-only Mixxx reference checker for observed media candidates, within the remaining page time and existing resource checks. A positive match holds the file; a negative result never establishes absence of other references. The existing bounded anonymous restore probe now records the actual restored copy path, UUID, SHA-256 and fingerprint, and the restore report binds them to the same three-copy observation. Only a matching current catalog observation can reuse this byte-restore evidence. Older reports without these bindings remain incomplete; no historical claims are upgraded. No extra permanent backup, new restore job, executor change or authority is introduced.

## Release compatibility

Preserve the existing music-quality review job and its bounded prefix-only evidence when incorporating retention review. The music job is not a recording-identity, quality or deletion authority. Synthetic tests cover scheduling, protected sources, evidence reuse and bounded retry. No site catalog, actual media, deployment permission or cleanup authority is included.

## Read-only archive reuse at capacity

The existing database archive job may verify and reuse a matching already materialized archive even at the store ceiling. The ordinary media identity and reserve checks still apply. The reuse routine checks all compressed and original bytes and the producer receipt is reread. No new compressed objects, scratch files, or receipts are created on this path. Missing or different archives remain waiting for capacity; corrupt or changed evidence cannot complete the job. No change to deletion authorization, retention execution, store ceiling or physical reserve.

## Existing automatic CSV staging housekeeping

The established export-temp-aufraeumen job resumes a bounded, ordered page instead of inspecting only the first 64 entries every day. It retains the existing private staging namespace, file age, producer header, ownership, no-link, use and size checks, 12-file and 512-MiB limits. A page is limited to 64 candidates and a 15-second admission window; an unexpectedly large directory is held for review. No original, backup, database export, other cache or external directory is eligible. No new deletion authority is introduced. Tests create disposable synthetic CSV files only.

## Durable CSV housekeeping and retention evidence

Only the existing CSV staging job uses the queue's additive csv_cleanup_log
table. A FULL or stronger synchronous setting is required. Each candidate
gets a committed PENDING row with a digest of its staging name and metadata,
allocated bytes and time. Recheck use and identity, skip changed entries,
and record REMOVED only after directory fsync. A pending row after restart
holds CSV cleanup in WAIT_PROOF even if the directory disappeared. Reconcile
against local evidence before any further cleanup. Never infer reclaimed
space from a missing file or replay an uncertain operation. Other jobs can
continue. The log does not authorize removal and contains no original paths.

Review also requires explicit inactivity and verified permanent retention
targets. Temporary USB storage and laptops cannot satisfy the keeper count.
Catalog hints cannot establish these facts. Database and user-file execution
remain outside CSV housekeeping.

## Database history observation

A successful database archive job reports a separate db_history observation
in its existing queue result. The bounded scan checks up to 256 directory
entries and holds larger sets without partial totals. It binds the producer
receipt to the database index and current export, excludes the current file,
aliases and SQLite sidecars, and rechecks metadata. A current sidecar holds
the whole review, even for an empty WAL. Counts are diagnostic only.
The archive outcome remains independent of the history observation.

Receipt age measures time since capture or receipt update. It cannot prove
that a snapshot is current. No approved history boundary, independent
per-version restore and key proof, permanent domain, fresh historical hash,
active-use or reference checks are inferred from the directory. All observations
remain NEEDS_PROOF with zero approved bytes. No new files are written in the
store. Never use a previous observation as a checkpoint or execution grant.

## Transport cache interruption checks

The existing local approval covers at most one verified regenerable transport
pack per scheduler tick. Full parent manifests use the producer's manifest
limit and validated entries. The 4 MiB part limit, 32 MiB raw bound, 36 MiB
pack bound, cloud proof, original CAS checks and owner lock remain required.
Before removal the job checks active use twice, including after writing the
intent, and rechecks receipt, manifests, approval and source identities.
A missing or inconsistent completion or an unreadable journal holds the
cache job for reconciliation. Never replay a pending deletion. The job
cannot remove raw database exports, source files, CAS objects or cloud data.
Any future storage cutover requires a fresh snapshot of the changed store.

## Inventory freshness after external moves

The existing internal-volume inventory may restart a completed small scope (at most 10,000 indexed files) before its ordinary interval when its direct root modification timestamp is newer than its last successful scan and at least six hours have elapsed. Scope generation and existing resume, device identity, traversal and work limits remain unchanged. No early refresh of protected USB volumes, incomplete or in-progress scopes, or large scopes. Nested changes not reflected at the root are still handled by the normal periodic inventory. This is a metadata scheduling hint only; no file movement, removal, or keeper/deletion authority is inferred.
