# JoData guardrails

- This repository contains portable code and synthetic tests only.
- No personal file paths, device identifiers, credentials, data catalogs, backup archives or production journals in Git.
- CI is read-only with respect to user data. No self-hosted production runner, real disk operations, grants or deployment from this workflow.
- Planning and proof are not deletion authority. Retain the local approval, media identity, content verification, dependency and durability checks.
- Every release must match its exact checked commit. Do not equate green tests for extracted modules with acceptance of the full installed application.
- Integrate with the existing JoData scheduler and catalog; avoid duplicate infrastructure.

- Application CI runs ci/run_runtime_tests.py in a synthetic site. Keep host acceptance reports and configuration outside Git; never count synthetic tests as hardware or live deletion approval.
- Keep runtime source synchronized with the exact installed release manifest. No live execution of legacy hardware helpers from CI.

## Retention and storage relief

- Minimize redundant full copies. Prefer incremental, content-deduplicated backups and bounded history justified by recovery needs. Do not copy backups again without a concrete recovery benefit.
- Target policy by data class: personal photos and documents retain the original and two independent backups; music and video retain the best verified version and one independent backup; versioned source retains the working copy and exact remote Git history, with private/unversioned state backed up separately. Do not treat Git as a backup of uncommitted state.
- Keep a current consistent database backup and a justified, bounded version history. Obsolete raw exports are review candidates, not permanent required full copies. Protect current and in-flight snapshots, referenced objects, manifests, receipts, dependencies and the only recoverable historical copy.
- Rebuildable caches need no backup. Keep old development packages only for an identified release, rollback or reproduction need. Temporary recovery clients are not permanent backup destinations.
- For routine retirement of a redundant copy, reuse an exact verified independent backup and suitable existing restore evidence when the external identity and key accessibility remain established. Freshly check candidate content/identity, dependencies and required remaining copies. Do not create a new full backup or require another computer merely to duplicate valid evidence. If identity, recovery or reference evidence is missing, retain the affected copy.
- Initial recovery qualification, critical system migration, loss-of-host and key-recovery tests remain separately required when applicable. This policy does not waive existing critical recovery gates, replace any local media/health/approval or executor checks, grant deletion, or permit deleting the only recoverable version. Any change to runtime copy-count, retention or deletion rules needs its own tested implementation and exact local approval. Keep the existing scheduler; no parallel cleanup engine.
