# JoData

**Licensing:** New own contributions follow the [reciprocal licensing policy](LICENSING.md); existing MIT releases and third-party rights remain intact.

Open-source modules for data inventory, duplicate discovery and storage organisation within the Jo-System.

**Development status:** portable core and application source, including the worker scheduler and local adapter implementations. Real site configuration, historical host reports, deployment grants, hardware state and unrelated legacy one-off scripts are intentionally excluded. This is not a pre-authorized production installation.

## Retention policy

See [the JoData guardrails](AGENTS.md#retention-and-storage-relief) for data-class backup targets, bounded version history and reuse of verified recovery evidence. These are policy targets, not a claim that automatic retention is implemented or a grant to remove data.

## Run the tests

Core: Python 3.11 or newer; standard library only.

    python3 -m unittest discover -s tests -v

The application integration suite uses a temporary Linux site with seven synthetic storage roles. It requires Pillow, Poppler, Tesseract English, FFmpeg and DejaVu Sans. On a suitable Linux development or hosted CI environment:

    python3 -B ci/run_runtime_tests.py

The portable application test count is asserted by `ci/run_runtime_tests.py` and reported by CI. The 27 original host-evidence checks (including real OCR and historical storage reports) remain separate local acceptance requirements. The test runner checks parent-process external command and network audit events; it is not an OS-level security sandbox.

`runtime/` is the canonical portable application source. The test runner stages the core package under the existing runtime name `jodata_core` to avoid its historical `jodata.py` module name collision. The worker must not be started against actual disks from the synthetic site. Historical hardware and cleanup helpers are included only where required by the existing software test or release scope; do not invoke them on real hardware without a separate approved local procedure. No real grants are included.


## Current modules

- `jodata.duplicate_pages`: a bounded priority pass followed by a keyset sweep of exact hash groups in a SQLite catalog. Distinct inodes are counted; aliases alone are not duplicate groups. The SQL fragment is trusted caller code, not an external input. The cursor is planning state only.
- `jodata.recovery_plan`: validates a separately pinned recovery manifest against the original intent records supplied by a trusted local adapter. It does not grant authorization, execute deletion or change files.

- `jodata.reference_checks`: bounded, read-only reference scans with explicit caller-provided roots, suffix policy, database path and budgets. Includes fresh proof and current-identity checks; a proof covers only the configured scope.

- `jodata.execution`: journaled retirement through a trusted local adapter, including fresh content and reference checks, durable intent and result records, and explicit handling of interrupted attempts. It is not a standalone cleanup command. The adapter supplies the authenticated approval, independent media, health and scoped-directory proofs.

- `jodata.manifest`: exact hash-bound batch manifest validation with caller-supplied source roots, keeper roles and limits.
- `jodata.file_proof`: read-only scoped file digests, mount identity checks and independent-device verification.
- `jodata.approval_io`: private, exclusive grant and journal IO; registration requires explicit operator authority and the owner lock.

- `jodata.site_config`: validates a private, owner-only site policy file in the existing protected reports directory (`berichte/site-config.local.json`). Concrete paths, device IDs and historical grant identities are never part of the repository. No defaults on missing configuration, no authorization issued by loading it. Schema v2 also validates worker paths, registered device identities, passive health log names, catalog scopes and existing manifest bindings. The policy values themselves remain private.

The synthetic worker policy in tests/worker_fixture.py provides all seven fixture roles below a temporary directory, including read-only role labels, passive health log names and synthetic manifest bindings. It is not a live configuration or a grant. Historical host reports and real OCR image checks remain separate local acceptance evidence.

All test fixtures are synthetic. Hash equality is evidence of content identity, not permission to remove any copy. Deployment requires separate local checks of file identity, references, independent keepers, health and explicit authority.

Machine-specific configuration, file catalogs, backups, logs, credentials and raw data remain outside this repository. No hardware access or live deletion occurs in CI.

Existing project overview: https://github.com/jokusen/Jo-System

Pre-transition code: MIT. New own contributions: see [LICENSING.md](LICENSING.md).
