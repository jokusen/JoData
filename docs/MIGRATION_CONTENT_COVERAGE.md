# Migration content coverage (read-only)
The existing duplicate-search SHA-256 task keeps its collision and per-file limits.
The additional bounded migration task uses the same scheduler, owner/catalog
locks and SQLite catalog. Its initial source is the registered WD30_RO role.
It requires the established passive health, resource and competing workload
checks plus the actual read-only mount identity. It grants no data operation.

Files over 2 GiB are visited first, then all remaining catalog entries including
zero-length and size-unique files. A valid existing whole-file SHA-256 cache is
reused with the original metadata and freshness checks. Otherwise files up to
16 MiB receive the conventional SHA-256. Larger files (up to 256 GiB) receive
ordered SHA-256 hashes of every 16 MiB block, including the final short block.
The manifest hash binds format, block size, total size and ordered block hashes.
It is **not the conventional SHA-256 of the entire file**, and is never placed
in the conventional full_sha256 column. It does not by itself establish
equivalence to a conventional hash on another medium.

The new table in the existing catalog stores block proofs and their checkpoint
digest, not file data. Per tick: 128 MiB default attempted reads, up to 512 MiB only at low
pressure (see MIGRATION_IDLE_WINDOWS.md), 32 paths and 25 seconds of
cooperative reading. A kernel-blocked read cannot be preempted
by a Python time check; the existing outer service timeout still applies.
Completed blocks are committed individually. Interrupted blocks are retried.
A changed path/file identity, mount instance, boot or volume invalidates
resumption. A new inventory generation resets the scan cursor, but existing
blocks for an unchanged file in the same read-only mount can be reused after
checking its current catalog entry and physical identity. There is no
cryptographic protection against a malicious writer of the catalog itself.
The checkpoint digest detects accidental inconsistent records only.

The job ends in WAIT_PROOF for coverage review, not a backup or migration
success. Partial inventory, file errors, unexamined files, mount changes and
oversize files are not ignored as success. Coverage counters are historical
observations of this pass, not atomic full-volume attestations. No automatic
deletion, copy, format, mount or approval is provided. Before migrating,
reconcile full path/metadata coverage, independent verified destination copies
and restore evidence. Comparing block manifests on other media and a separate
physical acceptance are future work.
