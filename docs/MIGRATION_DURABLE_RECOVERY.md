# Migration recovery and historical receipts

A reboot or mount change invalidates current block coverage. A read-only
filesystem mount alone does not establish that the underlying device was
unchanged while the mount was absent. Do not waive this check on the basis
of matching size, timestamps, serial or a sampled fingerprint.

Keep the immediately previous valid checkpoint for each path in a separate
table of the existing catalog. Its original binding, block hashes and
manifest/checkpoint digests are retained. Historical records are never read
by the current proof loader. Archiving and the first replacement checkpoint
are one SQLite transaction. Invalid historical receipts block that file
instead of being silently overwritten. Subsequent replacements retain one
previous receipt per path, not an unlimited revision history. The existing
SQLite catalog durability settings remain unchanged; this is not a backup
of the catalog or proof against a failing storage device.

A transient OSError during a file content read leaves its cursor unchanged.
The ordinary resource wait applies. Up to three read failures per file and
scan are tracked; on the third failure the file is counted as blocked and
the scan can continue with other files. The retry state is reset with a
changed scope or mount epoch, or after successful completion of a file.
Cooperative timeouts retain their existing handling. A failed checkpoint
write must not consume the file cursor or claim new committed bytes.
SQLite transaction exceptions retain existing scheduler retry handling.
The coverage review remains mandatory, with blocked files unresolved.

This change does not avoid full source revalidation after a reboot, grant
copy/delete authority, qualify a destination, or guarantee that interrupted
hardware writes reached durable storage. A trusted immutable source or a
separately verified independent destination is required for stronger
cross-reboot guarantees. Reuse historical evidence for comparison, never
as fresh verification. No hardware configuration, scheduler limits or
additional worker changes.
