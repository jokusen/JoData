# Persistent maintenance entry guard (development candidate)

The existing scheduler CLI checks the root-protected
`/etc/jodata-v7-maintenance/blocked` marker before importing producer modules,
and repeats the check while holding the existing owner lock. No marker or
root file is created by the CLI. Missing marker in an otherwise trusted
layout means normal operation; an existing object, even a dangling link,
blocks entry. Untrusted ancestors or inaccessible state block entry too.

All regular CLI actions (tick, group/targeted wake, four approve operations,
status and search) now use the same lock for their complete operation.
No truncation, symbolic-link following, hard-linked lock or replacement of
an established missing lock. A new lock is permitted only during bootstrap
without the established queue file. The report directory must be private
and owner-owned. A busy tick/wake is a non-advancing no-op; the normal
scheduler schedule remains intact. Explicit approvals and read requests
return temporary failure (75) instead of indicating success without work.
An active or uncertain maintenance marker returns 75 for every action.

The root-side maintenance procedure must hold this same exact lock when
publishing or retiring the marker. It must also ensure full service/producer
quiescence and cover the existing status-server entry point using the six
verified persistent systemd conditions. The scheduler guard is not a
sandbox against arbitrary direct Python imports, a malicious owner or
root actions outside the agreed protocol. Library imports used by tests
are deliberately unchanged. No maintenance marker, service drop-in, new
service, timer, queue or grant is installed by this patch.

This software change is a prerequisite, not acceptance of the actual
maintenance barrier. Before mixed-source replacement, the approved live
barrier must be independently verified, all producer paths covered and
the freeze/restore/release gates satisfied. Do not remove individual
service conditions during an incomplete transaction. Actual reboot,
crash durability, and final release/rollback acceptance remain separate.
The tests use disposable owner locks and simulated root path observations.
