# Migration phase timing
The normal migration job records bounded, current-slot aggregate durations
using a monotonic clock. The existing job progress and systemd journal contain
only fixed phase names, call counts, total/max microseconds and byte/block
counts. No paths, device IDs, hashes, extra worker, database or log file.

Measurements cover workload, memory/CPU, PSI and health checks, actual
medium/epoch checks, catalog open and selection, file identity, cached hash and
checkpoint lookup, whole/block read plus hash, and checkpoint commit. Existing
claim/final report durations and slot duration (after registration and the
window check through the final report) accompany the normal journal event.
Imports, uninstrumented overhead and kernel waits outside measured calls can
contribute to elapsed time. The phases are elapsed wall time, not CPU time
or disk latency. File data may be in the OS cache.

Read bytes count successful completed read calls, including a read that is
subsequently rejected by an identity or commit failure. Committed bytes/blocks
count only successful return from the existing commit functions. Reusing an
old proof does not count as a new read. Interrupted/failed calls have timings
but do not count as completed bytes. Each dispatch starts fresh; an exception
before the dispatcher returns cannot reuse old timing. A killed worker may
not emit the final event.

No change to the owner lock, file/volume identity, per-block admission,
existing 25s limit, adaptive byte ceilings, scheduling or proof semantics.
Timing is evidence for later optimization, not authority to change media,
migrate, delete or disable any check. Compare actual production slots across
similar workloads; don't infer physical disk throughput from cache hits.
