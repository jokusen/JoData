# Cooperative analysis scheduling
Legacy SHA-256 and content classification now observe the existing memory,
load and full I/O PSI admission rule before catalog access and before starting
file reads. A pause preserves the cursor and completed work. This does not
interrupt an already running read or parser; existing operation budgets and
outer service timeout remain. Unknown I/O pressure waits fail closed.
Daily metrics account for completed sequential cursor progress before a
resource pause without recounting completed prior cycles.

The registered migration coverage task changes from priority 4 to priority 2.
The existing aging rule and absolute priority-zero safety checks are unchanged,
so long-overdue work remains eligible. No additional workers, timers, retries,
hardware access, approval or deletion authority are added. Existing 300s
resource retry and backup capacity backoff stay unchanged. Neither the global
JoTasks workload guard nor the migration-specific read/health gates change.

This is a candidate for live measurement, not a guarantee of higher throughput.
The hard backup capacity wait is a separate storage constraint, not resolved
by this scheduling change. After installation, compare actual completed
migration blocks and legacy progress across equivalent intervals; do not lower
the existing PSI threshold merely to increase the observed throughput.
