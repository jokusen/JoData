# Migration idle windows
The existing owner-locked single worker offers a preferred migration claim
when its established memory/load/IO gate is open. The ordinary preference is one in three total claims, with the productive
pause exception described below; priority-zero jobs
always win, and normal aged ordering remains for all other claims. No second
worker, new timer, or direct dispatch. An exact IO_PRESSURE wait can be
reconsidered after 60 seconds rather than the ordinary 300 seconds, only
through such an opportunity. A productive exact IO_PRESSURE pause (fresh timing confirms successfully
committed blocks) may instead be reconsidered after 20 seconds. Where other
nonzero work is due, an ordinary nonzero claim must have intervened and the
total claim count must be even. A priority-zero safety claim does not count
as the intervening ordinary job. With no competing job, claim parity does
not prevent a productive early resume. Zero-progress or invalid timing
uses the original 60-second/one-in-three policy. Other waits and
authorization states are not advanced early. This changes scheduling only,
not IO, workload, health or proof admission. The migration dispatch still verifies workload, health, media,
read-only mount and IO admission before reading and between blocks.

The default byte budget is 128 MiB. A low full-PSI snapshot (avg10 <=0.5,
avg60 <=1) allows 256 MiB; very low pressure (avg10 <=0.15, avg60 <=0.5)
allows 512 MiB. Unknown or invalid snapshots use the default. The existing
25-second cooperative deadline, 16 MiB blocks, per-block admission, checkpoint
identity and service timeout remain. This is a byte ceiling, not a required
read amount, and no existing IO admission threshold has been raised.

Only repeated exact backup-store capacity waits extend from the previous
300/900/1800 seconds to 300/900/1800/3600 seconds. A changed reason or completed
job resets the streak. No store capacity increase or data deletion. Capacity
recovery may therefore be noticed up to an hour later, plus ordinary queue
latency. Transport-cache recovery and independent safety checks retain their
existing scheduling.

All results are fixture results until exact-release deployment and live
comparison. These changes do not qualify a storage destination or permit
formatting, copying or deleting user data.
