# V7 HDD role integration (development candidate)

V7 adds an opt-in physically bounded backup store (100 GiB) and separate
scratch filesystem (16 GiB) to the existing JoData scheduler. Existing
catalog, duplicate handling, media review and capacity polling are retained.
The normal SSD mode remains unchanged when no activation latch exists.
No additional scheduler, service, or cleanup permission is introduced.

## Private activation contract

The root-controlled activation directory and boot receipt are required for
HDD mode. Neither an available mount nor a successful CI result enables it.
The existing activation schema now additionally requires a layout object:
outer_uuid, outer_serial, backing_directory (relative to the outer mount),
store_uuid, scratch_uuid, and legacy_store. The top-level copy/frozen
manifest SHA-256 values, owner approval, legacy index SHA-256, generation
and five prerequisite proof hashes remain mandatory. All actual device
identities and manifest hashes stay outside this repository.

The root-controlled activation document's exact digest is bound to the
current boot receipt, mount namespace and live device observations. The
root observer also checks loop backing inode uniqueness, allocation and
physical device separation. A missing or invalid receipt after an activation
latch exists blocks the operation; no automatic fallback to the SSD store.
The configured legacy store must match the existing worker home.

The older host-specific V7 provisioning tools must be adapted and independently
reviewed against this contract before any activation. This document and the
portable tests are not activation instructions or a grant.

## Remaining acceptance

A permanent target must be an independently qualified internal storage
device. The earlier temporary external staging layout is not a permanent
target. Do not reuse its historical approval, identity, copy manifest or
activation receipt for a different device. Before selecting a replacement,
verify physical identity, health, capacity, independent source recovery,
existing data ownership and operator-approved role. Existing hardware
and data-operation gates remain mandatory. The portable observer now
requires a direct ATA partition on a non-hotplug SATA disk and a different
physical system disk. USB, unknown transport and ambiguous parents fail
closed. This is a conservative software admission, not proof of actual
physical placement, health or write approval. Other internal transport
classes need a separately qualified extension; none are silently accepted.

- Independent recovery on another host, including offline key verification.
- Resolve previously observed physical USB resets.
- Reconcile source and destination against a fresh frozen manifest.
- Exact release CI, root/boot/namespace checks, rollback and bounded live pilot.
- Review current-generation database and Git archive coverage. Large WAL
  captures still require a separately qualified host admission path.
- Separate approval of the productive switch and any future source retirement.

The current candidate does not change mounts, devices, root configuration,
existing private reports or user data. Tests use synthetic site identities,
temporary files and mocked mount observations; they are not physical proof.
