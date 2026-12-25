# Migration receipt export

A bounded canonical JSON snapshot of the two existing migration proof tables,
taken in a single read-only SQLite transaction. Validates every block and
manifest digest and the original binding; keeps the previous and current
tables separate. An isolated in-memory roundtrip checks every exported row.
Maximum 8 MiB and 2048 rows per table. This is diagnostic evidence, not a
full catalog backup, source verification, restore authorization or data-copy
approval. All exported rows remain historical until independently revalidated.

Never commit the export to Git, log its private paths, or upload it in
plaintext. Reuse an approved client-side encrypted archive and independent
download/decrypt verification. Existing capacity and key custody requirements
remain; no new scheduler, credentials, or automatic import. Production
automation needs an explicitly enrolled encryption recipient with separately
held recovery key, or the existing locally confirmed passphrase procedure.

## Public-key preparation

The portable sealing helper uses GnuPG with a temporary public-only keyring,
an exact enrolled primary and encryption-key fingerprint, and a pinned hash
of the armored public certificate. No secret-key import, key generation,
passphrase storage, live upload or scheduler registration is implemented here.
Enrollment must independently prove recovery on a separate owner-controlled
machine before the local policy may assert offline key custody. This boolean
is a caller contract, not evidence on its own. Never create production
private keys on the backup host. Expired/revoked/ambiguous keys fail closed.
Use the existing approved cloud scratch and Drive transport for the eventual
integration; do not bypass admission or repeat an uncertain upload.
Ciphertext readback is not a successful decryption. Keep the two statuses
separate and periodically verify actual recovery with the offline key.
No automatic import to the live catalog, no data operation authority.

A deterministic generation identifier binds the exact table content, source
commit and pinned encryption certificate while excluding capture time.
It supports future immutable-transfer reconciliation and avoids naming a
new generation merely because the same snapshot was captured again.
It is not proof of an existing remote object; verify the remote identity
and ciphertext independently before accepting or skipping any transfer.

## Existing Drive transport integration candidate

The sealed-pack adapter creates an immutable standard JoData CAS pack
containing exactly one ciphertext object. It reuses the established
owner-only Drive upload/download and pack-restore code. The complete
generation, recipient, ciphertext digest and pack digest are pinned;
unchanged generations reuse the same random ciphertext instead of
re-encrypting on retry. Both preparation and transfer require the caller's
existing admission (conservative 128 MiB peak). The eventual owner job
must persist the prepared pin and transfer intent before invoking upload,
retain uncertain intents, reconcile independently and apply retention
only under existing approval rules. No production job is registered.
The pack's restore proof verifies ciphertext bytes, not plaintext recovery;
the returned receipt explicitly separates those statuses. The same
owner-lock, key enrollment, storage qualification and offline restore
gates remain mandatory.
