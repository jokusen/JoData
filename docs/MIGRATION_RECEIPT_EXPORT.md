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
