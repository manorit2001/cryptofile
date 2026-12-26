# Ciphertext redundancy and recovery

These are opt-in library operations. The caller owns scheduling, trusted inventories,
review decisions and independent backups. Use private store directories.

## Protect and restore

1. Verify a snapshot and collect its unique encrypted object IDs, including file
   manifests, chunks, snapshot objects and any encrypted headers. Pass groups of
   1–20 similarly sized objects to `protect(store, key, ids, percent)`. Use a
   recoverable random 32-byte secret. Zero disables parity and returns `None`.
   Try 10%, 20%, 50% or any integer through 100%. The shard count rounds up.
2. Save each returned layout ID in authenticated recovery metadata. Keep an
   independent copy of the encrypted layout object itself: it is required to
   reconstruct the stripe. `inventory(store, key, layout_id)` authenticates the
   layout and lists data, parity and layout IDs. Object order, original lengths
   and BLAKE3 digests are bound by the encrypted layout. Parity is computed on
   ciphertext zero-padded to the next even stripe width with `reed-solomon-simd`, carries a format prefix and is stored by digest.
3. Use `mirror(source, target, ids)` for a full copy to an independently
   controlled offline disk. Include all historical inventories. Verify the copy,
   disconnect it, and keep recovery keys, repository references and trusted
   checkpoints separately. The object copier does not export those references.
   Another directory on the same disk cannot survive loss of the device.
4. Run `repair(source, target, key, layout_id)` into a separate staging store.
   A 10+2 stripe tolerates any two missing or corrupt data/parity shards.
   Recovery checks every reconstructed digest before writing. Existing objects
   must match; no operation replaces them. An I/O failure may leave a verified
   subset. Retry with a clean target if a destination object is damaged.
5. Restore the chosen previous file versions from the staged store and verify
   their AEAD tags and expected generations. Compare snapshot history against
   independent checkpoints before accepting a head: an older valid layout alone
   cannot prove freshness. Record the time of a successful offline restore drill.

## Operating policy

- `scrub_due` uses seconds and suggests weekly checks while charging. `scrub`
  lists missing, unreadable or digest-mismatched IDs. `health` includes the
  checked count and caller-recorded last successful restore drill. A clean scan
  covers only the supplied inventory. It cannot verify key availability.
- Estimate each stripe with `parity_bytes(largest_ciphertext_bytes, shard_count)`.
  Add layout storage, temporary space and any mirror separately. `space_available`
  checks a 10% free-space reserve. A full stripe is processed in memory; use
  smaller groups on constrained devices. No eviction occurs.
- `retention_targets` selects the newest snapshot in each of 30 daily, 12 weekly
  and 12 monthly buckets for restore drills. Supply newest-first history and
  stable calendar bucket numbers spanning years. Retain all snapshots. Any future
  pruning requires reviewed reachability, an independent backup and administrator
  confirmation, and must stay disabled during sync or suspected compromise.
- Before publication, pass rolling counts to `pause_publication`: distinct
  existing files changed in ten minutes, measured against the starting file
  count, and deletion requests in one minute. Pause for review above 5% or above
  20 deletions. Initial imports bypass only the percentage test. Preserve prior
  heads. Callers must track events and enforce the pause across restarts.

Run `cargo test redundancy` for erasure, offline recovery and policy checks.
