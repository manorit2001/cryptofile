# Ciphertext redundancy and recovery

These are opt-in library operations. The caller owns scheduling, trusted inventories,
review decisions and independent backups. Use private store directories.

## Protect and restore

1. Verify a snapshot and collect its unique encrypted object IDs, including file
   manifests, chunks and snapshot objects. Save repository headers separately. Pass groups of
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
   `Repository::backup` also copies registered stripes, their `.stripe` references,
   revision references and the repository header. Check that the expected layout
   IDs are present: a missing reference is invisible to a directory scan.
   Another directory on the same disk cannot survive loss of the device.
4. Run `repair(source, target, key, layout_id)` into a separate staging store.
   A 10+2 stripe tolerates any two missing or corrupt data/parity shards.
   A layout is outside that budget. If it is lost or damaged, use
   `repair_with_layout(source, layouts, target, key, layout_id)` with an
   independent store populated earlier by `mirror(source, layouts, &[layout_id])`.
   `repo.repair_with_layout(&layouts, &target, layout_id)` exposes this operation
   using the repository key. With the offline CLI, pass the recovery secret on
   standard input as for `repair` and run
   `vault repair-from PRIMARY BACKUP STAGE LAYOUT_ID [LAYOUT_ID ...]`.
   The primary must still open. `BACKUP` can be a full backup or a directory
   containing the saved encrypted layouts named by their IDs.
   Only the layout comes from that store. Losing every copy of the layout
   prevents parity recovery; losing more shards than the stripe covers requires
   another copy of the missing data. Keep both inputs separate from staging.
   Recovery checks every reconstructed digest before writing. Existing objects
   must match; no operation replaces them. An I/O failure may leave a verified
   subset. Retry with a clean target if a destination object is damaged.
5. A repaired stripe contains objects only. Collect every stripe needed by the
   snapshot and supply trusted references, the header and recovery credentials.
   Restore the chosen previous file versions from the staged store and verify
   their AEAD tags and expected generations. Compare snapshot history against
   independent checkpoints before accepting a head: an older valid layout alone
   cannot prove freshness. Record the time of a successful offline restore drill.

## Operating policy

- `scrub_due` uses seconds and suggests weekly checks while charging. `scrub`
  lists missing, unreadable or digest-mismatched IDs. `health` includes the
  checked count and caller-recorded last successful restore drill. A clean scan
  covers only the supplied inventory. It cannot verify key availability.
- `repo.protection_bytes(snapshot, percent)` sums the parity and encrypted
  layout byte bounds over the same groups of ten verified objects as
  `repo.protect`. For a single verified group use the lower-level
  `protection_bytes(store, ids, percent)`; it checks lengths only.
- Before writing any enabled stripe, `repo.protect` checks that the estimated
  writes leave 10% of the volume free. A failed measurement stops protection.
  Unix hosts including Android use `statvfs`. Windows uses
  Windows PowerShell `Get-Volume` on the repository lock file. Applications can
  supply their own volume query with `repo.protect_with_capacity`; the callback
  receives the repository path and returns total and available bytes under the
  writer lock. Disabled parity skips the query.
- This preflight does not reserve space. Budget separately for allocation
  overhead, references, temporary files, staging and mirrors. Concurrent writes
  and quotas may still cause a partial operation. No eviction occurs.
- `parity_bytes(largest_ciphertext_bytes, shard_count)` covers parity alone.
  One small final group still needs at least one shard when enabled. A 4 MiB
  chunk grouped with tiny manifests makes every parity shard roughly 4 MiB.
  The codec holds a whole padded stripe plus working buffers in memory. Use
  smaller groups on constrained devices. Files span chunks and may span stripes;
  the current 16-chunk (64 MiB) file limit still applies.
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

Run `cargo test -p vault-core redundancy` and `cargo test -p vault-core --test parity` for erasure, offline recovery and policy checks.
