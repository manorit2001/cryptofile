# Experimental Drive replication

`vault_core::sync` is a blocking, single-writer library. Use synthetic data and a
private persistent Store directory, separate for each vault and Drive account.
The caller must authenticate the snapshot, its complete dependency list and the
remote ID mapping independently. Drive names, listings and queue state establish
neither authority nor freshness. A snapshot here is an encrypted Store object.

## API

1. `Queue::open(&store)` takes an exclusive file lock. `publish(&ids, snapshot)`
   appends an offline upload batch. Include the full set of required ciphertext
   objects (including manifests). The queue deduplicates uploads and puts the
   snapshot last. `fetch(&[(id, drive_file_id)])` queues downloads in caller order.
   `pending()` counts queued transfers, including the current one.
2. When online, create `Drive::new(access_token)` with a short-lived OAuth token
   from platform storage. Run `queue.step(&drive, |id| ...)` on a worker thread
   until `Ok(None)` or an error. Each `Ok(Some(id))` retires one job. The callback
   supplies `Some([u8; 32])` with the actual Store key for a download when unlocked,
   or `None` while locked. A manifest can require a different key from its chunks.
   Reads check the ciphertext size, prefix and BLAKE3 digest. Downloads publish
   without overwriting existing files, then call `Store::get` when a key is
   supplied. An AEAD failure leaves the digest-matched file and the job in place.
3. `remote_id(id)` returns the recorded Drive file ID. This is a local record of
   prior transfers, not a current cloud inventory. An existing verified local
   download target skips network access. There is no remote deletion or eviction.
4. Call `coverage(&store, snapshot, &ids, key_lookup)` offline, including after
   restart. It reopens and authenticates each distinct object plus the snapshot.
   `verified_bytes` counts encoded bytes; `pending` lists IDs with error kinds
   (including `PermissionDenied` for unavailable keys). Only an empty list for a
   complete, trusted set establishes object coverage at that instant. Separately
   verify signatures, checkpoints, file layout and restorability. Persist or
   display the report's snapshot ID and errors in the caller.

## Failure handling

`replication-v1.json` stores the FIFO, completed mappings, generated Drive IDs and
resumable session URLs. Protect these URLs as credentials. The queue stores no
OAuth token or vault key. State changes use same-directory temporary files,
file sync, atomic replacement and Unix directory sync. Reopen after any local
I/O error and re-enqueue unacknowledged batches. A corrupt state file prevents
the queue from opening; preserve it for investigation. Interrupted local edits before
queueing require reconciliation with the caller's snapshot history.

Drive uploads reserve an ID before initiation, checkpoint the session before
sending bytes and probe the committed offset after interruption. An expired
session restarts with the same ID. On a create conflict the client downloads
and checks the existing ciphertext before acknowledging it. Redirects are off;
session URLs must use the configured Google origin and upload path. Downloads
resume with a byte range within a step; after restart they begin the current
object again (at most 4 MiB plus framing).

A step retries transport errors, rate limits, 408 and 5xx twice with 250/500 ms
backoff and a 60-second per-request timeout. `RetryAfter` passes a 429/503
server delay to the scheduler. Stop on `Transient` exhaustion, refresh credentials
on `Unauthorized`, resolve `Quota` before retrying, and investigate `Http(status)`,
`InvalidResponse` or `Corrupt`. Errors block the FIFO so a failed dependency
cannot be skipped. Disconnect by dropping the Drive client and revoking credentials;
local data stays in place.

## Remaining gates

`cargo test sync` uses a loopback mock and synthetic keys. Live `drive.file`
OAuth, token refresh/revocation, cross-client visibility, session URL compatibility
and provider-specific error behavior remain untested. The app must bind account
identity, exchange authenticated mappings and heads, reconcile missing remote
objects, enforce conflict and rollback policy, and schedule retries. Still needed:
platform power-loss tests, low-space warnings, network/charging controls, selective
sync UI, and a complete offline restore drill on a fresh device. The JSON queue
rewrites its full state per checkpoint; measure it before large deployments.
