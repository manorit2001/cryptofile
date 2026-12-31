# Experimental Drive replication

### Discoverable hardware vaults

A successful native replica sync publishes the signed hardware header under
`cf-header-v1-<vault ID>-<header digest>` and checks its readback. Sync an
older vault once from a trusted device to add this file. Snapshot-only exports
and older Drive copies may still require pairing. Drive can see the vault ID,
credential IDs, public keys, slot configuration and epoch. The header wraps the
secret keys. File contents, filenames and history remain encrypted. No backup
verification receipt is uploaded by this step.

On a fresh device without a checkpoint, Drive is trusted for completeness and
freshness only. A missing newer history cannot be detected on that first open.
The credential and signed history must still verify. Existing local checkpoints
must never be replaced through discovery.


`vault_core::sync` is a blocking, single-writer library. Use synthetic data and a
private persistent Store directory, separate for each vault and Drive account.
The caller must authenticate the snapshot, its complete dependency list and the
remote ID mapping independently. Drive names, listings and queue state establish
neither authority nor freshness. A snapshot here is an encrypted Store object.

## Repository foreground sync

`Repository::sync_drive(snapshot, token, check)` validates the local signed history,
conflict and bulk-review guards, and all snapshot dependencies before queueing.
It binds a previously unbound queue to the token's Drive permission ID, so callers
must have the user confirm the selected account before the first call. Every call
checks the account and advances at most 64 transfers; repeat while the returned
pending count is nonzero. `check` can cancel before queueing and before transfer;
it cannot interrupt a request already in progress. Unrelated queued work blocks
the operation rather than bypassing its review. The writer lock is held through
the foreground request.

The manual upload does not discover or authenticate remote heads, detect changes made by other
clients, or reconcile completed mappings. A zero pending count is not evidence of
remote coverage, freshness, or absence of conflicts. Exchange trusted heads and
inventory independently and reconcile remote objects before relying on them.

## Native two-way sync (experimental)

### Open the same vault on another device

1. Sync the original vault with a version that publishes the wrapped header.
2. Choose **Open from Google Drive** on the new device. Use a new folder on
   desktop or the empty private vault location on mobile. Sign in to the same
   account, select the vault ID and use the enrolled primary credential.
3. After the verified download, connect Drive for ongoing native sync. If a
   second key is enrolled, verify a fresh backup before editing or syncing.

Folder IDs help locate candidates. The app verifies the signed header,
credential and signed history before creating a local checkpoint. Conflicting
heads block setup. On first open, Drive is trusted to show all current revisions:
if it hides a newer one, an older valid history can appear current. Existing
checkpoints retain rollback protection. For an independent starting version,
use the owner-assisted option below.

If native **Open from Google Drive** stops, sign in to the same account, select the
same vault and authenticate again at the same destination. Setup lists the
inventory again and checks each saved ciphertext against its signed object ID.
Only complete objects can be reused; an interrupted object starts over. A
private `.cryptofile-resume-*` directory beside the destination can temporarily
use up to another copy of the encrypted inventory. Setup prunes obsolete entries
on retry and clears the cache before final verification and checkpoint creation,
both best effort. If staging runs out of space, setup clears the cache, retries
the write once and continues without caching. A failure after cleanup requires
downloading the objects again. If you abandon
setup, you can delete this directory while setup is stopped. This cache does
not apply to owner-assisted pairing or single-snapshot recovery.

#### Pair with another device

1. On the unlocked owner device, finish two-way sync with one current version.
   In **Google Drive**, choose **Add device** and authorize with an enrolled
   credential. Keep this device unlocked.
2. On the new device choose **Open from Google Drive**. On desktop choose a
   new local folder. On mobile the app uses its empty private vault location.
   Sign in to the same Google account and choose **Pair with another device**.
   Start only one pairing at a time.
3. Choose **Check for device** on the owner. Compare all six groups on the
   two screens. Cancel if any group differs or either screen is unavailable.
   Confirm the match on the owner first, then on the new device. Use the
   original primary credential there. Both devices need compatible credentials,
   transports and app builds with Drive enabled. Accept the invitation within ten
   minutes. The download can finish later. Locking cancels setup.
4. The new device verifies and opens the full history, including deleted files.
   Connect Drive separately to enable ongoing sync. With a second hardware
   key, verify a fresh backup on the new device before editing or syncing.

The comparison authenticates an ephemeral X25519 exchange bound to the Drive
account and both device keys. The owner sends the wrapped header, its hash,
the current head and the matching announcement digest in an encrypted message.
Drive can hide or replay files. The comparison and live owner approval establish
which version to use at approval time; they cannot establish whether another
copy has unpublished edits. The new device verifies the signed announcement,
all dependencies and ancestry before publishing its checkpoint and header.
The setup sign-in grants no ongoing sync access to the app. Public pairing
messages and an encrypted invitation can remain in Drive after setup; the
session keys are never saved. A Drive login alone cannot unlock the vault.

The existing manual desktop workflow remains available: make a separate full
backup and register the copy with the primary credential and the current header
fingerprint and sole head ID obtained independently from the owner. Keep the
original backup separate. Both workflows refuse existing checkpoints.

### Sync enrolled copies

Open **Google Drive**, connect the same Google account on each
enrolled copy and explicitly start two-way sync. Native uploads go into a Drive
folder keyed to the vault, so copies of one vault share a folder and different
vaults are kept separate. Existing objects are left in place and remain usable
for recovery. The first check runs immediately; use
**Sync now** to push and pull manually, including on battery. This shares **all
history**, including deleted content. A hardware authorization opens the session.
On desktop, automatic checks are attempted after saves and every two minutes while
unlocked, when AC power is confirmed on Windows, Linux or macOS. Battery or
unknown power skips automatic checks. Mobile uses manual checks. Eligibility
also requires a hardware-unlocked owner, any required current-header backup
drill, and no blocking edit or review. Confirm the selected account. Drive
access does not replace the primary credential: losing it
without a backup key or offline recovery key permanently prevents unlock.

Before adding either fallback key, sync existing copies and stop sync. Adding a key
changes the header: make a fresh backup, complete a fresh drill if a second hardware
key is enrolled, and re-enroll other syncing copies from the new header.

Checks skip busy periods and do not extend the inactivity timer. Lock or stop
ends the session; an in-flight request may finish. Conflicts or bulk-change
protection stop sync and lock the vault for review. Review replacements and
deletions, verify the selected current version and explicitly approve it in the
sync confirmation dialog when needed. Approval applies only to that exact head for
this session. A single replacement can trigger the 5% threshold in small vaults.
There is no background service or sync while locked or closed.

Each announcement is a signed inventory bound to the vault header and encrypted
as a vault chunk. Incoming branches require complete, verified ancestry before
publication. Concurrent edits retain separate heads; unlock to review and resolve
them. A provider can hide announcements or delete objects. Check backup coverage
separately. A failed check stops the session and locks the vault; unlock and
restart after addressing the error.
The implementation limits history to 4,096 snapshots and each announcement to
one 4 MiB plaintext chunk. Large histories require repeated reads and verification.

## Paired browser sync (localhost)

After a full sync, another check of the same pinned revision during the same
unlocked session verifies the signed announcements, history, and presence of
all expected object names. It skips downloading unchanged file data. This
check cannot detect changes to the bytes behind an unchanged name. Downloads
still verify content, and the first sync after unlocking again checks all
objects. New revisions and uploads retain full verification and readback.

## Optional maintenance after a Windows save

Make the first upload manually to bind the Drive account. Session switches allow
one foreground upload batch and/or a weekly integrity scan on the normal refresh
following a local edit. Both require AC power at request start, a hardware owner,
a matching header, any required current-header backup drill and one current head.
Unknown power
status skips the work. The upload cannot bind a new account. A failure does not
undo the local edit. Finish pending transfers manually before editing again;
queued work for another version blocks publication. Locking ends the opt-in.
There is no timer, wakeup or unattended hardware prompt.

## Recover one version on another Windows PC

1. Upload the selected version, finish the queue, then download and verify the
   remote objects. Save its recovery inventory outside the vault. Treat it as
   private: it contains a wrapped header and the encrypted object IDs. Store its
   fingerprint separately on a trusted channel. Repeat for each version you need.
2. On the other PC use a build with the same Google desktop client and WebAuthn
   RP. Enter a new destination directory, select the inventory, supply the trusted
   fingerprint and sign into the same Google account. The app checks the pin
   before opening the browser and does not save this sign-in locally.
3. The app lists matching objects, rejects ambiguous names and checks downloaded
   bytes against the pinned hashes before publishing the header. If interrupted,
   choose another fresh directory; partial ciphertext may remain. Unlock in
   read-only recovery mode with an enrolled key or the optional recovery secret.
   Check the snapshot ID, verify and export to new files.

The inventory selects exactly one version. It does not include parent history,
parity, the unwrap key or evidence that no newer version exists. Keep an offline
backup: an inaccessible account, missing objects or expired access can block
recovery. Large restores cannot currently resume after an expired sign-in. This
restores one read-only snapshot, not an enrolled full-history owner copy. Browser
`.locker` backups use a separate, incompatible format. Browser Drive supports
upload-on-change and explicit import, not background two-way sync. Restore a
browser backup into an empty profile, or confirm replacement of an existing
locker after recovery-key verification. Replacement removes all local files;
export changes first.

## API

1. `Queue::open(&store, &vault_key)` takes an exclusive file lock.
   `publish(&ids, snapshot)` appends an offline upload batch. Include the full set of required ciphertext
   objects (including manifests). The queue deduplicates uploads and puts the
   snapshot last. After account binding, `fetch(&[(id, drive_file_id)])`
   queues downloads in caller order.
   `pending()` counts queued transfers, including the current one.
2. When online, create `Drive::new(access_token)` with a short-lived OAuth token
   from platform storage. On account selection, confirm the account with the user
   and pin its Drive `user.permissionId` with `queue.bind_account(permission_id)`.
   `drive.permission_id()` uses `about.get` and caches the result for that immutable
   token. Each new client checks the token identity before any queued transfer or
   remote verification. `AccountMismatch` blocks unbound or mismatched accounts;
   use a separate Store for a different account. Offline publication can precede
   binding. Run `queue.step(&drive, |id| ...)` on a worker thread
   until `Ok(None)` or an error. Each `Ok(Some(id))` retires one job. The callback
   supplies `Some([u8; 32])` with the actual Store key for a download when unlocked,
   or `None` for digest-only staging. Opening the queue requires the vault key.
   A manifest can require a different key from its chunks.
   Reads check the ciphertext size, prefix and BLAKE3 digest. Downloads publish
   without overwriting existing files, then call `Store::get` when a key is
   supplied. An AEAD failure leaves the digest-matched file and the job in place.
3. `remote_id(id)` returns the recorded Drive file ID. This is a local record of
   prior transfers, not a current cloud inventory. An existing verified local
   download target skips the media request and does not establish a new mapping.
   Call `queue.reconcile(&drive, id)` for every authenticated dependency and the
   snapshot before relying on prior transfers. It returns `true` for matching
   remote bytes, `false` for absent mappings, 404/410 or corrupt bytes, and removes
   stale mappings in the latter cases. A 404 can also mean lost visibility.
   Authorization failures and transient errors preserve mappings. Review losses,
   then call `publish` again with the complete verified batch to requeue missing
   uploads before the pending snapshot. No remote deletion or local eviction.
4. Call `coverage(&store, snapshot, &ids, key_lookup)` offline, including after
   restart. It reopens and authenticates each distinct object plus the snapshot.
   `verified_bytes` counts encoded bytes; `pending` lists IDs with error kinds
   (including `PermissionDenied` for unavailable keys). Only an empty list for a
   complete, trusted set establishes object coverage at that instant. Separately
   verify signatures, checkpoints, file layout and restorability. Persist or
   display the report's snapshot ID and errors in the caller.

## Failure handling

`replication-v2` stores the account ID, FIFO, completed mappings, generated IDs,
resumable session URLs and interrupted download prefix. XChaCha20-Poly1305 seals
this state with a fresh nonce and a key derived from the vault key. No OAuth token
or vault key is stored in it. Protect session URLs as credentials. Encryption does
not prevent replay or deletion of state. Preserve and isolate legacy plaintext
`replication-v1.json` outside the Store before opening; do not import its jobs.
Unbound queues with existing remote state cannot be adopted. Rebuild from trusted
inventory in a separate Store. State changes use same-directory temporary files,
file sync, atomic replacement and Unix directory sync. Reopen after any local
I/O error and re-enqueue unacknowledged batches. A corrupt state file prevents
the queue from opening; preserve it for investigation. Interrupted local edits before
queueing require reconciliation with the caller's snapshot history.

Drive uploads reserve an ID before initiation, checkpoint the session before
sending bytes and probe the committed offset after interruption. An expired
session restarts with the same ID. On a create conflict the client downloads
and checks the existing ciphertext before acknowledging it. Redirects are off;
session URLs must use the configured Google origin and upload path. Downloads
checkpoint a partial ciphertext on transport failure and resume by byte range
across retries and restarts. The client checks `Content-Range` and the final digest;
a full 200 response replaces the prefix. A crash during a request loses progress
since the last checkpoint (at most 4 MiB plus framing).

A step retries transport errors, rate limits, 408 and 5xx twice with 250/500 ms
backoff and a 60-second per-request timeout. `RetryAfter` passes a 429/503
server delay to the scheduler. Stop on `Transient` exhaustion, refresh credentials
on `Unauthorized`, resolve `Quota` before retrying, and investigate `Http(status)`,
`InvalidResponse` or `Corrupt`. Errors block the FIFO so a failed dependency
cannot be skipped. Disconnect by dropping the Drive client and revoking credentials;
local data stays in place.

## Remaining gates

`cargo test --offline -p vault-core --lib sync::` uses loopback and synthetic keys.
The restore test stages a signed snapshot, manifest and chunk in reverse order,
simulates account loss, stops the server, deletes the source, reopens the replica
and verifies history, coverage and restored bytes. Removing a chunk then fails
coverage and restore despite an empty queue. The recovery secret, header, trusted
head and publication marker are supplied independently. This exercises one
snapshot on a local filesystem; a fresh-device recovery drill is still required.

System OAuth, protected token lifecycle, live `drive.file` access, cross-client
visibility and provider session behavior remain untested. The [Windows OAuth flow](oauth.md) supports manual upload and download-based checks of known object IDs. Platform power-loss tests, low-space
warnings, network/charging controls and selective sync UI remain open. The queue
rewrites up to 32 MiB of serialized state per checkpoint, including any base64
prefix. Measure it before large deployments.
