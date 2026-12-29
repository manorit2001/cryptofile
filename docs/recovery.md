# Offline recovery drill

Windows hardware vaults need `header-v2` and the complete backup. Use the
[Windows flow](client.md#windows-x64-preview) for USB credentials. The CLI can
restore with an explicitly provisioned offline key; it cannot unlock a
hardware-only vault or certify that an offline copy is current.

## Standalone browser restore (localhost development only)

Under **Native vaults**, choose **Restore a native backup** and select the
complete backup folder, including `refs`. Use a trusted copy. For `header-v2`,
choose an enrolled browser-compatible passkey or the provisioned offline
recovery key. For legacy `header-v1`, choose the offline recovery key.
This flow needs neither Drive nor a paired vault. It does not import a vault,
create a trusted checkpoint, or enable edits.

The Rust core authenticates the available revision history and file contents,
the v2 recovery probe, and each listed redundancy layout with its data and
parity objects. Missing or damaged referenced objects stop the restore. A
standalone copy cannot prove freshness or detect omitted publication markers.
Select a revision and download the files you need. Downloads are unencrypted.
Lock the vault to release the staged backup.

For a damaged folder with intact stripe layouts, choose **Repair a damaged
backup**. The shared Rust core reconstructs missing or corrupt shards in memory,
checks their hashes against authenticated layouts, and verifies the backup before
**Download repaired backup (.zip)** becomes available. Extract it into a new
folder and verify that copy before discarding anything. The selected folder is
never modified. Repair cannot replace missing headers, reference markers or
layouts, or recover more shards than the available parity allows.

Use the native app for larger backups. The browser stages up to
8,192 objects (about 104 MiB total), with at most 4,096 revisions and 4,096
layouts. Downloads are limited to 64 MiB per file.

## Paired browser vaults (localhost development only)

For an already paired vault, choose **Open with backup passkey** or **Use
offline recovery key**. For the latter, enter the native 64-digit
hexadecimal key. Both paths are read-only. Only files previously saved in this
browser can be downloaded. Recovery checks the signed local history; it
cannot establish whether a newer revision exists. Downloaded copies are
unencrypted. Lock the vault when finished.

For a vault with two passkeys, editing and Drive sync require a fresh
check of a separate native backup folder and the matching live vault's
`recovery-verified-v2` receipt from a successful native drill. Select both,
verify the backup passkey, then confirm with the primary passkey. The
browser checks the header, probe, revision history and file contents
locally. The proof is consumed on this attempt. The same redundancy checks
and browser staging limits apply as for standalone restore.

## Legacy recovery-only CLI

Use disposable data and private directories. Build with `cargo build --locked
--release --bin vault`. `vault init ROOT` creates a **new** directory and emits
a JSON object containing `secret`. Record this 64-digit hex value offline;
terminal history, build logs and screen recordings can expose it. The secret
unlocks all snapshots. A backup needs `header-v1` as well as the objects.

The commands below read the secret from standard input through EOF. Redirect
from a protected file on separate storage. Never pass a key in arguments or
put it in this checkout. Replace uppercase placeholders with your paths and IDs.

```text
vault import ROOT SOURCE < KEY_FILE
vault list ROOT [TRUSTED_SNAPSHOT_ID ...] < KEY_FILE
vault verify ROOT SNAPSHOT_ID < KEY_FILE
vault backup ROOT NEW_BACKUP_DIR < KEY_FILE
vault restore NEW_BACKUP_DIR SNAPSHOT_ID NAME NEW_DESTINATION < KEY_FILE
```

Compare the output to the source, then repeat offline without the primary
repository. Restore uses the exact name in the signed snapshot and a fresh
output path outside the vault. Existing files are never overwritten. Directory
sync errors can be reported after a complete file has been published. Confirm
its contents before retrying. A failed backup can leave an incomplete directory;
use a new destination. The backup includes every published version, including
historical plaintext recoverable with the secret. It omits queues and parity.

For an isolated `Store::put_file` result, use its **file key** on stdin instead:

```text
vault restore-file STORE VAULT_HEX FILE_HEX GENERATION MANIFEST_ID NEW_DESTINATION < FILE_KEY
```

The two identities are 16 bytes each (32 hex digits), generation is decimal,
and object IDs are 32 bytes (64 hex digits). Keep the expected values separately.

## Storage and publication

`header-v1` holds a JSON pair of recovery slot and wrapped vault header (see
[keys](keys.md)). Encrypted directory objects reuse the chunk envelope with
BLAKE3 context `cryptofile directory v1` and the vault key. Their plaintext is
an Ed25519 signature (64 bytes) followed by the signed bytes: ASCII
`cryptofile snapshot v1`, a zero byte and compact JSON. The directory binds
vault and signer, generation, parent IDs, change time and name, file versions,
file keys, sizes, manifests and tombstones. Store these objects as ciphertext.
Names are single components. Search, thumbnails and nested directories are absent.

A writer takes a local file lock, verifies the new file, writes and authenticates
the immutable snapshot, then publishes `refs/ID.ref` without replacing any marker.
Interrupted operations may leave unreferenced objects. The index rebuilds from
markers; its current bounds are 4096 revisions, 4096 names including tombstones,
4 MiB per snapshot and 32 MiB of cumulative encoded directory data. History scans
are linear in that data. Keep external checkpoints: removing a suffix of the
history is invisible without an independently retained ID. `list` rejects missing
pins. `restore` can still use an intact older snapshot by ID when the index is
unreadable. The app does not persist independent checkpoints.

## Optional operations

- `vault protect ROOT SNAPSHOT_ID PERCENT` returns layout IDs. Keep them and
  the layout objects separately. `vault repair ROOT NEW_STORE LAYOUT_ID ...`
  verifies and stages each stripe. For direct restore from that store, copy the
  original authenticated `header-v1` to it and use the original snapshot ID.
  Repair does not recreate history markers. See [redundancy](redundancy.md).
- `vault enqueue ROOT SNAPSHOT_ID` verifies and queues the snapshot and its
  dependencies. It rejects conflicts and suspicious replacement/deletion bursts.
  It does not contact Google. The lower-level [Drive transport](sync.md) requires
  an authorized caller and a trusted mapping of object IDs to Drive IDs.
