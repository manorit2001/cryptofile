# Local File Locker

Run `python3 scripts/serve_pwa.py` from the repository root. Open
`http://localhost:8787/preview/` in a secure, top-level browser window.
Use a dedicated trusted browser profile and keep the same port. Install from
the browser menu once the offline indicator appears. Offline reload requires
the browser to retain the service worker and cache. Use a browser and passkey
provider with WebAuthn JSON, user verification and PRF support.

1. Create a locker. Keep the recovery key offline and separate from backups.
   Re-enter it, create a passkey and verify it. Cancelling after registration
   may leave a passkey in your password manager.
2. Add up to 100 files (16 MiB combined, 255 UTF-16 code units per name).
   Replace changes a file’s name and contents to the chosen file. Replace and
   Delete require confirmation and leave older backups unchanged.
   Files are processed together in memory. Large operations need extra memory
   and storage. Downloaded copies and the originals are outside the locker.
3. Export after each change. Browser eviction, clearing site data or losing
   the profile can remove the only local copy. A key alone cannot restore it.
   Restore into an empty browser profile with the backup and recovery key.
   The original passkey remains associated; recovery unlock also works without it.
   Use one tab at a time. Reload if a concurrent save is rejected.

## Open a native snapshot on localhost

Build the debug browser bindings with a WebAssembly-capable Clang, Rust stable
and `wasm-bindgen-cli` 0.2.131 before starting the server:

```sh
rustup target add --toolchain stable wasm32-unknown-unknown
cargo +stable build --locked -p vault-core --lib --target wasm32-unknown-unknown
wasm-bindgen --target web --out-dir client/web/vault/pkg target/wasm32-unknown-unknown/debug/vault_core.wasm
```

Use a disposable vault enrolled for the localhost passkey RP. Production RP
passkeys cannot authenticate on localhost. Connect the same Google Drive
account on both devices, start a pairing offer on the native device and choose
**Pair with another device**. Compare all six groups before approving on the
source. Continue in the browser and verify the primary passkey.

The paired snapshot opens read-only. Its signed history is retained in IndexedDB;
after the service worker caches the browser bindings, you can reopen the file
list offline with a locally available passkey. Select **Save offline** while
connected to the original Drive account to retain an encrypted file in this
browser. **Download** verifies the saved ciphertext or fetches missing objects
from Drive and exports a plaintext copy. Browser storage
can be cleared or rolled back independently of the source. Keep the source
vault and recovery material. Legacy `.locker` backups remain separate.

### Local edits (development only)

For disposable single-passkey vaults on a POSIX host, create a private directory
outside this repository **before pairing**. Keep the same directory across runs:

```sh
mkdir -m 700 "$HOME/.cryptofile-preview-pins"
CRYPTOFILE_BROWSER_CHECKPOINTS="$HOME/.cryptofile-preview-pins" python3 scripts/serve_pwa.py
```

Select **Enable local edits** and verify the primary passkey again. Add or
replace files up to 64 MiB, rename or delete them. The browser retains the new
signed revisions locally. Select a revision to download older files or use
**Restore to latest** to create a new revision from an earlier file.

With the original account connected, choose **Sync with Drive** on the latest
revision. This checks signed history and reads back encrypted objects, so it
can transfer the entire history. Confirm publication to share local revisions,
including earlier file versions. Run sync on the other device to receive them.
If the remote history is ahead, sync advances the local vault without replacing
local edits. If both devices edited independently, resolve the conflict on a
native device. Missing previously synced history stops sync. A pre-sync server
checkpoint without a recorded Drive head cannot safely enable sync.

Export important files separately. Browser storage eviction can erase local edits.
Backup-enrolled vaults stay read-only pending support for native drill receipts.

The server keeps the paired header digest and revision hash outside IndexedDB.
A stale browser copy cannot resume editing. If interrupted after reserving a
revision, reopen to finish a committed write. If the revision never reached
IndexedDB, editing stays disabled; retain both stores for recovery. This check
cannot protect against rollback of both stores or a compromised localhost server.
Release builds do not authorize browser writers.

## Format and boundaries

`.locker` is a UTF-8 JSON snapshot (`localhost-file-locker/1`), incompatible
with native vaults. Binary fields use unpadded base64url. `id` and `salt`
identify the credential and random PRF input. `passkey` and `rescue` wrap the
same random 256-bit data key separately under the 32-byte PRF output and an
independent 32-byte random recovery key. Each box uses AES-256-GCM with a fresh
96-bit IV and 128-bit tag. Additional authenticated data binds the format and
purpose for wraps, and the entire normalized header for the encrypted `payload`
(JSON array of name, size and data). IndexedDB stores only this snapshot.
Snapshot size and credential metadata are visible. Import limit: 32 MiB.

Locking drops application references on hide or after five minutes idle. This
cannot guarantee memory erasure, revoke older backups, prevent rollback or
protect against malicious same-origin scripts, extensions or device compromise.
Only run trusted local servers: localhost WebAuthn credentials span ports.
This implementation has not had an independent security audit.

## Browser check

With the server running and Playwright + Chromium available locally, run
`node client/web/preview/browser.test.cjs`. It uses isolated contexts and a
virtual PRF authenticator. No browser test dependency is loaded by the app.

## Optional Google Drive backup
Create a Google OAuth **Web application** client and register exactly
`http://localhost:8787/oauth/callback` as an authorized redirect URI. Configure
the OAuth consent screen and, while in testing, add your Google account as a
test user. Save the downloaded client JSON **outside this repository** and run
`CRYPTOFILE_GOOGLE_OAUTH_CLIENT=/absolute/path/to/client.json python3 scripts/serve_pwa.py`.
Without it, the locker remains usable offline. The Drive option requests only
`drive.file`. Upload manually or opt in while connected to upload after each
add, replacement or deletion. Each upload creates a new encrypted `files.locker`
version. Locking or disconnecting turns automatic uploads off. Edits save locally
first; if an upload fails, reconnect if needed and retry with **Upload encrypted
backup**. Sign-in navigates away and locks the locker; unlock again to
upload. The server keeps the access token in memory until expiration, disconnect
or server exit; it never stores refresh tokens. Disconnect does not delete
backups or revoke Google's authorization; manage those in Google Drive and your
Google account. The server and browser profile must be trusted.

To pull changes uploaded by another browser locker, lock first. There is no
background merge or automatic pull. From the start or locked screen, connect
Google Drive and choose **Import from Google Drive**. Disconnect and reconnect to choose another account. Select one
of the newest 50 accessible `files.locker` backups by date and size, then enter
its recovery key locally. Import verifies the browser backup before saving.
Replacing an existing locker requires confirmation and replaces all local files;
export any changes first. Native vaults use a separate format. You can also
download a backup manually and restore it into an empty browser profile.

The server flow has network-free mocked tests suitable for CI:
`python3 -m unittest discover -s scripts -p test_serve_pwa.py -v`.
