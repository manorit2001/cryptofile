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
   Files are processed together in memory. Large operations need extra memory
   and storage. Downloaded copies and the originals are outside the locker.
3. Export after each change. Browser eviction, clearing site data or losing
   the profile can remove the only local copy. A key alone cannot restore it.
   Restore into an empty browser profile with the backup and recovery key.
   The original passkey remains associated; recovery unlock also works without it.
   Use one tab at a time. Reload if a concurrent save is rejected.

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
`drive.file` and uploads only after you click Upload; each upload creates a new
`files.locker` file. Sign-in navigates away and locks the locker; unlock again to
upload. The server keeps the access token in memory until expiration, disconnect
or server exit; it never stores refresh tokens. Disconnect does not delete
backups or revoke Google's authorization; manage those in Google Drive and your
Google account. The server and browser profile must be trusted. No cloud restore
is provided: download a backup from Drive and use the local restore control.

The server flow has network-free mocked tests suitable for CI:
`python3 -m unittest discover -s scripts -p test_serve_pwa.py -v`.
