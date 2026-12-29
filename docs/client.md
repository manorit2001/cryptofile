# Flutter vault client (prototype)

Use disposable data only. The UI is Dart. Android and iOS use the system document picker. `client/lib/native.dart` calls `bridge/src/lib.rs` via Dart FFI
on a worker isolate. Only the bridge owns raw pointers; the Rust core forbids
unsafe code. Windows requires the native bridge. Other desktop builds may configure a CLI fallback.
Protect the library, executable and parent directories: both transports receive
secrets. See [Apple packaging](apple.md). The Windows bridge uses current-user DPAPI for device keys and Drive refresh tokens.

## Android (Linux build host)

Install a compatible Android NDK and Flutter SDK, then run from the project root:

```sh
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/29.0.14206865"
rustup target add aarch64-linux-android x86_64-linux-android
scripts/android.sh arm64-v8a
scripts/android.sh x86_64
cd client
flutter pub get
flutter build apk --debug --target-platform android-arm64,android-x64
# On a disposable emulator only; the test runner installs and removes the app.
flutter test -d EMULATOR_ID integration_test/native_test.dart
```

Rebuild the shared libraries after Rust changes. Android opens one app-private
vault. Uninstalling or clearing app data can destroy this copy. OS backup is
disabled in the manifest. The note workflow needs no storage permissions.
Use the document picker for files outside the app-private vault.

For a directly distributed release APK, build both native libraries above, then
set these environment variables and run `scripts/android.sh release` from the
project root (requires `keytool`, OpenSSL and Flutter):

- `CRYPTOFILE_ANDROID_KEYSTORE`: path to the publisher's release keystore.
- `CRYPTOFILE_ANDROID_KEY_ALIAS`: release key alias.
- `CRYPTOFILE_ANDROID_STORE_PASSWORD` and `CRYPTOFILE_ANDROID_KEY_PASSWORD`:
  keystore and key passwords. Keep these out of shell history and source control.
- `CRYPTOFILE_ANDROID_PUBLISHER_SHA256`: SHA-256 certificate fingerprint of
  the key that signs the APK installed on devices, as hex, with or without
  colons. Obtain it independently from the publisher's signing records.

The release command packages only arm64-v8a and/or x86_64, according to which
native bridge libraries are present. It checks the keystore certificate against this fingerprint,
rejects standard Android debug signing, and sets the RP and Android origin build
defines. It signs an APK; it does not support Play App Signing where the upload
key differs from the installed app signing key. Without these defines, Android
keeps the existing non-passkey fallback. Ordinary Flutter builds are not made
publisher releases by this script's checks. The publisher must host a valid
`/.well-known/assetlinks.json` on `cryptofile-app.github.io`, authorizing package
`org.cryptofile.cryptofile` and the same installed signing certificate; this
repository does not publish that file. Verify the final APK signature and test
credential registration and login on a real device before distribution.

## Desktop

From the repository root with Rust, Flutter (tested with 3.50.4) and the
Flutter desktop toolchain installed:

```sh
cargo build --release --locked --workspace
lib="$PWD/target/release/libvault_bridge.so"
cli="$PWD/target/release/vault"
cd client
flutter pub get
flutter analyze
flutter test --dart-define="VAULT_CLI=$cli" --dart-define="VAULT_LIBRARY=$lib"
flutter run --release -d linux --dart-define="VAULT_LIBRARY=$lib"
```

## Windows x64 preview

The Windows job in `.github/workflows/check.yml` builds the Rust workspace,
builds Flutter and stages `vault_bridge.dll` and `vault.exe` alongside
`cryptofile.exe`. It tests an extracted archive, including startup, resize and
both transports. Pushes to `preview/windows-desktop`
produce an unsigned archive. Keep the extracted folder together. The app
requires the Microsoft Visual C++ x64 runtime.

Set `CRYPTOFILE_PASSKEY_RP` to an approved publisher domain for the
[Windows passkey picker](passkeys.md). Keep it stable across builds. Without
it, new Windows vaults use external USB keys. See [packaging](windows-build.md).

To reproduce from source in PowerShell with the Windows Flutter toolchain:

```powershell
cargo build --release --workspace --locked
$bin = (Resolve-Path target/release).Path
cd client
flutter pub get --enforce-lockfile
flutter test --dart-define=REQUIRE_TRANSPORTS=true "--dart-define=VAULT_CLI=$bin\vault.exe" "--dart-define=VAULT_LIBRARY=$bin\vault_bridge.dll"
flutter build windows --release "--dart-define=CRYPTOFILE_PASSKEY_RP=$env:CRYPTOFILE_PASSKEY_RP"
Copy-Item "$bin\vault_bridge.dll", "$bin\vault.exe" build\windows\x64\runner\Release
```

## Workflow

- When available, the system passkey picker is selected by default. Windows
  Security controls which providers appear. For two credentials, register
  and verify the backup first, then the primary. Choose **Verify** before each
  setup check. Linux browser passkeys use **Continue** in the browser.
  Unlock opens a hardware-backed session for routine vault operations; privileged
  actions such as key changes and Drive setup may require fresh hardware
  authorization. If selected, the independent recovery key must be saved offline
  immediately. Its confirmation checks the slot, then returns to primary unlock.
  Copies may remain in clipboard history. Hardware-only vaults have no software recovery slot.
- New vaults default to one security key or passkey. Leave **Set up two keys now**
  off, create the vault, then unlock to import and edit files immediately.
  **Losing that credential without an enrolled backup key or offline recovery
  key permanently locks you out of your files.** Keep a separate copy of the encrypted vault too.
  Drive operations and full owner-copy enrollment are available without a backup
  drill. Drive cannot unlock the vault if the primary credential is lost; add a
  backup key or offline recovery key as a fallback. Peer pairing and key rotation
  remain gated until a backup key is enrolled and its backup drill completed.
- To finish later, unlock the original vault with the primary credential and
  open **Vault settings** → **Add backup key**. Verify the primary again, then
  register a different key or a passkey from a separate provider. This preserves file history and
  any offline recovery key. Sync existing copies first, then stop sync before
  adding a key: the header changes. Make a fresh backup and complete its drill;
  re-enroll other syncing copies from the new header. Existing copies retain
  their old credentials and header.
- If the primary owner has no recovery key, sync existing copies and stop sync
  before choosing **Vault settings** → **Add offline recovery key** and verifying
  the primary credential. Save the key offline, re-enter it, then verify the
  primary credential again to activate it.
  Cancelling, locking or minimizing before confirmation discards the proposed
  key. Unlock again with the primary credential. The header changes: make a fresh
  backup and re-enroll other syncing copies. Older copies lack this key.
  If a second hardware key is enrolled, complete a fresh backup drill for the
  changed header.
- **Vault settings** also offers a one-minute idle lock. This choice resets on
  lock. Opening settings does not request credentials. Stop sync and unlock
  again before adding keys.
- With two keys, verify an offline backup for the current header before importing
  or editing. The app locks before the key swap.
  Verify the copy with the backup key, then unlock the original again. If
  interrupted, use **Verify an existing backup**. Use separate physical media;
  the check establishes distinct directories and cannot prove physical separation.
  The first copy contains a test file. Make fresh backups after adding data.
- An independent recovery key on a hardware vault allows restoration. Use the
  explicit read-only backup mode for a moved copy or missing checkpoint. Verify
  the snapshot ID independently. Legacy recovery-only vaults retain write access.
- On Windows, Linux and macOS, browse for a vault folder or a file to import,
  replace or export. You can also enter an accessible absolute path. On macOS,
  recent vaults use security-scoped bookmarks to reopen selected folders.
- To add a UTF-8 note, enter the text and a filename. Notes
  travel in memory as base64 to Rust. Import leaves the original intact.
- Select a generation to inspect its file names and sizes. Verification checks
  that snapshot locally. Refresh clears the verification indicator. Upload and
  remote verification status are unknown unless separately checked.
- Select a file for a metadata preview and explicitly export to a new absolute
  path outside the vault on desktop. **Export creates plaintext.** The desktop
  client checks the resolved parent directory before export. Use trusted local directories;
  this check cannot prevent concurrent filesystem changes.
- The current vault session locks after five minutes of inactivity (optionally
  one), on Flutter hidden/paused events or on manual lock. Lock ends the unlocked
  session and two-way sync. A running CLI command may finish after lock,
  including export. Lock discards late results. The native bridge clears its
  recovery session; in-flight work can still finish. Windows HID removal locks
  active hardware sessions and cancels pending unlock results. Unrelated HID removals can also
  lock the app. Setup deliberately permits the requested token changes.

## Boundaries

Dart's `Process.run` cannot supply stdin. `Process.start` invokes the CLI
without a shell with arguments `client` and the vault directory (visible in
process listings). Each command sends one JSON object to stdin, closes the pipe,
reads stdout, discards stderr and requires exit code zero. Errors shown in the
UI omit request data. The app does not persist recovery sessions or plaintext
notes. Mutable request buffers are cleared where possible; Dart strings, input
methods, clipboard history, swap, crash dumps, screenshots and OS previews can
retain sensitive data. OS screen locks may not trigger Flutter lifecycle events.
Lock manually before leaving the device.

No camera or microphone permissions are requested. Camera, audio and locked
capture remain disabled pending leakage tests and an isolated write-only
capture design. Path-based file transfers stream through Rust. Inline notes and
mobile documents use memory buffers. Large media,
concurrent sync, forced termination, physical device security, backup exclusion
and platform-specific leakage tests remain release blockers.

## Local workflow additions

On the current head, replace a file from a source file or edit a UTF-8 note,
and delete an entry after confirmation. These create a new version: earlier
versions, including deleted content, remain in history. Import leaves the source
file unchanged.

Move or rename an entry in the restore preview, using `/` between virtual folders.
Names are metadata; export always takes an explicit destination. Only the current
head can be renamed. Selecting a branch as current preserves every other version
in history. Maintenance shows the weekly check status and retention suggestions;
no automatic deletion occurs. Staged repair creates a new ciphertext directory.

On Android and iOS, choosing a document locks the vault. Unlock to import it or
select an existing entry and confirm replacement. To export, choose a destination,
unlock and select the file to write. iOS creates a new file in the chosen folder
and refuses to overwrite an existing file. Android can leave an empty document
if you cancel. A failed write can leave a partial copy. Transfers through the
picker are capped at 4 MiB. Providers can store data remotely. Choose a trusted
destination.

For Windows peer access, open a separate copy on the recipient PC. Exchange the
header fingerprint and snapshot ID independently of the copy. Send the device
request to the owner and compare the full confirmation code on a trusted channel.
The owner approves with fresh hardware verification. Keep the returned grant to
reopen the copy on that Windows account. DPAPI protects the local device key;
it does not isolate other processes running as that user. A grant shares the
vault epoch key, even though the UI reads one pinned snapshot. Peer export streams
to a fresh path.

To revoke all peer grants for future data, select the sole current head and
create a new vault copy under fresh keys. Only current files transfer. Stop
writing to the original: previous grants still work there and on old backups.
Keep the same hardware keys and optional recovery secret. Complete another
backup drill, reconnect Drive and approve only the intended peers in the new
copy. A failed operation can leave a partial directory; retry with a new
destination.

## Recent vaults

On desktop, **Recent vaults** remembers the last six folders you unlocked.
Select a folder to fill in its path, then unlock as usual. Failed attempts and
read-only restores stay off this list. Use the × beside one entry to forget it,
**Clear history** to empty the list, or turn off **Remember vault folders** to
clear it and stop saving paths. These controls leave vault files untouched.

Paths are visible while locked and stored as plain text in
`recent_vaults/history.json` under the user's application support directory.
The list contains no credentials or file contents. If a save fails the app warns
that previously saved paths may remain. Mobile uses one app-private vault root.

## Drive and browser boundaries

Choose **Open from Google Drive**, sign in, select the vault ID and use the
primary credential. The first download trusts Drive to show the latest signed
history. For an independent check against the owner, choose **Pair with another
device**. See the [setup instructions](sync.md#open-the-same-vault-on-another-device).

Open **Google Drive** to connect an account, start two-way sync,
and check or resume it manually. See [sync](sync.md) for eligibility, full-copy
enrollment, scheduling and recovery. Sync includes all history, including deleted
content; it is not a substitute for an independently verified offline backup.

The browser preview uses the shared Rust core for native vaults. Browser writes
are limited to development. The legacy `.locker` format remains separate from
native vaults and replication. Legacy Drive can upload after local changes,
but importing a remote backup is explicit, not background two-way sync. Restore
a browser backup into an empty profile, or confirm replacement of an existing
locker after recovery-key verification. Replacement removes all local files;
export changes first. Native recovery uses its own inventory and credentials.
Do not treat either format as a backup of the other.
