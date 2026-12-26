# Flutter vault client (prototype)

Use disposable data only. The UI is Dart. Android's generated `MainActivity`
launches Flutter. `client/lib/native.dart` calls `bridge/src/lib.rs` via Dart FFI
on a worker isolate. Only the bridge owns raw pointers; the Rust core forbids
unsafe code. A missing library disables access unless a desktop CLI was configured.
Protect the library, executable and parent directories: both transports receive
secrets. No iOS packaging or platform secure key store is configured yet.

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
File paths must be accessible to the app; a document picker is still required
for general user files. Release signing is deliberately unconfigured.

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

Open **Actions → Core checks** on the preview branch. Check the Rust jobs and
both Flutter jobs for the same commit. Download `cryptofile-windows-x64` from
that run within seven days. Extract the entire ZIP into a trusted local folder
and launch `cryptofile.exe`. Keep `data`, `flutter_windows.dll` and
`vault_bridge.dll` beside it. The included `vault.exe` runs the offline CLI.
The app loads its bridge from its own directory. The preview is unsigned and
requires the Microsoft Visual C++ x64 runtime. No Flutter or Rust SDK is needed.

To reproduce from source in PowerShell with the Windows Flutter toolchain:

```powershell
cargo build --release --workspace --locked
$bin = (Resolve-Path target/release).Path
cd client
flutter pub get --enforce-lockfile
flutter test --dart-define=REQUIRE_TRANSPORTS=true "--dart-define=VAULT_CLI=$bin\vault.exe" "--dart-define=VAULT_LIBRARY=$bin\vault_bridge.dll"
flutter build windows --release
Copy-Item "$bin\vault_bridge.dll", "$bin\vault.exe" build\windows\x64\runner\Release
```

For a smoke test, create a fresh vault under a local, non-synced parent folder.
Capture a synthetic note, lock, reopen, verify and export it to a new path outside
the vault. Compare the exported text. Never pass a recovery key as a build option.

## Workflow

- Enter an absolute local vault directory. Create a vault, record the displayed
  key offline immediately and retype it. Locking during setup can leave an
  inaccessible vault. Reopening with the recorded key checks local access;
  test a separate restore before relying on a backup.
- Import by absolute source path, or enter a UTF-8 note and a filename. Notes
  travel in memory as base64 to the CLI. Import leaves the original intact.
- Select a generation to inspect its file names and sizes. Verification checks
  that snapshot locally. Refresh clears the verification indicator. Upload and
  remote verification status are unknown. Device approval is unavailable.
- Select a file for a metadata preview and explicitly export to a new absolute
  path outside the vault. **Export creates plaintext.** The client checks the
  resolved parent directory before export. Use trusted local directories;
  this check cannot prevent concurrent filesystem changes.
- The current vault session locks after five minutes of inactivity (optionally
  one), on Flutter hidden/paused events or on manual lock. A running CLI command
  may finish after lock, including export. Lock discards late results.

## Boundaries

Dart's `Process.run` cannot supply stdin. `Process.start` invokes the CLI
without a shell with arguments `client` and the vault directory (visible in
process listings). Each command sends one JSON object to stdin, closes the pipe,
reads stdout, discards stderr and requires exit code zero. Errors shown in the
UI omit request data. The app stores no session preferences, keys or notes on
disk. Mutable request buffers are cleared where possible; Dart strings, input
methods, clipboard history, swap, crash dumps, screenshots and OS previews can
retain sensitive data. OS screen locks may not trigger Flutter lifecycle events.
Lock manually before leaving the device.

No camera or microphone permissions are requested. Camera, audio and locked
capture remain disabled pending leakage tests and an isolated write-only
capture design. The CLI and JSON bridge buffer data in memory. Large media,
concurrent sync, forced termination, physical device security, backup exclusion
and platform-specific leakage tests remain release blockers.
