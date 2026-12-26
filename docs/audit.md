# Prototype review — 2026-12-26

Historical baseline. See [current Windows follow-up](windows-workflow-audit.md#local-follow-up) for subsequent changes.

What this repo does: The Rust engine stores selected files as encrypted objects,
signs immutable directory snapshots and restores individual versions offline.
Flutter calls it from Dart. This review assumes one person using an app-private
local directory, small histories, one local writer and files up to 64 MiB.

## Must fix before sensitive use

1. **Missing independent history pins** (`src/repository.rs`, `src/client.rs`).
   - **What this is:** `history` verifies signed ancestry and caller-supplied IDs.
   - **Problem:** The client supplies an empty list. Removing the newest marker
     makes its predecessor look current. The regression test demonstrates both
     detection with a pin and creation of a conflicting branch without one.
   - **Fix:** Persist trusted identity, epoch and heads outside the object store.
     Require explicit review on rollback or a fresh enrollment.
   - **If we skip it:** A valid older version can silently replace the latest view.
2. **Recovery credential in the UI** (`client/lib/main.dart`, `bridge/src/lib.rs`).
   - **What this is:** The client confirms a recovery secret and resends it to
     Rust for each operation. Mutable request buffers are cleared on return.
   - **Problem:** Dart strings and intermediate JSON copies can outlive a lock.
     Locking discards a late response but cannot cancel an export already in progress.
   - **Fix:** Use short-lived native session handles, protected device keys and
     explicit lifecycle cancellation. Test OS lock, screenshots and crash reports.
   - **If we skip it:** Recovery secrets or exported plaintext may remain accessible.
3. **Incomplete cloud recovery** (`src/sync.rs`, `src/repository.rs`).
   - **What this is:** The queue transfers known objects and records Drive IDs.
   - **Problem:** Removing an uploaded object leaves the completed mapping intact.
     A fresh client has no authenticated discovery path for all heads and mappings.
   - **Fix:** Bind an account, exchange authenticated inventories, recheck remote
     availability and run a real disconnected restore from a second device.
   - **If we skip it:** An empty queue can coexist with an incomplete replica.
     The UI reports remote status as unknown.
4. **App-private filesystem assumption** (`src/client.rs`, `src/lib.rs`).
   - **What this is:** Export checks a canonical parent and publishes without overwrite.
   - **Problem:** Another process controlling that directory could change a path
     between validation and publication. A crash can leave a temporary plaintext file.
   - **Fix:** Use platform file handles and private staging with tested crash cleanup
     before allowing untrusted provider paths. Test reparse points on Windows.
   - **If we skip it:** An export can land outside its intended directory.

## Should fix before scaling

5. **History and queue costs** (`src/repository.rs`, `src/sync.rs`).
   - **What this is:** Every edit scans history. A backup reauthenticates unchanged
     files in every version. Each upload checkpoint rewrites the queue state.
   - **Problem:** A long sequence of edits has quadratic total metadata work.
     Total signed history is bounded at 32 MiB and the queue at 32 MiB.
   - **Fix:** Profile realistic collections, then add a rebuildable index and
     incremental queue persistence. Cache verified dependencies within a backup.
   - **If we skip it:** Large repositories slow down and eventually reject writes.
6. **Parity recovery metadata** (`src/redundancy.rs`, `docs/recovery.md`).
   - **What this is:** Each stripe has an authenticated layout object.
   - **Problem:** Losing that object prevents reconstruction even with intact parity.
   - **Fix:** Export layout IDs and objects to an independent recovery location.
   - **If we skip it:** A damaged local store can exceed its effective protection.

## Checks and measurements

- Linux: 21 Rust tests, strict Clippy and formatting passed. Flutter analysis and
  five tests passed, including real Linux CLI and FFI transports. Android API 36
  x86-64 emulator: one integration test passed. Debug APK includes both ARM64
  and x86-64 Rust libraries. No physical device was used.
- The emulator exposed an unsupported standard-library lock. Both the queue and
  repository now use the same exclusive lock helper with Android `rustix` flock.
- RustSec initially reported RUSTSEC-2026-0620, RUSTSEC-2024-0384 and
  RUSTSEC-2026-0253. Upgraded both Dalek crates and switched parity to
  `reed-solomon-simd`. `cargo audit` on the final lockfile reported no advisories
  with the downloaded database. No compatibility is promised for draft formats.
- Linux release CLI, one synthetic 64 MiB zero-filled file, fresh temporary vault,
  `/usr/bin/time` elapsed seconds and maximum resident set. Final sample:
  import 0.71 s / 79 MiB, verify 0.07 s / 11 MiB, restore 0.24 s / 79 MiB.
  One hundred one-byte replacements took 1.34 s including process launches.
  Verification previously peaked at 75 MiB; checking one chunk at a time removed
  a full plaintext copy. These are local observations, not mobile performance targets.

Verdict: suitable for disposable offline trials. Address history pins and key
custody first. Keep an independent backup.

Not checked: independent cryptographic review, every generated platform runner,
transitive source and licence review, parser fuzzing, power cuts, native Apple
and Windows behavior, physical YubiKey PRF, real Drive authorization or media
capture leakage. No release or production readiness claim.
