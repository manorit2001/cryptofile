# Windows workflow audit — preview `79fbbd0`

For the current working tree see [local follow-up](#local-follow-up).

What this repo does: One person can import selected local files, keep encrypted
versions and restore a file offline. This review assumes one local writer, an
app-private directory, files up to 64 MiB and small histories. References below
use the shipped commit (`git show 79fbbd0:path`), before local edits.

**The Windows preview uses the recovery secret for every administrator operation.**
There is no FIDO enrollment, assertion, PRF evaluation or hardware capability check
in its path. A missing token does not cause a fallback: no token is requested.
The plan prefers a YubiKey administrator and allows independent recovery and
approved peers. It does not require touching a key for every file read.

## How the implementation diverged

| Evidence | What it establishes |
| --- | --- |
| `a891cc2:PLAN.md:92–117`; `79fbbd0:PLAN.md:84–115` | The original plan required a FIDO2 PRF prototype, repeat verification, no silent downgrade and recovery drills. `git diff a891cc2..79fbbd0 -- PLAN.md` leaves these requirements intact. |
| `084edd0`, `src/keys.rs:86–110,124–171,192–222` | The same commit introduced PRF and recovery slots. `VerifiedPrf` defines the platform contract. A fresh challenge is generated per evaluation. The only implementation found is the unavailable test double at `src/keys.rs:542–552`. |
| `084edd0`, `src/repository.rs:109–137`, `src/client.rs:59–67`, `src/bin/vault.rs:42–68` | The first repository implementation always calls `provision_recovery`, stores a single slot and opens with `recover`. The CLI and JSON client both choose it. There is no earlier working FIDO path in the available history. |
| `084edd0`, `bridge/src/lib.rs:16–52`; `3afe4c8`, `client/lib/native.dart:31–68`, `client/lib/vault.dart:72–94` | The bridge dispatches JSON to the same client. Dart expects a 64-hex-character secret from initialization and includes it with each authenticated request. No session or authenticator operation is exposed. |
| `3afe4c8`, `client/lib/main.dart:13–18,140–153,178–212`; `PLAN.md:17–37` | Flutter made the recovery path the normal onboarding and unlock path. The status table records outstanding hardware work and prioritizes checkpoints. That is evidence of deferral, not approval to replace the plan. |
| `4c227b6`, `.github/workflows/check.yml:38–67`; `99b7080`, `9aabab7`, `79fbbd0` | CI tested both transports, built Flutter and copied the DLL and CLI. The later changes concern manifest iteration, preview instructions and directory creation. The unlock choice predates Windows packaging. |

Reviewed all nine reachable commits, available refs, reflog, Git notes, tracked
planning and design documents and available session decisions. No approval for
recovery-only primary access was found. `docs/keys.md:10–32` starts provisioning
with the **backup**, then calls for adding a separate primary and proving recovery.
`docs/audit.md:10–26` already flags missing pins and exposure of recovery material.
A plausible explanation is that the backup-first prototype became the quickest
way to test the UI. No record establishes motive, a failed YubiKey experiment or
an incompatible Windows API. The omission is confirmed; its rationale is not.

## Key flow in the shipped build

1. `Admin` generates independent random 32-byte master and recovery secrets.
   A context-specific wrapping key and XChaCha20-Poly1305 protect the master;
   its derived Ed25519 verification key identifies the administrator. The master
   wraps a separate random vault key bound to vault ID, epoch and administrator.
   `header-v1` contains the serialized recovery slot and wrapped header, not
   the displayed secret (`src/keys.rs:22–76,117–154,175–254`).
2. The app receives the hex recovery secret. Confirmation checks equality and
   lists the same repository. Each operation reopens the header, recovers the
   master, and obtains the vault and signing keys. The CLI prints initialization
   output to stdout (`src/bin/vault.rs:47–49,106–117`); do not log this output.
3. A write generates a new file key, stores encrypted chunks and a manifest,
   verifies their bytes and places the file key in the signed, encrypted
   directory. It publishes a reference last. Restore verifies the directory
   and file, then writes to a new destination (`src/repository.rs:224–243,
   313–403`; `src/client.rs:19–44`; `src/lib.rs:40–51`).
4. Manual lock, idle timeout and hidden/paused/detached events clear UI state.
   Epoch checks discard late replies. Mutable native buffers are cleared in
   some paths, but Dart strings and JSON copies have no guaranteed wipe. Lock
   cannot retract an export already started (`client/lib/main.dart:77–154`,
   `client/lib/native.dart:51–69`, `docs/client.md:85–104`).

## Must fix before sensitive use

1. **Primary unlock never reaches a token** (`PLAN.md:90–98,105–112`).
   - **What this is:** WebAuthn PRF derives reproducible secret output for a registered credential and salt.
   - **Problem:** Anyone with the recovery secret and repository can obtain full signing access. No platform code validates an assertion, origin, credential, user presence or verification.
   - **Fix:** Bind a trusted RP ID and HTTPS origin, registered public key and credential policy outside the vault. Implement Windows registration and assertion verification, require the PRF result twice across reconnect, and store primary and backup slots independently. Preserve existing recovery through explicit opt-in migration.
   - **If we skip it:** Daily use continuously exposes the offline backup credential. A plain passkey signature cannot replace PRF.
2. **Identity and history can roll back** (`PLAN.md:34–37,132–133`).
   - **What this is:** `history` can require trusted snapshot IDs.
   - **Problem:** Header state supplies its own expected identity and epoch. Flutter lists with no pins, writes scan with none and backup uses none (`src/repository.rs:127–129,194–199,246,317`; `src/client.rs:78`). `tests/recovery.rs:62–89` demonstrates a lost marker and a new branch.
   - **Fix:** Persist identity, epoch and approved heads independently. Check before read, write, backup and sync. Require explicit review of older recovery sets.
   - **If we skip it:** Authentic old data can look current. A valid signature alone does not prove freshness.
3. **No recovery drill or enrollment gate** (`PLAN.md:99–115,174–175`).
   - **What this is:** A recovery drill restores known bytes using an independent backup with the primary unavailable.
   - **Problem:** Confirmation lists the original vault. Import and note capture immediately call `repo.import` (`src/client.rs:87–101`). Pairing and rotation exist in Rust (`src/keys.rs:258–297,341–376`) and a grant can restore a signed snapshot (`tests/recovery.rs:138–161`), but the UI lacks approval, protected device storage, revocation and epoch rollout. The repository signs as admin, without a per-device writer identity.
   - **Fix:** Enforce a verified independent restore before real ingestion, invalidate it on custody changes, and require fresh approval for enrollment and recovery changes. Test rejection of a revoked device after restart.
   - **If we skip it:** A correct confirmation can coexist with an unusable backup. Previously obtained keys remain usable for old data.
4. **Session custody and lifecycle are incomplete** (`PLAN.md:41–43,103–104,110–112`).
   - **What this is:** Rust has a five-minute `Vault` idle lock (`src/keys.rs:380–410`); the UI uses a separate timer and a secret string.
   - **Problem:** The bridge does not retain a revocable native session. There is no Windows session-lock or token-removal handler. Backgrounding can race an already-started export.
   - **Fix:** Keep keys behind opaque short-lived handles, revoke on confirmed lock events, and check cancellation before publishing plaintext. Test workstation lock, minimize, stale replies and removal separately.
   - **If we skip it:** Clearing widgets cannot guarantee memory erasure or cancellation.
5. **CI success does not establish the planned workflow** (`PLAN.md:114–115,185–195`).
   - **What this is:** [Run 51932050663](https://github.com/manorit2001/cryptofile/actions/runs/51932050663) passed all five jobs for this preview.
   - **Problem:** `client/test/client_test.dart:86–176` tests a fake UI and two real recovery transports. `client/integration_test/native_test.dart:12–35` also uses recovery. The only PRF-specific test checks `Unsupported`. The artifact job has no dependency on the matrix, and tests precede packaging. There is no extracted-ZIP startup, pixel, hardware, recovery-drill or signed provenance gate.
   - **Fix:** Require matrix success before distributing a candidate. Test the extracted app, credential selection and rejection paths, then separately record hardware, OS, firmware and reconnect results. Add migration fixtures, parser fuzzing, license and external security review.
   - **If we skip it:** An artifact can exist after a failed sibling job, and a fully green run can still omit the primary credential and show a clipped UI.

## Should fix before expanding use

6. **Local storage and recovery limits** (`PLAN.md:63–82`; `src/manifest.rs:7–8,61–89`; `src/repository.rs:154–165,313–322`).
   - **What this is:** Offline CLI restore, no-clobber publication and integrity checks work for bounded individual files. `tests/recovery.rs:38–60,109–137` covers examples.
   - **Problem:** Flat names, 64 MiB files, 4,096 revisions and a 32 MiB directory-history budget limit use. Writes rescan history. Export checks paths before publication; concurrent parent replacement remains outside the private-directory assumption. Windows power-loss behavior is unproven.
   - **Fix:** Require portable fixtures and storage-failure tests, trusted destination handles and explicit capacity reporting. Profile before indexing.
   - **If we skip it:** Large imports or histories fail, and a hostile destination can invalidate a path check.
7. **Drive replication stops at queueing in the CLI** (`PLAN.md:117–144`; `src/bin/vault.rs:87`; `src/sync.rs:122–217,354–365,500–674`).
   - **What this is:** A durable queue, resumable transport, mock failure tests, publication pause and conflict rejection exist.
   - **Problem:** No system OAuth, protected token lifecycle, authenticated remote discovery, conflict resolution or scheduled worker connects them to the app. Session URLs in queue state are sensitive (`docs/sync.md:35–50`). A removed remote object may retain a completed mapping.
   - **Fix:** Bind the account, protect session state, reconcile verified inventories, and prove offline restart and full restore after account loss. Show pending and verified coverage separately.
   - **If we skip it:** An empty queue cannot demonstrate a restorable replica. The app correctly reports status unknown (`client/lib/main.dart:221`).
8. **Parity and retention need independent recovery material** (`PLAN.md:146–167`; `src/redundancy.rs:91–251,275–370`).
   - **What this is:** Ciphertext parity, staged repair, scrub and retention helpers exist. Automatic purge is off.
   - **Problem:** `Repository::backup` copies snapshot dependencies and header, not a separate recovery set of parity layouts (`src/repository.rs:228–269`). Health, free-space policy, scheduled scrub and review are not integrated.
   - **Fix:** Export layouts and IDs independently, run a loss drill, and surface reserve and health before enabling automation.
   - **If we skip it:** Correct shards can become unusable when layout metadata is lost.
9. **Platform and capture gates remain open** (`PLAN.md:172–183`; `client/lib/main.dart:287–344`; `docs/client.md:10–31,93–109`).
   - **What this is:** Desktop uses absolute paths; Android uses app-private storage. Text capture works through the memory-buffered request path.
   - **Problem:** Platform pickers, Apple packaging, approved-device UI, offline coverage and secure media capture are missing. Camera and microphone capture are explicitly disabled.
   - **Fix:** Keep unsupported capture disabled. Validate file providers, OS backups, screenshots, termination, leakage and device resource limits before enabling it.
   - **If we skip it:** A successful text-note test says little about large media or platform privacy.

**Verdict:** Keep this preview on disposable data. Establish independently trusted
identity and explicit primary/backup selection before treating onboarding as complete.

**Not checked:** No real credentials, user vaults, live Drive, new lifecycle run,
physical device matrix, power loss, penetration testing or independent crypto review.
This is a source and available-history review, not a byte-for-byte rebuild, driver
audit, exhaustive third-party source review or proof of private decisions elsewhere.

## Local follow-up

The findings above refer to the shipped `79fbbd0`. The changes below are local.
The Windows artifact is still blocked. Tests use disposable data and software
fixtures; the visible test window and real credentials were left alone.

| Finding | Implemented and exercised offline | Still required |
| --- | --- | --- |
| 1. Administrator | `bridge/src/{prf.rs,windows.cpp}` and `tests/hardware.rs`: separate primary and backup slots, fresh challenges, HTTPS origin, RP hash, credential, ES256, UP/UV, USB and first PRF output. Reopening each slot checks repeatability. Legacy headers remain readable. | Approve the permanent RP and origin. API 9 was reported; prove actual PRF support, cancellation, distinct physical tokens and reconnect on the intended hardware. The reconnect prompt alone cannot prove unplugging. |
| 2. History | `src/repository/checkpoint.rs`, `tests/checkpoints.rs`: the Windows bridge checks the header, exact heads and generation against per-user state, including interrupted publication. Explicit backup restore reports unknown freshness. | Same-account changes to both stores, reinstall, protected epochs and physical power loss remain outside this guarantee. Legacy vaults lack independent pins. |
| 3. Recovery | A two-key vault verifies a probe on a separate backup before edits or Drive sync. A primary-only vault allows both without a drill; loss of the sole credential without offline recovery is permanent. `tests/device_trust.rs` exercises serialized grants and rotation. | Verify separate physical storage, Windows DPAPI pairing, out-of-band approval and revocation in running clients. An optional offline slot wraps the same administrator secret. Restore-only permissions are enforced by the application, not a separate cryptographic authority. |
| 4. Lifecycle | Native recovery handles are bound to path and mode; lock invalidates them. Windows forwards HID removal and minimizes on workstation lock. Widget tests simulate removal during unlock, normal use and key swaps. | Check real HID and WTS events, secure memory and clipboard exposure. Lock can discard a response while native work finishes. A cancellation check immediately precedes export publication; it cannot atomically cancel an OS rename already in progress. |
| 5. Packaging | `.github/workflows/check.yml` stages the CLI and DLL, checks the extracted app with `.github/scripts/check-windows.ps1`, and gates upload. | Run the modified workflow and test the signed package on Windows. No new preview was published. See [dependency review](dependency-review.md). |
| 6. Local storage | `tests/portable.rs`, `tests/parser_faults.rs`: legacy restore, corruption, cancellation, Linux destination replacement. | Path transfers now stream and virtual folders are implemented. Bounded history, Windows path and storage faults, large media and migration remain release work. |
| 7. Drive | `src/sync.rs` and `src/repository/replica.rs`: encrypted queue, account binding, resumed transfers and signed announcements. | Windows OAuth, DPAPI tokens, foreground transfers and single-version recovery using a separately pinned inventory are implemented. Live Drive, unattended execution and physical cross-device verification remain open. |
| 8. Redundancy | Backup copies layout IDs and parity. Independent-layout recovery, reserve calculations, loss drills and local scrub are tested. | Validate Windows capacity enforcement in the app, scheduled checks, independent media and review workflow before automation. |
| 9. Platforms | Windows open/save dialog callbacks tested with fixtures; Android debug APK checked for both ABIs, screen protection and backup rules. | Native dialogs, physical privacy tests, Apple builds, Android provider integration on device, iOS providers and secure media capture. |

**Decision:** keep release blocked. The hardware path has no automatic software
fallback. An unconfigured Windows build cannot create a new hardware vault.
