# Cryptofile implementation and handoff plan

manorit2001/cryptofile · master

## Start here

Goal: make the same encrypted vault usable across Android, iOS/iPadOS,
Windows, Linux, macOS and the browser. Verify discovery through Google Drive,
unlock with the enrolled YubiKey, efficient sync and offline access. Recovery
must work without an app vendor or paid service. Browser writes are limited
to local development pending production delivery and security review.

**Pre-release. Use disposable data only.** The format is not stable and an
independent security review is outstanding. Keep secrets and real vaults out of Git.

### Acceptance and coverage

Follow [AGENTS.md](AGENTS.md). Demonstrate each new behavior, bug fix and
corner case with integration or end-to-end evidence. Only those suites count
toward project coverage. Track uncovered journeys alongside line reports.
An emulator, software credential or mock server cannot close a physical-key
or live-service gate. Record the commit, platform and remaining limitations.

| Phase | Implemented | Open gates |
|---|---|---|
| 0 | Encrypted immutable chunks and corruption tests | Real storage faults and power loss |
| 1 | File manifests, streaming path transfers, virtual folders, signed encrypted snapshots, immutable history, offline CLI and backup | Large histories, extended metadata, power-loss testing and rollback-resistant checkpoint storage |
| 2 | Wrapped recovery keys, Windows USB WebAuthn PRF adapter and software fixtures, Windows DPAPI device pairing, signed grants, paired offline restore and key rotation primitives | Physical PRF validation, mobile credential storage, device management UI, revocation and recovery drills on hardware |
| 3 | Persistent transfer queue, encrypted Drive announcements, two-way sync while unlocked, conflict review and pinned recovery | Live cross-client authorization, physical recovery and background scheduling |
| 4 | Ciphertext parity and staged repair, verified backup, retention review and signed scrub timestamps, publication pause | Independent media loss drills, scheduling, review workflow, capacity and power measurements |
| 5 | Flutter workspace, recent desktop folders, optional backup and recovery enrollment, versioned file edits, idle lock, Rust FFI and CLI | Native picker and hardware validation, iOS providers, Apple builds, media capture and physical device tests |

See [README.md](README.md), [Windows workflow audit](docs/windows-workflow-audit.md)
and [offline dependency review](docs/dependency-review.md). The earlier preview's
CI and emulator results do not cover the current changes. The roadmap below
retains the full acceptance criteria.

    cargo fmt --all --check
    cargo clippy --workspace --locked --all-targets -- -D warnings
    cargo test --workspace --locked

**Next acceptance gate: Windows hardware and recovery.** An approved app-owned
RP ID, two distinct compatible tokens and permission to enroll disposable
credentials are prerequisites. Validate the extracted build with both tokens,
including reconnect, interrupted setup, cancellation and offline restore. The
per-user checkpoint is outside the vault but remains writable by the same user.
Protected epoch storage, migration and approved peer enrollment remain open.

## Boundaries and design decisions

- Share a Rust engine across a Flutter UI and a standalone Rust recovery CLI.
  Keep UI, platform key adapters and providers separate. Introduce modules
  as needed. Prefer opaque session handles over raw key material across FFI.
- Limit ingestion to user-selected files, app-owned capture and explicit
  imports. Never walk arbitrary roots, encrypt sources in place, delete
  originals or request broad storage/accessibility privileges. No remote wipe,
  command execution, unattended destructive restore or automatic purge.
- Treat storage, remote metadata, filenames and peer input as untrusted.
  The current local store assumes an app-private directory. Harden against
  symlinks, reparse points, traversal, duplicate names and resource exhaustion
  before supporting external sources. Restore to a new isolated destination.
- Aim to withstand storage disclosure, corruption, lost devices and malicious
  sync changes. A compromised unlocked endpoint can steal plaintext and keys.
  An authorised writer can publish bad versions. OS-level deletion, side
  channels, provider outages, denial of service and universal ransomware
  prevention are outside guarantees. Sizes, object counts and timing can leak.

## Roadmap and verification gates

Each phase is planned unless explicitly marked complete. Keep changes small
and independently reviewable. Do not freeze the format before review.

### 0. Chunk store — prototype complete

Random XChaCha20-Poly1305 nonces, BLAKE3 IDs over encoded ciphertext,
4 MiB maximum plaintext chunks and no-clobber publication. The digest
requires a trusted expected ID. Randomised writes do not deduplicate equal
plaintext. No production durability guarantee. Add fault injection for
disk full, permission errors, concurrent writers and power loss.

### 1. Local repository and independent recovery

Extend encrypted directory manifests
for names, metadata, thumbnails and search data. Use opaque object IDs.
Stage immutable chunks first, verify them, then publish a signed, encrypted
snapshot referencing its parents and device identity. Commit local state
transactionally. Rebuild indexes from snapshots. Interrupted writes may leave
orphans but must not hide earlier data. Defer garbage collection.
Document byte formats, limits and migration rules. Ship portable test vectors.
The recovery CLI must verify a selected snapshot and restore to a fresh path
without Flutter, network access or an active Google account. Fail closed on
authentication failure and report missing objects without overwriting files.

### 2. Keys, device trust and recovery

- Use reviewed libraries and OS randomness. Design random master, vault and
  file keys with authenticated wrapping and domain-separated derivation.
  Keep the master key off ordinary peers. Grant only selected vault access.
  Specify versioned context binding and get cryptographic review before use.
- YubiKey 5C NFC is the preferred administrator credential. Prototype FIDO2
  PRF with required verification and presence, fixed relying-party identity,
  credential ID and persistent random salt per slot. Verify real output on
  repeat unlock. An ordinary passkey signature cannot derive this key.
  Avoid assuming raw CTAP and WebAuthn outputs are interchangeable.
- Run an early compatibility spike on Windows, Android USB/NFC and iPad USB-C.
  Document OS, browser, firmware and PRF results. If PRF is unavailable,
  report it explicitly. Offer separately approved device pairing. Never
  silently weaken a hardware-only vault. Document RP/domain loss recovery.
- Pair by verifying a fresh challenge and device public key out of band
  with QR and matching confirmation codes. Require administrator approval.
  Use platform-protected device keys where supported (Keystore, Secure
  Enclave, TPM). Verify capabilities at runtime. Biometric unlock is optional
  and grants independent access on enrolled devices. PRF outputs and plaintext
  can enter client memory. Minimise lifetime, clear buffers and redact logs.
- Support independently wrapped keys for a backup YubiKey and offline
  high-entropy recovery secret. A primary credential alone allows local edits
  and Drive sync. Without another credential or an offline recovery key, loss
  of the primary means permanent loss of access, including to Drive copies.
  Once a backup key is enrolled, verify a fresh copy before editing or syncing.
  Keep the recovery drill as a release gate before using real data. Back up
  headers and slots separately from the device.
  Revoke lost devices, rotate keys for future writes and assess re-encryption
  for existing data. Revocation cannot retract previously copied secrets.
- Default to locking after five minutes idle, screen lock and backgrounding.
  Lock on token removal where detectable. Require fresh admin verification
  for enrolment, recovery changes and destructive retention decisions.

Gate: enrol a fresh device, unlock offline, recover after losing the primary
key and reject substituted enrolment keys, invalid signatures and stale grants.

### 3. Google Drive and multi-device replication

Provide Connect Google Drive via system OAuth and supported native SDKs.
The developer configures OAuth clients, redirect URIs and consent. Users
supply no API keys. Automatic sync requires Drive API calls internally.
Request drive.file and verify cross-client access under one Google project
before committing to this design. Keep tokens in platform credential storage.
Google auth never unlocks a vault. Disconnecting must preserve local data.

Queue encrypted objects durably, use resumable uploads with bounded retry,
verify downloads by expected digest and AEAD when unlocked. Upload snapshots
last. Track remote object IDs independently of filenames. Handle duplicate
retries, offline edits, quota exhaustion, expired grants and partial uploads.
Keep conflicting heads, including delete/edit conflicts, for review.
A deletion is a reversible tombstone. No automatic destructive propagation.
Block unknown signers and retain independent last-seen checkpoints. A signed
old snapshot can still be replayed, especially on a fresh device.

Default full offline mode keeps verified encrypted data in persistent
app-private storage outside disposable caches. Show verified bytes, pending
objects, last checked snapshot and errors. Never claim full coverage with
unverified or missing objects. Offer selective, on-demand and upload-only
policies explicitly. No silent eviction. Warn on low space. Allow Wi-Fi-only,
charging and manual sync. Mobile background execution is best effort.

Gate: restore a complete verified replica in airplane mode after restart.
Simulate Google account loss, conflicting devices, 429s, quota failures,
interrupted upload, reordered delivery and malicious deletion or rollback.

### 4. Redundancy, retention and ransomware recovery

- Offer local parity off, 10%, 20%, 50%, custom and optional full mirror.
  Trial 10% subject to capacity and battery measurements. Encode ciphertext
  using a maintained Reed–Solomon implementation. Authenticate stripe layout,
  lengths and shard digests. A 10+2 group tolerates two identified erasures.
  Stage repairs separately, verify before publication and preserve originals.
  Same-disk copies do not cover device failure. Protect manifests too.
- Trial 10% free-space reserve and weekly charging-only scrubs. Report health,
  last restore drill and estimated overhead. Never evict the last good copy.
- Retain historical snapshots. Proposed retention targets are 30 daily,
  12 weekly and 12 monthly. Automatic permanent deletion stays off. Require
  reviewed reachability analysis, an independent backup and admin confirmation
  before introducing cleanup. Never prune during sync or suspected compromise.
- Pause publication for review on unusual bulk replacements or deletion.
  Initial test thresholds: over 5% of existing files changed in ten minutes
  or over 20 deletion requests in one minute. Tune against real workloads.
  Exempt initial imports only from change-rate heuristics. Keep prior heads.
- Drive tokens can delete app-created files. Append-only client behaviour
  cannot enforce cloud immutability. Provide independently controlled offline
  SSD export or retention-locked storage outside ordinary sync credentials.
  Test restoration after losing both the primary device and Drive contents.

Gate: corrupt shards up to and beyond tolerance, simulate hostile bulk edits,
verify rollback detection and restore an earlier version without data loss.

### 5. Flutter clients and direct capture

Build onboarding, recovery verification, vault browser, import/export,
device approval, integrity status, version history, restore preview and
per-vault settings. Show precise differences between stored, uploaded and
verified. Provide explicit camera and microphone permissions only when used.
Prototype direct in-memory capture into encrypted chunks. For locked capture
use an authenticated vault public key and reviewed hybrid encryption with an
isolated incoming queue. Do not grant read access to the capture component.
Verify camera libraries, crash files, thumbnails, OS backups, app switcher
previews and logs for plaintext leakage. Disable unsupported secure capture.
Test large videos, screen locks, app termination and concurrent sync.

## Release and ongoing maintenance

Require cross-platform restore fixtures, parser fuzzing, simulated storage
faults, dependency and licence review, signed release provenance and external
security review before sensitive use. Verify resource limits on real phones.
Keep a backward reader or documented safe migration with rollback. Never
experiment on the only copy of data.

[Desktop releases](docs/releases.md) use GitHub Actions attestations over the
exact Windows, macOS and Linux archives, `SHA256SUMS` and source SBOM. This is
the production policy; external desktop signing and notarization are out of
scope. Verify provenance against the reviewed workflow and commit. Test launch,
credential access and upgrades under OS policy, including macOS restrictions on
Associated Domains. Manually dispatch on protected `master` for `vX.Y.Z` or
leave the version blank for `master-<full commit SHA>`. Keep the six nightly
previews separate. Android and iOS require independent platform signing on
`release/android` and `release/ios`.

Each handoff should update this file with implemented scope, decisions,
test commands and outcomes, remaining risks and one concrete next PR.
Link format or trust-boundary changes to a design note and regression tests.
