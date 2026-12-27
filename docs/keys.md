# Key custody and offline pairing (experimental v1)

Use disposable data. Independent review and protected state storage remain open.
`Repository` reads legacy recovery slots and signed hardware headers. The
Windows adapter in `bridge/src` uses the native WebAuthn PRF path; the USB
hardware matrix below remains unverified. An approved `Vault` can call
`restore_snapshot` with a trusted snapshot ID. Raw `Store` callers manage their
own keys and do not acquire these controls.

## Provision and recover

The [native app](client.md#workflow) starts with a primary credential by
default. The signed hardware header can omit the backup slot. This allows
local edits and encrypted Drive sync, including on a separately enrolled
owner copy. Google cannot unlock the vault if all credentials are lost.
Adding a backup requires the primary credential, a distinct credential that
reopens the same vault, and the trusted checkpoint. The checkpoint temporarily
accepts the two exact header hashes across the atomic header replacement;
the next checked unlock finalizes an interrupted transition. After enrollment,
verify a fresh backup before further edits. Older clients cannot read a vault
while its backup slot is absent.

For the two-credential provisioning procedure:

1. Start with the **backup**. `Admin::provision_recovery` returns a `Slot` and
   a random 32-byte `Secret`. Keep the secret offline, separate from the slot.
   Never use a password. For hardware-only policy use `Admin::provision_prf`
   with the backup token instead. Pin `Slot::admin_id()` at creation, outside
   untrusted storage. Provisioning returns no usable admin session.
2. Read back the saved slot and independently stored secret with `Slot::recover`,
   or repeat the backup token operation with `Slot::unlock_prf`. Supply the pinned
   admin ID. Use `Admin::add_prf` to wrap the same master for a distinct primary
   credential. `add_recovery` explicitly adds an independent software recovery
   path; disable this operation and device grants under hardware-only policy.
   The host must enforce policy, distinct credentials and physical separation.
3. Reopen the backup to `create_vault`. Save the `Header` and separately pin
   its `VaultState` (vault ID, epoch, administrator verification key). Each
   admin action consumes a new unlock and expires after five minutes. Use
   `Admin::open` and `Vault::put_file` to store a disposable known file. Keep
   its `FileKey`, trusted `FileVersion` and manifest `ObjectId` together.
4. **Before real imports**, disconnect the primary device and network. From a
   separate backup, reopen with the backup credential, open the header and
   `Vault::restore_file`; compare every byte. Block imports until this succeeds
   and repeat after recovery changes. Rust requires a slot round trip, but only
   the host can attest to an independent recovery drill. Back up all epochs'
   headers, slots, trusted metadata, file envelopes and encrypted objects off
   device. Losing every usable slot or the encrypted data is unrecoverable.

## Platform boundary

`VerifiedPrf` is a trusted integration point. Supply one fixed, application-owned
RP ID from trusted configuration. The adapter must verify an allowed HTTPS
origin, RP hash, fresh challenge, credential ID and registered assertion signature,
require both user presence and verification, and return exactly the WebAuthn
PRF extension's 32-byte first output for the slot salt. Check hardware policy at
registration and capabilities on every use. Reject cancellation, missing UP/UV,
invalid assertions and missing extension output; report `Unsupported` for missing
PRF support. Never substitute a signature or raw CTAP hmac-secret output. Each
slot persists its own random salt. Repeat unlock after reconnecting the token;
AEAD verification checks reproducibility. No positive hardware result is claimed.

| YubiKey 5C NFC target | OS version | Browser/API | Firmware | PRF / repeat unlock |
| --- | --- | --- | --- | --- |
| Windows USB | runtime queried | WebAuthn API 9 reported | unknown | unknown |
| Android USB | untested | untested | unknown | unknown |
| Android NFC | untested | untested | unknown | unknown |
| iPad USB-C | untested | untested | unknown | unknown |

RP/domain loss can disable every same-RP slot, including the backup token. Use
an already provisioned independent offline recovery slot to register replacements
under a trusted new RP. Without one, hardware-only owners may lose administration;
a previously paired device can still export its selected vault. Never automatically
create a software slot or grant when PRF is unavailable.

## Pair, revoke and lock

- Transfer the pinned `VaultState` over an authenticated channel. On the new
  device call `Device::generate` and `request(state)`. Save the original request
  locally. Show the serialized request as QR and independently compare the full
  `Request::code()` digest (for example via a second authenticated scan). The
  administrator must verify the intended device and vault in person, reject old
  requests and pass the independently confirmed digest to `Admin::approve`.
  Recomputing both values from a received QR defeats substitution protection.
- Send the signed `Grant` back. `Device::unlock` requires the local original
  request and pinned current state. A new random challenge rejects grants from
  previous requests. Retain the accepted request and grant for repeat offline
  unlock. Protect `Device::secret()` locally; `from_secret` restores this
  **software** X25519 key. No TPM, Secure Enclave, Keystore, biometric or QR UI
  is implemented. Verify capabilities at runtime before claiming platform
  protection. A grant gives independent access to one vault epoch, never the master.
- On loss use `Admin::rotate`, durably advance the trusted epoch and header
  together, close old sessions, and reissue grants only to retained devices.
  Serialize rotations; prevent rollback and conflicting same-epoch headers in
  trusted storage. Old grants can still decrypt old copies. Re-encrypt existing
  data if required. Compromised master/slot credentials require migration to a
  new master; deleting a slot cannot invalidate copies. No remote revocation.
- `Vault` checks five-minute inactivity on next use. Schedule `lock()` on idle,
  screen lock, background and detectable token removal; drop pending admin and
  device secrets too. Require fresh verification for destructive retention in
  the host. `Zeroizing` reduces secret lifetime; PRF output, key copies and
  plaintext can enter process memory. Clear caller buffers and never log them.

## Wire context

OS randomness supplies master, vault, per-write file and device secrets. Each
wrap uses BLAKE3 derive-key with the role-specific `cryptofile … v1` label in
`src/keys.rs`, XChaCha20-Poly1305 with a fresh 24-byte nonce, and compact
`serde_json::to_vec` associated data (ordered Rust structs/tuples, byte arrays
as integer arrays). Slot context binds admin and credential (RP, ID, salt or
null); vault context binds state; file context adds file ID and generation.
Pairing uses ephemeral-static X25519, rejects noncontributory secrets, binds
request and sender public key, and strictly verifies an Ed25519 signature over
`(grant label, request, sender, wrap)` using the pinned admin key. The signing
seed is derived separately from the master. Preserve field order and labels;
version any format change. Bound input sizes before deserializing envelopes.
