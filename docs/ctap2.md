# Direct security keys

Direct security-key mode is suitable for local use in the native app. You can
open the same vault on another native installation with compatible direct-key
support using the same enrolled credential on your physical security key.
Windows and the libfido2 adapters on Linux, Android and iOS use the same
raw CTAP2 slot format. Reopening a vault with the same physical key across
Windows and these platforms has not been verified. Test with a disposable
vault before relying on that combination.

Fresh installations do not automatically share a vault. Sharing, copying, or
syncing the encrypted vault makes it available elsewhere but does not grant
access to unlock it.

To open the same vault in both the browser and the native app, use [passkey
mode](passkeys.md) with WebAuthn PRF, even if you use the same physical key.

On Linux, Android and iOS the `vault-bridge/ctap2` feature links libfido2. Direct credentials use
`com.manorit.cryptofile` on every host. The signed vault header distinguishes
raw CTAP2 `hmac-secret` from WebAuthn PRF. Previous WebAuthn slots retain their
saved RP. The client does not retry a failed assertion using another protocol.

On Linux with libfido2.so.1 (tested offline with 1.10.0):

```
cargo test --locked --offline -p vault-bridge --features ctap2
cargo build --locked --offline -p vault-bridge --features ctap2
```

Use the built `target/debug/libvault_bridge.so` as Flutter's `VAULT_LIBRARY`.
The Linux PIN prompt requires an attached terminal and `/usr/bin/systemd-ask-password`.

Windows uses Windows Security for both registration and assertions. Only enter
the key PIN in the system prompt. Cryptofile gives key-switch instructions but
never requests the PIN. Direct mode requires user verification and an external USB key.
[Passkey mode](passkeys.md) lets Windows select a provider. For raw slots, `WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG`
passes the original 32-byte salt unchanged. For legacy WebAuthn slots the flag
is clear, so Windows applies the PRF transform. Neither path falls back to a
platform or synced passkey, or to an app-managed PIN prompt.

Android and iOS use NFC for direct keys; mobile USB is unsupported.

By default, register the primary key and use it again to authorize
[adding a backup later](client.md#workflow). If you choose two keys at
creation, insert only the backup key, then replace it with the primary
when prompted. Both require a PIN,
ES256 and the HMAC extension. Registration excludes the first credential on
the second key. The repository reopens each
slot before publishing. Save optional offline recovery separately.

The offline tests exercise libfido2 verification using generated ES256 signatures
and injected extension output. They do not exercise USB, PIN exchange, authenticator
firmware, attestation trust roots or actual device-generated secret repeatability.
Physical enrollment, reopen with each key, removal and recovery need a separate
approved hardware run. No configuration value or signature replaces the secret.

## NFC on Android and iPhone

Use a PIN-enabled, NFC-capable CTAP2 key with `hmac-secret`. Enable NFC
before starting the app. For two-key setup, enter the backup PIN and keep
the backup key in the field through registration and repeat assertions. Move
it away before presenting the primary key. The new vault uses exactly the
same RP and slot format as the direct desktop adapter. Native code exchanges
ISO 7816 APDUs; the shared libfido2 adapter performs the PIN protocol and
verifies assertions. The app never falls back to a platform passkey.

On mobile, the two-key drill verifies the backup key against a separate copy
in app-private storage. It does **not** protect against losing the phone or
uninstalling the app. Keep a separate off-device backup. The recovery secret,
if requested, must be stored independently too.

Build Android native libraries with `scripts/android.sh arm64-v8a` and
`scripts/android.sh x86_64` before packaging Flutter. A device iOS build
uses `scripts/apple.sh`; simulators do not advertise NFC. The native build
requires the pinned mobile dependencies. Neither device transport has been
verified with a physical key. Do not enroll production keys for testing.
