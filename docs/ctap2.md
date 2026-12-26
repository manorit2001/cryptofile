# Direct security keys

The `vault-bridge/ctap2` feature links libfido2. Direct credentials use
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
The Windows feature uses a non-persistent credentials prompt and needs native
libfido2 and its runtime dependencies. Windows may restrict raw FIDO HID access;
there is no elevation, Windows Hello fallback or permission change. Neither
mobile OS has a wired device transport yet. Linux does not provide Drive custody.

During enrollment insert only the backup key, then replace it with the primary
when prompted. Both require a PIN, ES256 and the HMAC extension. Registration
excludes the backup credential on the second key. The repository reopens each
slot before publishing. Save optional offline recovery separately.

The offline tests exercise libfido2 verification using generated ES256 signatures
and injected extension output. They do not exercise USB, PIN exchange, authenticator
firmware, attestation trust roots or actual device-generated secret repeatability.
Physical enrollment, reopen with each key, removal and recovery need a separate
approved hardware run. No configuration value or signature replaces the secret.
