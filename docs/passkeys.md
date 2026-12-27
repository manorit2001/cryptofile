# Passkey vaults

Passkey enrollment is opt-in at build time. Omit `CRYPTOFILE_PASSKEY_RP` to
leave existing transports unchanged. Set it to the lowercase DNS name controlled
by the publisher, without a scheme or path. Keep the name stable for the life
of the vault. No server receives vault contents or PRF outputs in this flow.

By default a passkey vault has separate backup and primary credentials.
[Deferred setup](client.md#workflow) registers only the primary at creation.
Each credential must return consistent 32-byte WebAuthn PRF results on
successive assertions before its slot is saved. Use independent providers where possible: two passkeys synced to
the same account share a failure mode. Save the optional offline recovery key.
An interrupted enrollment can leave credentials in the provider. The app
cannot delete them. Older raw CTAP2 and WebAuthn slots retain their original
mode. Configured builds default to passkeys. Direct security keys remain a separate option where supported.

## Publisher setup

- Windows WebAuthn API 6+: build with `--dart-define=CRYPTOFILE_PASSKEY_RP=<domain>`
  or use the [packaging settings](windows-build.md). Windows Security selects
  providers without a USB or external-only filter for passkey vaults. Windows
  decides whether to offer Hello, a phone or a security key. Providers must
  support discoverable ES256 credentials, user verification and PRF. Existing
  direct and legacy USB vaults still require their original keys.
- Android 14+: publish `/.well-known/assetlinks.json` with
  `delegate_permission/common.get_login_creds`, the application ID and the
  signing certificate's SHA-256 fingerprint. Build with
  `--dart-define=CRYPTOFILE_PASSKEY_RP=<domain>` and
  `--dart-define=CRYPTOFILE_ANDROID_ORIGIN=android:apk-key-hash:<digest>`.
  The digest is the unpadded base64url SHA-256 of the DER signing certificate
  installed on the device. Account for Play App Signing.
- iOS 18+ and macOS 15+: enable Associated Domains for the signed target,
  add `webcredentials:<domain>` to `com.apple.developer.associated-domains` in
  the signing entitlements, and publish `/.well-known/apple-app-site-association`
  with `webcredentials.apps` listing the signed application identifiers. Pass
  `--dart-define=CRYPTOFILE_PASSKEY_RP=<domain>` to Flutter. The expected origin
  is `https://<domain>`. The unsigned CI targets do not claim a domain.
  Apple registration is checked for an excluded ID after the system prompt.
- OS availability alone does not guarantee PRF support. An unsupported provider,
  origin mismatch, cancellation or failed assertion stops the operation.

## Linux browser development

Run from the repository root with a desktop browser and `xdg-open`:

```sh
cargo build --locked -p vault-bridge
cd client
flutter run -d linux --dart-define=VAULT_LIBRARY="$PWD/../target/debug/libvault_bridge.so" --dart-define=CRYPTOFILE_PASSKEY_RP=localhost
```

Use disposable data only. Other local sites share the localhost RP. Both Rust
and Dart restrict this transport to debug builds. Each prompt opens a local
page on a randomly selected port. Only WebAuthn options and responses cross the
loopback connection. The adapter checks the exact origin and a one-use token.
Locking cancels the pending request. This is a browser prompt for the Linux
client, not a web vault. The standalone `client/web/passkeys.mjs` adapter also
accepts an exact HTTPS origin and matching RP for integration into a trusted
site. No hosted site or production Linux relay is configured.
