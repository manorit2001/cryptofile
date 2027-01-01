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
  is `https://<domain>`. The [macOS downloads](releases.md#desktop-signing-and-os-restrictions)
  lack the provisioned Associated Domains capability. An RP build flag alone
  cannot enable it.
  Apple registration is checked for an excluded ID after the system prompt.
- OS availability alone does not guarantee PRF support. An unsupported provider,
  origin mismatch, cancellation or failed assertion stops the operation.

## Troubleshooting Windows registration

Choosing a USB key in the Windows picker still creates a discoverable passkey.
Turning off **Use the passkey picker** before creating a vault selects direct
USB mode. Both use Windows Security. Switching modes cannot convert a credential
or change how an existing vault is unlocked.

Windows may save a credential before Cryptofile verifies the PRF output. If
creation fails, keep any credential that might protect a working vault. A new
registration cannot repair a credential created without `hmac-secret`.

For diagnostics, correlate the attempt time with **Event Viewer → Applications
and Services Logs → Microsoft → Windows → WebAuthN → Operational**. On Windows
builds that emit these fields, compare `MakeCredential` completion with the
`prf.enabled` and `hmacCreateSecret` flags in `registrationResponseJSON`. A
completed registration alone does not establish that the provider returned a
usable secret. Share only the flags, event IDs and error codes. Raw event logs
can include credential identifiers, user handles and request data.

## Publishing associations for cryptofile-app.github.io

The publisher must control `cryptofile-app.github.io` and use that exact RP ID
in the app build. From the repository root, generate only the associations for
platforms you actually release. Substitute real values; the tool contains no
production signing identities and does not deploy anything:

```sh
python3 scripts/passkey_associations.py generate --output /path/to/site \
  --android-sha256 'AA:BB:...:FF' --apple-prefix 'ABCDEFGHIJ'
```

Omit either option if that platform is not being published. The Android value
must be all 32 colon-separated hexadecimal bytes of the **installed app's**
signing certificate SHA-256 fingerprint. For Play App Signing use the app
signing certificate, not the upload certificate. Obtain it from the Play
Console or inspect the actual signed APK with `apksigner verify --print-certs`.
The Apple prefix must be the actual App Identifier Prefix in the signed app's
`application-identifier` entitlement or provisioning profile; it is not
necessarily the Team ID. The bundle ID must be `org.cryptofile.cryptofile`.
Confirm the signed app also has the Associated Domains entitlement above. Never
provide private keys or credentials to this tool. Replace the illustrative
values above with real ones: the abbreviated fingerprint is deliberately invalid.

Empty allowlists are currently live; they grant no app access. Generate into a
fresh directory: the tool creates files under `.well-known` and refuses to
overwrite existing files. Review the generated files, then replace the live
site files through your normal publication process. After publication, run the
same inputs against the live site:

```sh
python3 scripts/passkey_associations.py verify \
  --android-sha256 'AA:BB:...:FF' --apple-prefix 'ABCDEFGHIJ'
```

Verification requires HTTPS 200 without redirects and exact parsed JSON
matching the generated associations. Android requires `application/json`.
For Apple, the origin may serve `application/json` or
`application/octet-stream`, but the tool also checks Apple's CDN at
`https://app-site-association.cdn-apple.com/a/v1/cryptofile-app.github.io`:
it must return `application/json` and the same exact association. A stale CDN
response fails verification even when the origin is correct. MIME parameters
such as charset are allowed. Verification does not check the signed app,
entitlements, provider behavior, or the Android origin build define. Run
`python3 -m unittest discover -s scripts -p 'test_passkey_associations.py'`
for the local tests.

GitHub Pages does not provide custom response header configuration. On 2026-12-27,
the extensionless Apple origin file returned `application/octet-stream`, while
the Apple CDN returned HTTP 200 `application/json` with
`Apple-Origin-Format: json`; both contained empty `webcredentials.apps` lists.
This is evidence for the current empty file, not a guarantee for future
publishes. Check both endpoints after replacing it, and allow for CDN caching;
do not claim Apple association support until verification succeeds. If the CDN
cannot serve the correct association, use hosting that serves the exact origin
path appropriately over HTTPS without a redirect.

## Physical key interoperability

The same physical key can hold several independent credentials. Test the same
credential ID, RP ID, user verification and PRF input across clients. A second
registration on the same key does not demonstrate interoperability.

- **Linux:** the existing direct adapter uses `com.manorit.cryptofile`, a raw
  salt and a 64-byte ES256 public key. Browser passkey slots use a DNS RP,
  WebAuthn PRF inputs and a 65-byte uncompressed public key. Preserve both
  formats. [WebAuthn PRF](https://www.w3.org/TR/webauthn-3/#prf-extension)
  specifies a domain-separated salt and the user-verified `hmac-secret` result.
  [libfido2](https://developers.yubico.com/libfido2/Manuals/fido_assert_set_hmac_salt.html)
  exposes the required request controls. The Linux release selects the native adapter for
  `cryptofile-app.github.io`. It checks the credential, challenge, signature,
  user verification and RP. Counters are tracked only within one adapter
  lifetime. Physical cross-client unlock still needs verification. A hosted relay is not a prerequisite of
  the CTAP2 extension.
- **Apple:** `client/apple/PasskeyAdapter.swift` requests the
  [platform provider](https://developer.apple.com/documentation/authenticationservices/asauthorizationplatformpublickeycredentialprovider)
  for iCloud Keychain. Builds with Swift 6.3 or later also offer the
  [physical security key provider](https://developer.apple.com/documentation/authenticationservices/asauthorizationsecuritykeypublickeycredentialprovider)
  with PRF support for [registration](https://developer.apple.com/documentation/authenticationservices/asauthorizationsecuritykeypublickeycredentialregistrationrequest/prf-964zl)
  and [assertion](https://developer.apple.com/documentation/authenticationservices/asauthorizationsecuritykeypublickeycredentialassertionrequest/prf-7pp6b)
  starting in iOS and macOS 26.4. Earlier systems use the platform provider.
  Physical YubiKey interoperability still needs verification.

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
