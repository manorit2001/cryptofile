# iOS signed release

The `iOS signed release` workflow runs profile tests and an unsigned device build with a synthetic Google client ID on `preview/windows-desktop`. Preview runs cannot upload a release artifact or enter the signing job. To sign, push a reviewed change to the protected `release/ios` branch in `manorit2001/cryptofile` or dispatch the workflow on that branch once it exists on the default branch. The `ios-release` environment must allow only `release/ios`. Signing is mandatory and independent of [desktop releases](releases.md). Keep its required reviewers, disabled administrator bypass and branch restriction configured, and protect the branch with the matching ruleset. Repository administrators control these settings; workflow checks cannot replace them. Anyone able to change the protected workflow or approve a malicious release can exfiltrate signing credentials.

Configure these GitHub Actions variables (repository or `ios-release` environment):

* `CRYPTOFILE_GOOGLE_IOS_CLIENT_ID`: Google iOS OAuth client ID for `org.cryptofile.cryptofile`. This is required in the build job, so define it at **repository** scope. The native bridge embeds it; ASWebAuthenticationSession derives `com.googleusercontent.apps.<client-id-prefix>` as its callback scheme. The app does not register a URL type in Info.plist. The workflow checks the client ID and callback scheme prefix in the built executable; test the actual callback on a device.
* `APPLE_TEAM_ID`: ten-character Apple team ID.
* `APPLE_DISTRIBUTION_CERT_SHA256`: SHA-256 fingerprint of the Apple Distribution certificate, as hexadecimal, optionally colon-separated. Verify this value independently before storing it.

Configure these `ios-release` environment secrets:

* `APPLE_DISTRIBUTION_P12_BASE64`: base64 of the Apple Distribution PKCS#12 containing the certificate and private key.
* `APPLE_DISTRIBUTION_P12_PASSWORD`: its export password.
* `APPLE_PROVISIONING_PROFILE_BASE64`: base64 of the App Store distribution `.mobileprovision` for the exact bundle ID, team and certificate. Enable Associated Domains and NFC TAG reading on the App ID and profile.

The unsigned build uses no signing secrets. The approved signing job uses a fresh runner, imports the key into a temporary keychain, checks profile expiration, team, bundle, certificate membership, distribution entitlements, certificate expiration and fingerprint, then signs the app and verifies its signature and entitlements. It never launches the app. The keychain and decoded credentials are removed even on failure; the ephemeral GitHub-hosted runner is discarded. The resulting `cryptofile-ios` artifact contains `cryptofile-ios.ipa` and is retained for seven days. The intermediate unsigned artifact is retained for one day. Nothing is uploaded to Apple automatically.

This produces an App Store-distribution IPA, not an ad hoc device-installable build. App Store Connect validation, TestFlight, real-device NFC/passkey/OAuth testing, domain association hosting and Apple account configuration remain separate. A successful signature does not establish that Apple will accept the IPA or that the app is secure. The build toolchain and downloaded dependencies execute before signing; branch protection and review of workflow/build changes are essential. The signing job processes the build artifact with platform tools, so it is not a sandbox against malicious crafted input.
