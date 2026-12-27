# Google Drive authorization

The publisher registers a Google Desktop OAuth client per desktop platform,
enables Drive, and supplies the public client ID to Cargo at build time via
`CRYPTOFILE_GOOGLE_WINDOWS_CLIENT_ID`, `CRYPTOFILE_GOOGLE_LINUX_CLIENT_ID`, or
`CRYPTOFILE_GOOGLE_MACOS_CLIENT_ID`. The Windows preview reads the matching
Actions repository variable; the Linux check build and macOS build do likewise.
Configured builds check that the public ID is present in the resulting native
library or application. Missing configuration disables Drive. Hosts also
need protected token storage. Mobile never uses the desktop loopback callback.

Connect Google Drive opens the system browser on request. Authorization uses
PKCE S256, random state, an IPv4 loopback callback and only `drive.file`.
Neither code exchange nor refresh sends a client secret. Google documents the
secret as optional for desktop token requests; verify exchange and refresh with
the publisher registration before release. See [Google's installed-app OAuth
documentation](https://developers.google.com/identity/protocols/oauth2/native-app).

Windows uses current-user DPAPI. Linux uses libsecret and the default Secret
Service collection; macOS uses the default Keychain. Unlock the store before
connecting. An unavailable or locked store disables Drive. No refresh token is
written to the vault or a plaintext fallback file. Linux and macOS expose this
store only to Drive; it grants no peer or hardware enrollment capabilities.
The sandboxed macOS app needs network client access for Google and network
server access for the local OAuth callback.

Each vault and client registration has a
separate token slot. Reconnect after switching clients. Previous preview
tokens remain in their old slots; revoke obsolete grants through Google.
Disconnect removes the current local token. It leaves the account binding,
local files and remote files intact. Refresh token rotation may require reconnecting.

## Mobile

For iOS, register the signed app’s bundle ID (currently `org.cryptofile.cryptofile`)
and pass `CRYPTOFILE_GOOGLE_IOS_CLIENT_ID` as an Xcode build setting to the
Rust build phase. The unsigned device workflow takes the same name as an
Actions repository variable and checks that the built executable contains
the configured public ID. Leaving it empty keeps Drive disabled on iOS.
The [signed iOS release](ios-release.md) requires the public ID and a matching
Apple signing identity and provisioning profile. Keep Apple signing secrets in
the protected `ios-release` environment. Google’s iOS client ID is public and
belongs in the repository variable, never in the signing certificate.

Use an iOS client, never a Desktop or Web client. The system
`ASWebAuthenticationSession` owns the callback for the reversed client ID,
`com.googleusercontent.apps.<prefix>:/oauth2redirect`. The app checks the exact
redirect, one-time state, active vault and five-minute deadline. Rust keeps the
PKCE verifier and access token in memory. Lock or disconnect clears them;
reconnect after expiry. No offline access is requested on iOS. A live grant
and callback must still be verified with the publisher registration.

Android uses Play services `AuthorizationClient` for `drive.file`. Register
`org.cryptofile.cryptofile` and each signing certificate SHA-1 as an Android
client in the publisher project. Play services identifies the caller; no
client secret or private URL scheme is distributed. The access token stays
in memory for at most 50 minutes or until lock, and may expire sooner.
If Google consent backgrounds the app, the vault locks and drops that result.
After consent, unlock and reconnect to use the already granted permission.
Disconnect clears the local session. Revoke grants separately through Google.
