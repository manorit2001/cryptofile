# Google Drive authorization

The publisher registers a Google Desktop OAuth client per desktop platform,
enables Drive, and supplies the public client ID to Cargo at build time via
`CRYPTOFILE_GOOGLE_WINDOWS_CLIENT_ID`, `CRYPTOFILE_GOOGLE_LINUX_CLIENT_ID`, or
`CRYPTOFILE_GOOGLE_MACOS_CLIENT_ID`. The Windows preview reads the matching
Actions repository variable. Missing configuration disables Drive. Hosts also
need protected token storage. Mobile never uses the desktop loopback callback.

Connect Google Drive opens the system browser on request. Authorization uses
PKCE S256, random state, an IPv4 loopback callback and only `drive.file`.
Neither code exchange nor refresh sends a client secret. Verify both against
the registered Google client before release: PKCE alone does not guarantee
Google accepts an omitted secret for a particular desktop registration.

Windows uses current-user DPAPI. Each vault and client registration has a
separate token slot. Reconnect after switching clients. Previous preview
tokens remain in their old slots; revoke obsolete grants through Google.
Disconnect removes the current local token. It leaves the account binding,
local files and remote files intact. Refresh token rotation may require reconnecting.

## Mobile

For iOS, register the signed app’s bundle ID (currently `org.cryptofile.cryptofile`)
and pass `CRYPTOFILE_GOOGLE_IOS_CLIENT_ID` as an Xcode build setting to the
Rust build phase. Use an iOS client, never a Desktop or Web client. The system
`ASWebAuthenticationSession` owns the callback for the reversed client ID,
`com.googleusercontent.apps.<prefix>:/oauth2redirect`. The app checks the exact
redirect, one-time state, active vault and five-minute deadline. Rust keeps the
PKCE verifier and access token in memory. Lock or disconnect clears them;
reconnect after expiry. No offline access is requested on iOS. A live grant
and callback must still be verified with the publisher registration.

Android requires a Google Android client registered for the package name and
signing certificate SHA-1. Use Google Play services AuthorizationClient and its
activity result for Drive authorization. The Android adapter is unavailable in
this build; the iOS private scheme is never registered on Android. The Android
SDK dependency and publisher registration are outstanding.
