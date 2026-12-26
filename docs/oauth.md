# Google Drive authorization

The publisher registers a Google Desktop OAuth client per desktop platform,
enables Drive, and supplies the public client ID to Cargo at build time via
`CRYPTOFILE_GOOGLE_WINDOWS_CLIENT_ID`, `CRYPTOFILE_GOOGLE_LINUX_CLIENT_ID`, or
`CRYPTOFILE_GOOGLE_MACOS_CLIENT_ID`. The Windows preview reads the matching
Actions repository variable. Missing configuration disables Drive. Hosts also
need protected token storage. Mobile requires native redirects and mobile
client registrations; desktop loopback is disabled there.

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
