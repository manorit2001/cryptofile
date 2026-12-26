# Google Drive desktop authorization

Create a Google OAuth **Desktop app** client and enable the Google Drive API. `oauth::connect` opens the system browser and requests only the `drive.file` scope, using PKCE S256 and a loopback redirect. Run it on a worker thread; its callback can cancel the wait by returning an error. The listener waits at most five minutes and HTTPS requests time out after 30 seconds.

The returned refresh token must be protected by the caller in an appropriate secure credential store; this module does not persist or log credentials. Call `oauth::refresh` to obtain an access token when needed. Desktop client secrets are not confidential. Google may restrict refresh-token issuance or require the application to pass verification.

The Windows build reads `CRYPTOFILE_GOOGLE_CLIENT_ID` and
`CRYPTOFILE_GOOGLE_CLIENT_SECRET` at Rust compile time. Both are distributed
with the desktop executable. Use only desktop client values, never a web-server
secret or a user token. Without them the Drive controls stay disabled. Connect
opens the system browser only on request. Tokens are stored under per-user
Windows DPAPI. Disconnect removes the local token; revoke the Google permission
separately. A changed refresh token may require reconnecting. Disconnecting does
not reset the queue’s account binding or delete local or remote files.
