# Local diagnostics

Open **Diagnostics** on the locked screen or the browser locker. Reproduce the
problem once, then copy the report. Review it before sharing: timestamps and
operation names reveal activity. Copying puts the report on the system clipboard,
which can sync across devices. Clear removes the local history, not previous copies.
Cryptofile does not upload these logs automatically.

Native reports include Unix time in milliseconds, a process-local request number
(`0` outside a request), stage, outcome, optional numeric code, and request duration.
`unknown` means the field was unavailable or outside the approved vocabulary.
The same request number can recur after a restart or in another process. Use the
timestamp and the start and finish events together. CLI and desktop FFI use the
same per-user storage. Concurrent processes can overwrite records.

During Windows vault creation, Cryptofile waits for **Verify** after registration
and before each assertion. Use the same key for both checks: the first protects
the vault key and the second checks it can be reopened. Offline recovery adds a
third check with the primary key. Each button waits up to two minutes. Cancelling
or timing out leaves the vault unsaved, but the provider may keep the credential.
The folder is the destination; a folder name cannot resume a cancelled registration.

For Windows security keys, look for `webauthn.windows.registration`:

* `requested_hmac_secret` and `requested_prf` show what Cryptofile passed to Windows.
* `hresult` is the native result before translation; `mapped_status` is the Win32
  status. Check response version, `prf_enabled`, and transport before the final
  validation outcome. A successful registration followed by `missing_prf` means
  a credential may exist even though vault creation stopped.
* USB registration may show `prf_enabled=0` even when authenticator data contains
  extension results. `hmac_confirmed` means the key reported `hmac-secret: true`;
  `hmac_unconfirmed` stops setup. Confirmation alone cannot unlock a vault.
* `webauthn.windows.assertion` describes the subsequent secret evaluation. A
  missing result differs from an invalid signature or rejected USB transport.

The Windows API does not expose every CTAP packet or the provider’s internal
reason for a cancellation. Logs describe what the app requested and received.
They cannot prove which extensions reached a key. Avoid repeated registrations.

Windows keeps the last 256 events in `HKCU\Software\Cryptofile\Diagnostics`
with an in-memory fallback. Linux uses `$XDG_STATE_HOME/cryptofile/diagnostics`
(default `~/.local/state/cryptofile/diagnostics`), macOS uses
`~/Library/Application Support/cryptofile/diagnostics`, and mobile uses the app
support directory’s `diagnostics` subdirectory. These files rotate at 256 KiB
with one previous file. Storage is best effort; access failures can leave gaps.
If the native library cannot load, Flutter retains up to 128 events in memory.
The browser and local Python server each retain separate in-memory histories;
copy before reloading the page or restarting the server.

Reports use predefined labels and numeric status fields. Never paste a vault,
recovery key, PIN, OAuth token, raw WebAuthn response or provider log into a report.
