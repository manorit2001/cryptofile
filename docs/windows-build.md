# Local Windows preview package

This produces the same portable layout as the Windows CI build, not a signed or release-approved package. It does not launch the app or exercise its hardware, UI, or transports. See [Windows workflow audit](windows-workflow-audit.md) for release blockers.

On Windows x64, prepare the repository, Rust toolchain and cached dependencies, Flutter 3.50.4 and its Windows desktop artifacts, Visual Studio C++ tools and Windows SDK, and the Flutter package configuration in `client/.dart_tool` beforehand. Preparation is separate from this script; Cargo runs with `--offline`, Flutter resolves packages with `--offline --enforce-lockfile`, and the build runs with `--no-pub`. Flutter can still attempt to fetch missing SDK artifacts: disconnect the machine from the network if an offline build is required, and prepare its cache beforehand.

No credentials are required to build. Successful pushes to the private
`preview/windows-desktop` branch produce a seven-day Actions artifact.
The publisher supplies `CRYPTOFILE_GOOGLE_WINDOWS_CLIENT_ID` as an Actions
repository variable or local build environment variable. See [OAuth](oauth.md).
For the [native passkey picker](passkeys.md), set `CRYPTOFILE_PASSKEY_RP`
to the publisher domain in the local packaging environment or Actions repository
variables. Leave it unset for USB-only enrollment.
The UI has no RP or Google credentials form. Existing WebAuthn credentials
retain their original protected RP for unlock. Both packages use the system Windows WebAuthn API (version 6 or later).
Windows Security handles PIN entry for external USB keys. No separate FIDO SDK,
app PIN dialog or elevation is required. Physical key compatibility still needs
verification. See [security keys](ctap2.md).

From PowerShell at the repository root, choose a new ZIP path whose parent exists:

```powershell
.\.github\scripts\package-windows.ps1 -Archive C:\packages\cryptofile.zip
```

The script refuses an existing archive or Flutter `client/build/windows` directory rather than silently packaging old output. Move that directory aside before retrying, including after a failed build. Rust builds into a new temporary target directory, whose path is printed and retained for inspection; remove it manually when no longer needed. The script checks the same required files as CI before making the ZIP. It does not run CI's extracted-archive tests, configure credentials, or sign the result.
