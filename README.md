# CryptoFile

CryptoFile is a local-first encrypted file vault. Keep files on your device,
use a compatible security key or passkey to unlock them, and optionally sync
an encrypted copy through Google Drive. The native clients and browser preview
share a Rust vault engine.

**Pre-release · Use disposable data only.** The format may change. Keep your
original files and an independent backup. Live cross-platform Drive access,
physical YubiKey interoperability and independent security review are still
open release gates.

## Try a preview

1. Download your platform’s package from the [nightly release](https://github.com/manorit2001/cryptofile/releases/tag/nightly).
   [Verify its provenance](docs/releases.md#verify-a-preview-download)
   before extracting it.
2. Follow the [client guide](docs/client.md) to create a test vault and add
   a disposable file. Lock the vault, unlock it again, and check the file.
3. For a sync trial, use a build with [Google authorization](docs/oauth.md)
   configured. Sync the vault, then connect the same account on another device,
   select the vault and unlock it with the enrolled primary credential.
   Check that a locally saved copy reopens offline.

| Target | Preview limitations |
| --- | --- |
| Windows, Linux, macOS | Desktop test builds lack publisher signing or notarization. |
| Android | ARM64 debug APK. |
| iPhone and iPad | Unsigned build; installation requires Apple provisioning. |
| Browser | [Local development server](docs/releases.md#platform-previews) only. Use disposable data. |

[Desktop releases](docs/releases.md#verify-a-desktop-release) use GitHub Actions
attestations for the archives, checksums and source SBOM. Verify downloads before
opening them. Even stable builds lack OS publisher signatures and notarization;
[platform restrictions](docs/releases.md#desktop-signing-and-os-restrictions)
apply. [Android](docs/android-release.md) and [iOS](docs/ios-release.md) releases
are signed separately.

## What protects your files

- File contents, names and history are encrypted. Storage structure, sizes
  and activity timing can remain visible. An unlocked, compromised device
  can expose plaintext.
- Drive access alone cannot unlock a vault. On a **new device**, first open
  trusts Drive to show the latest complete history. An older valid history
  can look current. Existing devices retain checkpoints to detect rollback.
- A single primary credential supports local work and sync. A backup credential
  and offline recovery are optional. After adding a second key, verify it
  before editing or syncing. Losing the only unlock method can mean losing access.
- Sync is not an independent backup. Rehearse [offline recovery](docs/recovery.md)
  with test data before relying on a backup.

[Credentials](docs/keys.md) · [Drive sync](docs/sync.md) · [Redundancy](docs/redundancy.md) · [Storage format](docs/storage-v1.md)

## Production readiness

The [release plan](PLAN.md) tracks acceptance criteria. Before recommending a
release for real files, verify the same vault across supported devices with
live authorization and physical keys, exercise interrupted sync, conflicts,
offline recovery and storage failure, complete the security and dependency
reviews, and verify signed distribution for each supported platform.

[Assessment](docs/audit.md) · [Windows audit](docs/windows-workflow-audit.md) · [Dependency review](docs/dependency-review.md) · [Release process](docs/releases.md) · [Redacted diagnostics](docs/diagnostics.md)

## Contribute

Open a pull request against `master`. See [AGENTS.md](AGENTS.md) for required
checks and the integration and end-to-end test policy.
Use stable Rust with rustfmt, Clippy and a native C compiler. For WSL2 use a
Linux checkout; use a Windows checkout for native hardware tests.

```sh
cargo fmt --all --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --locked -p vault-core --test '*'
```

See the [client guide](docs/client.md) for Flutter setup. Keep keys, tokens,
real vaults and personal files out of commits, test fixtures and logs.
