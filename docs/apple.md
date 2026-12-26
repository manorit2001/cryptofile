# Apple builds (prototype)

Use disposable data only. Apple packaging is not yet validated on a Mac or a
physical device; it is not a release or a security certification.

## Prerequisites

Use macOS with Xcode, its command-line tools, Flutter, CocoaPods if required by
the Flutter project, and Rust already installed. The Cargo cache must already
contain every dependency in `Cargo.lock`, and Rust must already have the targets
for the architectures being built:

| Xcode platform | Architecture | Rust target |
| --- | --- | --- |
| macOS | arm64 | `aarch64-apple-darwin` |
| macOS | x86_64 | `x86_64-apple-darwin` |
| iOS device | arm64 | `aarch64-apple-ios` |
| iOS simulator | arm64 | `aarch64-apple-ios-sim` |
| iOS simulator | x86_64 | `x86_64-apple-ios` |

The Runner build phase calls `scripts/apple.sh` for each Xcode architecture.
It uses `cargo build --frozen` (locked and offline), combines the resulting
static archives with `lipo`, and links the archive into the app. Cargo build
outputs stay in Xcode's target temporary directory. The linker retains the FFI
entry points used by Dart; there is no separately distributed Rust dylib.
Missing targets or cached dependencies must be provisioned separately before
building. The script does not install or download them.

With Flutter dependencies already available locally, examples from `client/`:

```sh
flutter build macos --release --no-pub
flutter build ios --release --no-codesign --no-pub
```

The iOS command only produces an unsigned build. Device deployment and
publication require separately configured signing and are not covered here.
The project targets macOS 12 and iOS 15 or newer. Simulator builds should use
Xcode's simulator destination and the matching installed Rust target.

## Limitations

Apple hardware-backed key custody and USB authentication are not implemented.
The client currently uses the legacy recovery-key flow on these platforms;
losing its only key loses access. Keep independent backups and protect the
recovery key offline. App-private data can be lost when an app is removed or
its data is cleared. Backup behavior, sandboxed file access, lifecycle and
security on Apple platforms need device testing before release. See
`docs/client.md` for the general client workflow and security boundaries.
