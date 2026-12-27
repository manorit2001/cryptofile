# Cryptofile — vault-core

See [PLAN.md](PLAN.md) for the full design, release gates and next task.

Experimental local-first vault with a Rust core, offline recovery CLI and Flutter
client. **Use synthetic data only.** Formats may change. Physical verification of the Windows security-key flow,
live Google authorization and independent security review are outstanding.

- [Windows workflow audit and current gates](docs/windows-workflow-audit.md)
- [Build and exercise the Flutter client](docs/client.md)
- [Create, back up and restore a repository](docs/recovery.md)
- [Keys and pairing](docs/keys.md) · [Drive transport](docs/sync.md) · [Parity](docs/redundancy.md)

## Develop

Keep the checkout in a Linux home directory for WSL2 builds. Use a separate
Windows checkout for native hardware integration. Use stable Rust with rustfmt
and Clippy and a native C compiler.

    cargo fmt --check
    cargo clippy --locked --all-targets -- -D warnings
    cargo test --locked

Keep Cargo.lock under review. For format changes add cross-version fixtures
and document recovery implications before merging.

## Chunk storage

`Store::put` accepts byte slices up to 4 MiB and a caller-owned random 32-byte file key.
It accepts no source file path, never traverses user folders and offers no
update or delete method. Each write produces a fresh ciphertext object.
Layout is ASCII vault-chunk-v1, 24 random nonce bytes, XChaCha20-Poly1305
ciphertext and 16-byte tag. The prefix is authenticated as associated data.
Object names are lowercase BLAKE3 hex digests over the entire encoded object.
The caller must retain both key and expected ID. Sizes and timing remain visible.

Use only an app-private local directory. File publication uses a same-directory
temporary file and no-clobber persistence. This does not prevent deletion by the
OS, malware, the account owner or a cloud provider. No protection against a
hostile local filesystem or unlocked process compromise. No guaranteed memory
erasure. Directory durability after power loss needs platform testing.

## Single-file restore (experimental v1)

Path-based import and restore stream in 4 MiB chunks, bounded by the v1 manifest.
The in-memory `Store::put_file` API writes up to 64 MiB in 4 MiB chunks, then stores an encrypted
manifest in the same chunk envelope. The manifest key is derived from the
random file key using `blake3::derive_key` with context `cryptofile file manifest v1`.
Keep the returned manifest ID, expected `FileVersion` and file key separately
in trusted storage. `Store::restore_file` authenticates and validates the
manifest before reading chunks and returns the complete file in memory.

Manifest plaintext, in order (all integers little-endian):

- ASCII `vault-file-v1`, 16-byte vault ID, 16-byte file ID, generation (u64),
  total plaintext bytes (u64), chunk count (u32).
- Zero to 16 ordered entries: raw 32-byte object ID and plaintext length (u32).
  Only the last chunk can be short. Empty files have no entries.

Existing chunk objects are unchanged. A chunk alone carries no file identity
or ordering. Interrupted writes can leave unreferenced objects. There is no
persistent latest-version pointer: accepting an older ID and version from
untrusted storage could silently restore old data.

## Readiness

See [the assessment](docs/audit.md) for local measurements and unresolved
risks. The [phase checklist](PLAN.md) tracks the remaining release gates.
No production deployment, automatic cleanup or real-data migration is supported.

## Troubleshooting

See [Local diagnostics](docs/diagnostics.md) for collecting a redacted report and interpreting Windows registration failures.
