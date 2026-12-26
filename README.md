# Cryptofile — vault-core

See [PLAN.md](PLAN.md) for the full design, release gates and next task.

Experimental Rust library for a local-first encrypted vault. Use synthetic data only.
No stable format, key recovery, cloud client, usable app or independent audit yet.

## Develop

Keep the checkout in a Linux home directory for WSL2 builds. Use a separate
Windows checkout for native hardware integration. Use stable Rust with rustfmt
and Clippy and a native C compiler.

    cargo fmt --check
    cargo clippy --locked --all-targets -- -D warnings
    cargo test --locked

Keep Cargo.lock under review. For format changes add cross-version fixtures
and document recovery implications before merging.

## Current boundary

Store accepts byte slices up to 4 MiB and a caller-owned random 32-byte file key.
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

## Next milestones and acceptance criteria

1. Authenticated manifests binding ordered chunk IDs, length, vault, file and
   generation. Test missing, reordered and replayed chunks and interrupted writes.
   Recover an older snapshot into a fresh directory with an independent CLI.
2. Verify YubiKey PRF support per platform. Test independent recovery and
   verified device pairing before importing real files. Google login must never
   unlock data. No silent downgrade to authentication-only credentials.
3. Add Google Drive OAuth with drive.file, resumable create-only uploads and
   verified downloads. Publish manifests last. Preserve concurrent branches.
   Never propagate deletes automatically. Track full offline coverage per
   committed snapshot. Keep a separate disconnected or immutable backup.
4. Add optional local parity over ciphertext. Test repair and failed repair
   against authenticated IDs. Same-device parity cannot survive device loss.
5. Flutter clients for Android, iOS/iPadOS and desktop. Use explicit picker
   imports, app-private storage and separate export locations. No broad storage
   permissions, source mutation or remote wipe. Verify restore in airplane mode.
