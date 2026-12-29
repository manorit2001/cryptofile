use super::{ObjectId, Store, MAX_CHUNK};
use std::io::{self, Read};
use zeroize::Zeroizing;

const PREFIX: &[u8] = b"vault-file-v1";
const KEY_CONTEXT: &str = "cryptofile file manifest v1";
/// Maximum plaintext size for the in-memory file API.
pub const MAX_FILE: usize = 16 * MAX_CHUNK;
const HEADER: usize = PREFIX.len() + 16 + 16 + 8 + 8 + 4;
const ENTRY: usize = 32 + 4;
// The v1 manifest itself must fit in one encrypted object.
pub(crate) const MAX_STREAM: u64 = ((MAX_CHUNK - HEADER) / ENTRY) as u64 * MAX_CHUNK as u64;

/// Trusted identity of a file revision, supplied independently at restore time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FileVersion {
    pub vault_id: [u8; 16],
    pub file_id: [u8; 16],
    pub generation: u64,
}

pub(crate) const DRILL_CONTENT: &[u8] = b"Cryptofile offline recovery check v2";

pub(crate) fn drill_probe(vault: [u8; 16], key: &[u8; 32]) -> (crate::keys::Secret, FileVersion) {
    (
        Zeroizing::new(blake3::derive_key("cryptofile recovery check v2", key)),
        FileVersion {
            vault_id: vault,
            file_id: vault,
            generation: 1,
        },
    )
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid file manifest")
}

impl FileVersion {
    fn header(self, len: u64) -> Vec<u8> {
        let count = len.div_ceil(MAX_CHUNK as u64) as usize;
        let mut bytes = Vec::with_capacity(HEADER + count * ENTRY);
        bytes.extend_from_slice(PREFIX);
        bytes.extend_from_slice(&self.vault_id);
        bytes.extend_from_slice(&self.file_id);
        bytes.extend_from_slice(&self.generation.to_le_bytes());
        bytes.extend_from_slice(&len.to_le_bytes());
        bytes.extend_from_slice(&(count as u32).to_le_bytes());
        bytes
    }

    fn validate(self, bytes: &[u8]) -> io::Result<u64> {
        let header = bytes.get(..HEADER).ok_or_else(invalid)?;
        let len = u64::from_le_bytes(header[HEADER - 12..HEADER - 4].try_into().unwrap());
        // The bounded total determines the only valid count and chunk sizes.
        if len > MAX_STREAM
            || header != self.header(len)
            || bytes.len() != HEADER + len.div_ceil(MAX_CHUNK as u64) as usize * ENTRY
        {
            return Err(invalid());
        }
        for (i, entry) in bytes[HEADER..].as_chunks::<ENTRY>().0.iter().enumerate() {
            let expected = (len - i as u64 * MAX_CHUNK as u64).min(MAX_CHUNK as u64) as u32;
            if entry[32..] != expected.to_le_bytes() {
                return Err(invalid());
            }
        }
        Ok(len)
    }
}

impl<B: crate::ObjectStorage> Store<B> {
    /// Store immutable chunks, then publish their encrypted manifest. Keep the
    /// returned ID and version in trusted storage. Use a random per-file key.
    pub fn put_file(
        &self,
        key: &[u8; 32],
        version: FileVersion,
        plain: &[u8],
    ) -> io::Result<ObjectId> {
        if plain.len() > MAX_FILE {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(self.put_reader(key, version, plain, plain.len() as u64)?.0)
    }

    pub(crate) fn put_reader(
        &self,
        key: &[u8; 32],
        version: FileVersion,
        mut reader: impl Read,
        size: u64,
    ) -> io::Result<(ObjectId, blake3::Hash)> {
        if size > MAX_STREAM {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut manifest = version.header(size);
        let mut digest = blake3::Hasher::new();
        let mut buffer = Zeroizing::new(vec![0; size.min(MAX_CHUNK as u64) as usize]);
        let mut remaining = size;
        while remaining > 0 {
            let chunk = &mut buffer[..remaining.min(MAX_CHUNK as u64) as usize];
            reader.read_exact(chunk)?;
            digest.update(chunk);
            manifest.extend_from_slice(&self.put(key, chunk)?.0);
            manifest.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
            remaining -= chunk.len() as u64;
        }
        if reader.read(&mut [0])? != 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let id = self.put(&blake3::derive_key(KEY_CONTEXT, key), &manifest)?;
        Ok((id, digest.finalize()))
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn rekey_file(
        &self,
        source: (&[u8; 32], FileVersion, ObjectId),
        size: u64,
        destination: (&Store, &[u8; 32], FileVersion),
        check: &impl Fn() -> io::Result<()>,
    ) -> io::Result<ObjectId> {
        let (key, version, id) = source;
        let (target, new_key, new_version) = destination;
        if size > MAX_STREAM {
            return Err(invalid());
        }
        let mut manifest = new_version.header(size);
        let mut copied = 0u64;
        let (actual, _) = self.visit_file(key, version, id, |chunk| {
            check()?;
            copied = copied.checked_add(chunk.len() as u64).ok_or_else(invalid)?;
            if copied > size {
                return Err(invalid());
            }
            manifest.extend_from_slice(&target.put(new_key, chunk)?.0);
            manifest.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
            Ok(())
        })?;
        if actual != size || copied != size {
            return Err(invalid());
        }
        check()?;
        target.put(&blake3::derive_key(KEY_CONTEXT, new_key), &manifest)
    }

    /// Authenticate and validate the complete manifest before opening any chunks.
    pub fn restore_file(
        &self,
        key: &[u8; 32],
        version: FileVersion,
        id: ObjectId,
    ) -> io::Result<Vec<u8>> {
        let mut plain = Zeroizing::new(Vec::new());
        self.visit_file(key, version, id, |chunk| {
            if plain.len() + chunk.len() > MAX_FILE {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            plain.extend_from_slice(chunk);
            Ok(())
        })?;
        Ok(std::mem::take(&mut *plain))
    }

    pub(crate) fn visit_file(
        &self,
        key: &[u8; 32],
        version: FileVersion,
        id: ObjectId,
        mut visit: impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<(u64, Vec<ObjectId>)> {
        self.visit_manifest(key, version, id, |id, size| {
            let chunk = Zeroizing::new(self.get(key, id)?);
            if chunk.len() != size as usize {
                return Err(invalid());
            }
            visit(&chunk)
        })
    }

    pub(crate) fn visit_manifest(
        &self,
        key: &[u8; 32],
        version: FileVersion,
        id: ObjectId,
        mut visit: impl FnMut(ObjectId, u32) -> io::Result<()>,
    ) -> io::Result<(u64, Vec<ObjectId>)> {
        let manifest = self.get(&blake3::derive_key(KEY_CONTEXT, key), id)?;
        let len = version.validate(&manifest)?;
        let mut ids = Vec::new();
        for entry in manifest[HEADER..].as_chunks::<ENTRY>().0 {
            let id = ObjectId(entry[..32].try_into().unwrap());
            ids.push(id);
            visit(id, u32::from_le_bytes(entry[32..].try_into().unwrap()))?;
        }
        Ok((len, ids))
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn rekey_stream_checks_size_and_cancellation() -> io::Result<()> {
        let source_dir = tempfile::tempdir()?;
        let target_dir = tempfile::tempdir()?;
        let source = Store::open(source_dir.path())?;
        let target = Store::open(target_dir.path())?;
        let data = vec![42; MAX_CHUNK + 1];
        let source_key = crate::keys::random()?;
        let target_key = crate::keys::random()?;
        let old = source.put_file(&source_key, VERSION, &data)?;
        let next = FileVersion {
            generation: 1,
            file_id: [3; 16],
            ..VERSION
        };
        let new = source.rekey_file(
            (&source_key, VERSION, old),
            data.len() as u64,
            (&target, &target_key, next),
            &|| Ok(()),
        )?;
        assert_eq!(target.restore_file(&target_key, next, new)?, data);
        assert!(source
            .rekey_file(
                (&source_key, VERSION, old),
                1,
                (&target, &target_key, next),
                &|| Ok(())
            )
            .is_err());
        let calls = std::cell::Cell::new(0);
        assert!(source
            .rekey_file(
                (&source_key, VERSION, old),
                data.len() as u64,
                (&target, &target_key, next),
                &|| {
                    calls.set(calls.get() + 1);
                    if calls.get() == 2 {
                        Err(io::ErrorKind::Interrupted.into())
                    } else {
                        Ok(())
                    }
                }
            )
            .is_err());
        assert_eq!(calls.get(), 2);
        Ok(())
    }

    const VERSION: FileVersion = FileVersion {
        vault_id: [1; 16],
        file_id: [2; 16],
        generation: 3,
    };

    fn file_key() -> [u8; 32] {
        let mut key = [0; 32];
        getrandom::getrandom(&mut key).unwrap();
        key
    }

    #[test]
    fn empty_and_multi_chunk_files() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path())?;
        let key = file_key();
        let empty = store.put_file(&key, VERSION, b"")?;
        let mut data = vec![42; MAX_CHUNK];
        data.extend_from_slice(b"tail");
        let id = store.put_file(&key, VERSION, &data)?;
        let store = Store::open(dir.path())?;
        assert!(store.restore_file(&key, VERSION, empty)?.is_empty());
        assert_eq!(store.restore_file(&key, VERSION, id)?, data);
        assert!(store.get(&key, id).is_err());
        assert!(store.restore_file(&file_key(), VERSION, id).is_err());
        for wrong in [
            FileVersion {
                vault_id: [0; 16],
                ..VERSION
            },
            FileVersion {
                file_id: [0; 16],
                ..VERSION
            },
            FileVersion {
                generation: 4,
                ..VERSION
            },
        ] {
            assert!(store.restore_file(&key, wrong, id).is_err());
        }

        let manifest = store.get(&blake3::derive_key(KEY_CONTEXT, &key), id)?;
        let mut paths = manifest[HEADER..]
            .as_chunks::<ENTRY>()
            .0
            .iter()
            .map(|e| store.path(ObjectId(e[..32].try_into().unwrap())));
        let first = paths.next().unwrap();
        let last = paths.next().unwrap();
        let original = fs::read(&first)?;
        fs::copy(&last, &first)?;
        fs::write(&last, &original)?;
        assert!(store.restore_file(&key, VERSION, id).is_err());
        fs::write(&first, &original[..original.len() - 1])?;
        assert!(store.restore_file(&key, VERSION, id).is_err());
        fs::remove_file(first)?;
        assert_eq!(
            store.restore_file(&key, VERSION, id).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        Ok(())
    }

    #[test]
    fn reject_malformed_manifests_before_missing_chunks() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path())?;
        let key = file_key();
        let manifest_key = blake3::derive_key(KEY_CONTEXT, &key);
        let valid_id = store.put_file(&key, VERSION, b"x")?;
        let mut valid = store.get(&manifest_key, valid_id)?;
        let chunk = ObjectId(valid[HEADER..HEADER + 32].try_into().unwrap());
        valid[HEADER - 12] = 2;
        valid[HEADER + 32] = 2;
        let id = store.put(&manifest_key, &valid)?;
        assert!(store.restore_file(&key, VERSION, id).is_err());
        fs::remove_file(store.path(chunk))?;
        let mut sealed = fs::read(store.path(id))?;
        *sealed.last_mut().unwrap() ^= 1;
        let forged = ObjectId(*blake3::hash(&sealed).as_bytes());
        fs::write(store.path(forged), sealed)?;
        assert_eq!(
            store
                .restore_file(&key, VERSION, forged)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        for (offset, replacement) in [
            (PREFIX.len() - 1, &b"2"[..]),
            (HEADER - 12, &u64::MAX.to_le_bytes()),
            (HEADER - 4, &u32::MAX.to_le_bytes()),
            (HEADER - 4, &0u32.to_le_bytes()),
            (HEADER + 32, &u32::MAX.to_le_bytes()),
            (HEADER + 32, &0u32.to_le_bytes()),
        ] {
            let mut bad = valid.clone();
            bad[offset..offset + replacement.len()].copy_from_slice(replacement);
            let id = store.put(&manifest_key, &bad)?;
            assert_eq!(
                store.restore_file(&key, VERSION, id).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        for size in [0, HEADER - 1, valid.len() - 1, valid.len() + 1] {
            let mut bad = valid.clone();
            bad.resize(size, 0);
            assert!(VERSION.validate(&bad).is_err());
        }
        Ok(())
    }

    #[test]
    fn interrupted_update_keeps_prior_version() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path())?;
        let key = file_key();
        assert!(store
            .put_file(&key, VERSION, &vec![0; MAX_FILE + 1])
            .is_err());
        assert_eq!(fs::read_dir(dir.path())?.count(), 0);
        let old = store.put_file(&key, VERSION, b"first")?;
        let next = FileVersion {
            generation: 4,
            ..VERSION
        };
        // Stop after writing new chunks, before publishing the new manifest.
        store.put(&key, b"second")?;
        drop(store);
        let store = Store::open(dir.path())?;
        assert_eq!(store.restore_file(&key, VERSION, old)?, b"first");
        let new = store.put_file(&key, next, b"second")?;
        fs::write(store.path(new), b"partial")?;
        assert!(store.restore_file(&key, next, new).is_err());
        assert_eq!(store.restore_file(&key, VERSION, old)?, b"first");
        Ok(())
    }
}
