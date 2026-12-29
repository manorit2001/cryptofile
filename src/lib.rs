//! Experimental encrypted file and chunk store. Use a private, trusted local directory.
#![forbid(unsafe_code)]
use chacha20poly1305::{
    aead::{Aead, Payload},
    KeyInit, XChaCha20Poly1305,
};
use std::io;
use std::path::PathBuf;
#[cfg(not(target_arch = "wasm32"))]
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::Path,
};
#[cfg(not(target_arch = "wasm32"))]
use tempfile::NamedTempFile;

#[cfg(not(target_arch = "wasm32"))]
pub mod client;
#[cfg(not(target_arch = "wasm32"))]
pub mod diagnostics;
pub mod history;
pub mod keys;
mod manifest;
#[cfg(not(target_arch = "wasm32"))]
pub mod oauth;
pub mod pairing_channel;
pub mod redundancy;
#[cfg(not(target_arch = "wasm32"))]
pub mod repository;
#[cfg(not(target_arch = "wasm32"))]
pub mod sync;
pub mod webauthn;
pub use manifest::{FileVersion, MAX_FILE};

pub const MAX_CHUNK: usize = 4 * 1024 * 1024;
const PREFIX: &[u8] = b"vault-chunk-v1";
const NONCE: usize = 24;
const TAG: usize = 16;
const HEADER: usize = PREFIX.len() + NONCE;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, serde::Serialize, serde::Deserialize,
)]
pub struct ObjectId(pub [u8; 32]);

/// Storage for immutable ciphertext. Bound reads to `MAX_OBJECT` before allocation.
pub trait ObjectStorage {
    fn read_object(&self, id: ObjectId) -> io::Result<Vec<u8>>;
    fn write_object(&self, id: ObjectId, bytes: &[u8]) -> io::Result<()>;

    /// Parity shards may include a prefix beyond the normal ciphertext limit.
    fn read_shard(&self, id: ObjectId) -> io::Result<Vec<u8>> {
        self.read_object(id)
    }
}

pub const MAX_OBJECT: usize = HEADER + TAG + MAX_CHUNK;
pub struct Store<B = PathBuf>(B);

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "chunk verification failed")
}

#[cfg(not(target_arch = "wasm32"))]
/// Publish only complete data, without replacing an existing destination.
pub fn publish(path: &Path, bytes: &[u8]) -> io::Result<()> {
    publish_guarded(path, |f| f.write_all(bytes), || Ok(()))
}
#[cfg(not(target_arch = "wasm32"))]
fn publish_guarded(
    path: &Path,
    write: impl FnOnce(&mut File) -> io::Result<()>,
    check: impl Fn() -> io::Result<()>,
) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut tmp = NamedTempFile::new_in(parent)?;
    write(tmp.as_file_mut())?;
    tmp.as_file().sync_all()?;
    check()?;
    tmp.persist_noclobber(path).map_err(|e| e.error)?;
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
impl Store {
    pub fn open(root: impl AsRef<Path>) -> io::Result<Self> {
        fs::create_dir_all(&root)?;
        Ok(Self(root.as_ref().canonicalize()?))
    }

    fn lock(&self, name: &str) -> io::Result<File> {
        let lock = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.0.join(name))?;
        // std::fs::File::try_lock returns Unsupported on Android.
        #[cfg(target_os = "android")]
        rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive)?;
        #[cfg(not(target_os = "android"))]
        lock.try_lock()?;
        Ok(lock)
    }

    fn path(&self, id: ObjectId) -> PathBuf {
        object_path(&self.0, id)
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn object_path(root: &Path, id: ObjectId) -> PathBuf {
    root.join(blake3::Hash::from_bytes(id.0).to_hex().as_str())
}

#[cfg(not(target_arch = "wasm32"))]
impl ObjectStorage for PathBuf {
    fn read_object(&self, id: ObjectId) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        File::open(object_path(self, id))?
            .take((MAX_OBJECT + 1) as u64)
            .read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    fn read_shard(&self, id: ObjectId) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        File::open(object_path(self, id))?
            .take((redundancy::MAX_SHARD + 1) as u64)
            .read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    fn write_object(&self, id: ObjectId, bytes: &[u8]) -> io::Result<()> {
        publish(&object_path(self, id), bytes)
    }
}

impl<B: ObjectStorage> Store<B> {
    pub fn from_storage(storage: B) -> Self {
        Self(storage)
    }

    /// Caller supplies a random per-file key. Never pass a password directly.
    pub fn put(&self, key: &[u8; 32], plain: &[u8]) -> io::Result<ObjectId> {
        let (id, bytes) = encrypt_chunk(key, plain)?;
        self.0.write_object(id, &bytes)?;
        Ok(id)
    }

    /// The expected ID must come from an independently authenticated manifest.
    pub fn get(&self, key: &[u8; 32], id: ObjectId) -> io::Result<Vec<u8>> {
        decrypt_chunk(key, id, &self.0.read_object(id)?)
    }
}

/// Encrypt one object with a random nonce and a per-file key.
pub fn encrypt_chunk(key: &[u8; 32], plain: &[u8]) -> io::Result<(ObjectId, Vec<u8>)> {
    if plain.len() > MAX_CHUNK {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let nonce = keys::random::<NONCE>()?;
    let cipher = XChaCha20Poly1305::new(key.into());
    let sealed = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: plain,
                aad: PREFIX,
            },
        )
        .map_err(|_| invalid())?;
    let bytes = [PREFIX, &nonce, &sealed].concat();
    let id = ObjectId(*blake3::hash(&bytes).as_bytes());
    Ok((id, bytes))
}

/// Authenticate an object against an independently trusted ID.
pub fn decrypt_chunk(key: &[u8; 32], id: ObjectId, bytes: &[u8]) -> io::Result<Vec<u8>> {
    if !(HEADER + TAG..=MAX_OBJECT).contains(&bytes.len())
        || !bytes.starts_with(PREFIX)
        || blake3::hash(bytes).as_bytes() != &id.0
    {
        return Err(invalid());
    }
    XChaCha20Poly1305::new(key.into())
        .decrypt(
            (&bytes[PREFIX.len()..HEADER]).into(),
            Payload {
                msg: &bytes[HEADER..],
                aad: PREFIX,
            },
        )
        .map_err(|_| invalid())
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    #[test]
    fn reopen_and_recover_versions() -> io::Result<()> {
        let key = crate::keys::random()?;
        let dir = tempfile::tempdir()?;
        let s = Store::open(dir.path())?;
        let old = s.put(&key, b"first")?;
        let new = s.put(&key, b"second")?;
        assert_ne!(old, s.put(&key, b"first")?);
        let reopened = Store::open(dir.path())?;
        assert_eq!(reopened.get(&key, old)?, b"first");
        assert_eq!(reopened.get(&key, new)?, b"second");
        Ok(())
    }
    #[test]
    fn reject_wrong_key_and_corruption() -> io::Result<()> {
        let key = crate::keys::random()?;
        let dir = tempfile::tempdir()?;
        let s = Store::open(dir.path())?;
        let id = s.put(&key, b"secret")?;
        let mut wrong_key = key;
        wrong_key[0] ^= 1;
        assert!(s.get(&wrong_key, id).is_err());
        let mut bytes = fs::read(s.path(id))?;
        bytes[HEADER] ^= 1;
        fs::write(s.path(id), &bytes)?;
        assert!(s.get(&key, id).is_err());
        // Even if storage also replaces the digest, authentication must fail.
        let forged = ObjectId(*blake3::hash(&bytes).as_bytes());
        fs::write(s.path(forged), bytes)?;
        assert!(s.get(&key, forged).is_err());
        fs::write(s.path(id), PREFIX)?;
        assert!(s.get(&key, id).is_err());
        Ok(())
    }
    #[test]
    fn writer_lock_is_exclusive_and_released() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path())?;
        let writer = store.lock("write.lock")?;
        assert!(store.lock("write.lock").is_err());
        drop(writer);
        store.lock("write.lock")?;
        Ok(())
    }
    #[test]
    fn enforce_limits() -> io::Result<()> {
        let key = crate::keys::random()?;
        let dir = tempfile::tempdir()?;
        let s = Store::open(dir.path())?;
        assert!(s.put(&key, &vec![0; MAX_CHUNK + 1]).is_err());
        assert_eq!(fs::read_dir(dir.path())?.count(), 0);
        for size in [0, MAX_CHUNK] {
            let plain = vec![1; size];
            assert_eq!(s.get(&key, s.put(&key, &plain)?)?, plain);
        }
        Ok(())
    }
}

#[cfg(test)]
mod interoperability {
    use super::*;
    use std::{cell::RefCell, collections::HashMap};
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    #[derive(Default)]
    pub(crate) struct Memory {
        objects: RefCell<HashMap<ObjectId, Vec<u8>>>,
    }

    impl ObjectStorage for Memory {
        fn read_object(&self, id: ObjectId) -> io::Result<Vec<u8>> {
            self.objects
                .borrow()
                .get(&id)
                .cloned()
                .ok_or_else(|| io::ErrorKind::NotFound.into())
        }
        fn write_object(&self, id: ObjectId, bytes: &[u8]) -> io::Result<()> {
            assert!(self
                .objects
                .borrow_mut()
                .insert(id, bytes.to_vec())
                .is_none());
            Ok(())
        }
    }

    #[test]
    fn native_v1_objects() -> io::Result<()> {
        let store = Store::from_storage(Memory::default());
        let version = FileVersion {
            vault_id: [1; 16],
            file_id: [2; 16],
            generation: 3,
        };
        let key = [4; 32];
        // Captured from Store::put_file on native with synthetic data.
        let manifest = include_bytes!("fixtures/manifest.v1");
        let chunk = include_bytes!("fixtures/chunk.v1");
        let id = ObjectId(*blake3::hash(manifest).as_bytes());
        store.0.write_object(id, manifest)?;
        store
            .0
            .write_object(ObjectId(*blake3::hash(chunk).as_bytes()), chunk)?;
        assert_eq!(store.restore_file(&key, version, id)?, b"native fixture");
        assert!(store
            .restore_file(
                &key,
                FileVersion {
                    generation: 4,
                    ..version
                },
                id
            )
            .is_err());
        let new = store.put_file(&key, version, b"new")?;
        assert_eq!(store.restore_file(&key, version, new)?, b"new");
        store.0.objects.borrow_mut().get_mut(&new).unwrap()[HEADER] ^= 1;
        assert!(store.restore_file(&key, version, new).is_err());
        Ok(())
    }
}
