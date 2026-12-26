//! Experimental encrypted chunk store. Use a private, trusted local directory.
#![forbid(unsafe_code)]
use chacha20poly1305::{
    aead::{Aead, Payload},
    KeyInit, XChaCha20Poly1305,
};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

pub const MAX_CHUNK: usize = 4 * 1024 * 1024;
const PREFIX: &[u8] = b"vault-chunk-v1";
const NONCE: usize = 24;
const TAG: usize = 16;
const HEADER: usize = PREFIX.len() + NONCE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectId(pub [u8; 32]);

pub struct Store(PathBuf);

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "chunk verification failed")
}

impl Store {
    pub fn open(root: impl AsRef<Path>) -> io::Result<Self> {
        fs::create_dir_all(&root)?;
        Ok(Self(root.as_ref().canonicalize()?))
    }

    fn path(&self, id: ObjectId) -> PathBuf {
        self.0
            .join(blake3::Hash::from_bytes(id.0).to_hex().as_str())
    }

    /// Caller supplies a random per-file key. Never pass a password directly.
    pub fn put(&self, key: &[u8; 32], plain: &[u8]) -> io::Result<ObjectId> {
        if plain.len() > MAX_CHUNK {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut nonce = [0; NONCE];
        getrandom::getrandom(&mut nonce).map_err(|_| io::Error::other("entropy unavailable"))?;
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
        let mut temp = NamedTempFile::new_in(&self.0)?;
        temp.write_all(&bytes)?;
        temp.as_file().sync_all()?;
        temp.persist_noclobber(self.path(id)).map_err(|e| e.error)?;
        #[cfg(unix)]
        File::open(&self.0)?.sync_all()?;
        Ok(id)
    }

    /// The expected ID must come from an independently authenticated manifest.
    pub fn get(&self, key: &[u8; 32], id: ObjectId) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        const LIMIT: usize = HEADER + TAG + MAX_CHUNK;
        File::open(self.path(id))?
            .take((LIMIT + 1) as u64)
            .read_to_end(&mut bytes)?;
        if !(HEADER + TAG..=LIMIT).contains(&bytes.len())
            || !bytes.starts_with(PREFIX)
            || blake3::hash(&bytes).as_bytes() != &id.0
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
}

#[cfg(test)]
mod tests {
    use super::*;
    const KEY: [u8; 32] = [7; 32];
    #[test]
    fn reopen_and_recover_versions() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let s = Store::open(dir.path())?;
        let old = s.put(&KEY, b"first")?;
        let new = s.put(&KEY, b"second")?;
        assert_ne!(old, s.put(&KEY, b"first")?);
        let reopened = Store::open(dir.path())?;
        assert_eq!(reopened.get(&KEY, old)?, b"first");
        assert_eq!(reopened.get(&KEY, new)?, b"second");
        Ok(())
    }
    #[test]
    fn reject_wrong_key_and_corruption() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let s = Store::open(dir.path())?;
        let id = s.put(&KEY, b"secret")?;
        assert!(s.get(&[8; 32], id).is_err());
        let mut bytes = fs::read(s.path(id))?;
        bytes[HEADER] ^= 1;
        fs::write(s.path(id), &bytes)?;
        assert!(s.get(&KEY, id).is_err());
        // Even if storage also replaces the digest, authentication must fail.
        let forged = ObjectId(*blake3::hash(&bytes).as_bytes());
        fs::write(s.path(forged), bytes)?;
        assert!(s.get(&KEY, forged).is_err());
        fs::write(s.path(id), PREFIX)?;
        assert!(s.get(&KEY, id).is_err());
        Ok(())
    }
    #[test]
    fn enforce_limits() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let s = Store::open(dir.path())?;
        assert!(s.put(&KEY, &vec![0; MAX_CHUNK + 1]).is_err());
        assert_eq!(fs::read_dir(dir.path())?.count(), 0);
        for size in [0, MAX_CHUNK] {
            let plain = vec![1; size];
            assert_eq!(s.get(&KEY, s.put(&KEY, &plain)?)?, plain);
        }
        Ok(())
    }
}
