use super::{invalid, ObjectId, Repository, MAX_CHUNK};
use ed25519_dalek::{Signature, Signer};
use std::{collections::BTreeSet, io};

const DOMAIN: &[u8] = b"cryptofile snapshot announcement v1\0";
const MAGIC: &[u8; 8] = b"CFA\0\0\0\0\x01";
const FIXED: usize = 8 + 32 + 4 + 64;

impl Repository {
    pub(super) fn announcement(
        &self,
        snapshot: ObjectId,
        objects: &BTreeSet<ObjectId>,
    ) -> io::Result<Vec<u8>> {
        if !objects.contains(&snapshot) {
            return Err(invalid());
        }
        let len = objects
            .len()
            .checked_mul(32)
            .and_then(|n| n.checked_add(FIXED))
            .ok_or_else(invalid)?;
        if len > MAX_CHUNK {
            return Err(invalid());
        }
        let mut bytes = Vec::with_capacity(len);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&snapshot.0);
        bytes.extend_from_slice(&(objects.len() as u32).to_be_bytes());
        for id in objects {
            bytes.extend_from_slice(&id.0);
        }
        let message = [DOMAIN, blake3::hash(&self.header).as_bytes(), &bytes].concat();
        bytes.extend_from_slice(&self.signing.sign(&message).to_bytes());
        Ok(bytes)
    }

    pub(super) fn read_announcement(
        &self,
        bytes: &[u8],
    ) -> io::Result<(ObjectId, BTreeSet<ObjectId>)> {
        if bytes.len() < FIXED || bytes.len() > MAX_CHUNK || &bytes[..8] != MAGIC {
            return Err(invalid());
        }
        let snapshot = ObjectId(bytes[8..40].try_into().map_err(|_| invalid())?);
        let count = u32::from_be_bytes(bytes[40..44].try_into().map_err(|_| invalid())?) as usize;
        let expected = count
            .checked_mul(32)
            .and_then(|n| n.checked_add(FIXED))
            .ok_or_else(invalid)?;
        if bytes.len() != expected {
            return Err(invalid());
        }
        let (body, sig) = bytes.split_at(bytes.len() - 64);
        let message = [DOMAIN, blake3::hash(&self.header).as_bytes(), body].concat();
        self.signing
            .verifying_key()
            .verify_strict(
                &message,
                &Signature::from_slice(sig).map_err(|_| invalid())?,
            )
            .map_err(|_| invalid())?;
        let mut objects = BTreeSet::new();
        let mut previous = None;
        for chunk in body[44..].chunks_exact(32) {
            let id = ObjectId(chunk.try_into().map_err(|_| invalid())?);
            if previous.is_some_and(|prev| prev >= id) {
                return Err(invalid());
            }
            objects.insert(id);
            previous = Some(id);
        }
        if !objects.contains(&snapshot) {
            return Err(invalid());
        }
        Ok((snapshot, objects))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;
    use ed25519_dalek::SigningKey;
    use zeroize::Zeroizing;

    fn repository(path: &std::path::Path) -> io::Result<Repository> {
        Ok(Repository {
            store: Store::open(path)?,
            vault: [0; 16],
            key: Zeroizing::new([0; 32]),
            signing: SigningKey::from_bytes(&[7; 32]),
            checkpoint: None,
            recovery_only: false,
            header_name: super::super::LEGACY,
            header: b"header".to_vec(),
        })
    }

    #[test]
    fn canonical_and_bound() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let mut repo = repository(dir.path())?;
        let a = ObjectId([1; 32]);
        let b = ObjectId([2; 32]);
        let ids = BTreeSet::from([b, a]);
        let bytes = repo.announcement(a, &ids)?;
        assert_eq!(repo.read_announcement(&bytes)?, (a, ids.clone()));
        assert_eq!(bytes, repo.announcement(a, &ids)?);
        assert!(repo.announcement(ObjectId([3; 32]), &ids).is_err());
        for n in 0..bytes.len() {
            assert!(repo.read_announcement(&bytes[..n]).is_err());
        }
        let mut altered = bytes.clone();
        altered[44] ^= 1;
        assert!(repo.read_announcement(&altered).is_err());
        altered = bytes.clone();
        altered.push(0);
        assert!(repo.read_announcement(&altered).is_err());
        repo.header.push(0);
        assert!(repo.read_announcement(&bytes).is_err());
        repo.header.pop();
        repo.signing = SigningKey::from_bytes(&[8; 32]);
        assert!(repo.read_announcement(&bytes).is_err());
        Ok(())
    }

    #[test]
    fn rejects_signed_noncanonical_and_oversized() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let repo = repository(dir.path())?;
        let a = ObjectId([1; 32]);
        let b = ObjectId([2; 32]);
        let original = repo.announcement(a, &BTreeSet::from([a, b]))?;
        for replacement in [a, ObjectId([0; 32])] {
            let mut bytes = original.clone();
            bytes[76..108].copy_from_slice(&replacement.0);
            let end = bytes.len() - 64;
            let message = [DOMAIN, blake3::hash(&repo.header).as_bytes(), &bytes[..end]].concat();
            bytes[end..].copy_from_slice(&repo.signing.sign(&message).to_bytes());
            assert!(repo.read_announcement(&bytes).is_err());
        }
        let mut bytes = original.clone();
        bytes[8..40].copy_from_slice(&[3; 32]);
        let end = bytes.len() - 64;
        let message = [DOMAIN, blake3::hash(&repo.header).as_bytes(), &bytes[..end]].concat();
        bytes[end..].copy_from_slice(&repo.signing.sign(&message).to_bytes());
        assert!(repo.read_announcement(&bytes).is_err());
        assert!(repo.read_announcement(&vec![0; MAX_CHUNK + 1]).is_err());
        Ok(())
    }
}
