use super::{ObjectId, Repository};
use crate::history::announcement;
use std::{collections::BTreeSet, io};

impl Repository {
    pub(super) fn announcement(
        &self,
        snapshot: ObjectId,
        objects: &BTreeSet<ObjectId>,
    ) -> io::Result<Vec<u8>> {
        announcement::encode(snapshot, objects, &self.header, &self.signing)
    }

    pub(super) fn read_announcement(
        &self,
        bytes: &[u8],
    ) -> io::Result<(ObjectId, BTreeSet<ObjectId>)> {
        announcement::read(bytes, &self.header, self.signing.verifying_key())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{history::announcement::DOMAIN, Store, MAX_CHUNK};
    use ed25519_dalek::{Signer, SigningKey};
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
