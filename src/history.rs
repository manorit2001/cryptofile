//! Signed v1 directory snapshots and complete history verification.
pub(crate) mod announcement;
#[cfg(target_arch = "wasm32")]
pub(crate) mod browser;
pub(crate) mod edit;

use crate::{FileVersion, ObjectId, ObjectStorage, Store};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
};
use zeroize::{Zeroize, Zeroizing};

pub(crate) const LIMIT: usize = 4096;
pub(crate) const DOMAIN: &[u8] = b"cryptofile snapshot v1\0";
pub(crate) fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid repository or snapshot")
}
pub fn hex(id: ObjectId) -> String {
    blake3::Hash::from_bytes(id.0).to_hex().to_string()
}
pub fn parse_id(text: &str) -> io::Result<ObjectId> {
    blake3::Hash::from_hex(text)
        .map(|h| ObjectId(*h.as_bytes()))
        .map_err(|_| invalid())
}
pub(crate) fn safe_name(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_uppercase();
    !name.is_empty()
        && name.len() <= 255
        && !name.ends_with(['.', ' '])
        && !name.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|'])
        && !name.chars().any(char::is_control)
        && !matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        )
        && !["COM", "LPT"].iter().any(|prefix| {
            stem.strip_prefix(prefix)
                .is_some_and(|n| n.chars().count() == 1 && "0123456789¹²³".contains(n))
        })
}
#[derive(Serialize, Deserialize)]
pub(crate) struct Entry {
    pub(crate) version: FileVersion,
    pub(crate) manifest: ObjectId,
    pub(crate) size: u64,
    pub(crate) key: [u8; 32],
}
impl Drop for Entry {
    fn drop(&mut self) {
        self.key.zeroize()
    }
}
#[derive(Serialize, Deserialize)]
pub(crate) struct Directory {
    pub(crate) vault: [u8; 16],
    pub(crate) signer: [u8; 32],
    pub(crate) generation: u64,
    pub(crate) timestamp: u64,
    pub(crate) changed: String,
    pub(crate) parents: Vec<ObjectId>,
    pub(crate) files: BTreeMap<String, Entry>,
    pub(crate) tombstones: BTreeSet<String>,
}
#[derive(Debug, Serialize)]
pub struct FileInfo {
    pub name: String,
    pub size: u64,
}
#[derive(Debug, Serialize)]
pub struct Revision {
    pub snapshot: String,
    pub generation: u64,
    pub files: Vec<FileInfo>,
    pub parents: Vec<String>,
    pub deleted: Vec<String>,
    pub head: bool,
    pub timestamp: u64,
    pub changed: String,
}
pub(crate) fn safe_entry(name: &str) -> bool {
    name.len() <= 1024 && name.split('/').count() <= 32 && name.split('/').all(safe_name)
}
pub(crate) fn snapshot_key(key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key("cryptofile directory v1", key))
}
impl Directory {
    pub(crate) fn revision(self, id: ObjectId, head: bool) -> Revision {
        let d = self;
        Revision {
            snapshot: hex(id),
            generation: d.generation,
            files: d
                .files
                .iter()
                .map(|(name, e)| FileInfo {
                    name: name.clone(),
                    size: e.size,
                })
                .collect(),
            parents: d.parents.iter().copied().map(hex).collect(),
            deleted: d.tombstones.into_iter().collect(),
            head,
            timestamp: d.timestamp,
            changed: d.changed,
        }
    }

    pub(crate) fn read(
        store: &Store<impl ObjectStorage>,
        key: &[u8; 32],
        signer: VerifyingKey,
        vault: [u8; 16],
        id: ObjectId,
    ) -> io::Result<Directory> {
        Self::decode(&store.0.read_object(id)?, key, signer, vault, id)
    }
    fn decode(
        bytes: &[u8],
        key: &[u8; 32],
        signer: VerifyingKey,
        vault: [u8; 16],
        id: ObjectId,
    ) -> io::Result<Self> {
        let data = Zeroizing::new(crate::decrypt_chunk(&snapshot_key(key), id, bytes)?);
        if data.len() < 64 + DOMAIN.len() || !data[64..].starts_with(DOMAIN) {
            return Err(invalid());
        }
        let sig = Signature::from_slice(&data[..64]).map_err(|_| invalid())?;
        signer
            .verify_strict(&data[64..], &sig)
            .map_err(|_| invalid())?;
        let d: Directory =
            serde_json::from_slice(&data[64 + DOMAIN.len()..]).map_err(|_| invalid())?;
        if d.signer != signer.to_bytes()
            || d.vault != vault
            || d.generation == 0
            || d.parents.len() > LIMIT
            || d.files.len() + d.tombstones.len() > LIMIT
        {
            return Err(invalid());
        }
        if d.files.keys().any(|name| {
            name.match_indices('/')
                .any(|(i, _)| d.files.contains_key(&name[..i]))
        }) {
            return Err(invalid());
        }
        if d.files.iter().any(|(n, e)| {
            !safe_entry(n)
                || e.version.vault_id != vault
                || e.version.generation > d.generation
                || e.size > crate::manifest::MAX_STREAM
        }) || d
            .tombstones
            .iter()
            .any(|n| !safe_entry(n) || d.files.contains_key(n))
        {
            return Err(invalid());
        }
        Ok(d)
    }
    pub(crate) fn restore(
        &self,
        store: &Store<impl ObjectStorage>,
        name: &str,
    ) -> io::Result<Vec<u8>> {
        let e = self.files.get(name).ok_or(io::ErrorKind::NotFound)?;
        let bytes = store.restore_file(&e.key, e.version, e.manifest)?;
        if bytes.len() as u64 != e.size {
            return Err(invalid());
        }
        Ok(bytes)
    }
}
impl crate::keys::Vault {
    /// Read an administrator-signed snapshot using only the enrolled vault grant.
    pub fn restore_snapshot(
        &mut self,
        store: &Store<impl ObjectStorage>,
        id: ObjectId,
        name: &str,
    ) -> io::Result<Vec<u8>> {
        let (state, key) = self.active_key()?;
        let signer = VerifyingKey::from_bytes(&state.admin).map_err(|_| invalid())?;
        Directory::read(store, key, signer, state.id, id)?.restore(store, name)
    }

    /// Verify a complete set of published snapshots against independently trusted
    /// heads and the latest generation. Snapshot IDs may arrive in any order.
    pub fn verify_history(
        &mut self,
        store: &Store<impl ObjectStorage>,
        ids: &[ObjectId],
        heads: &[ObjectId],
        generation: u64,
    ) -> io::Result<Vec<Revision>> {
        let (state, key) = self.active_key()?;
        let signer = VerifyingKey::from_bytes(&state.admin).map_err(|_| invalid())?;
        let (history, _) = scan(
            store,
            key,
            signer,
            state.id,
            ids.iter().copied().map(Ok),
            heads,
        )?;
        validate_heads(&history, heads, Some(generation))?;
        Ok(history)
    }
}

pub(crate) fn scan(
    store: &Store<impl ObjectStorage>,
    key: &[u8; 32],
    signer: VerifyingKey,
    vault: [u8; 16],
    ids: impl Iterator<Item = io::Result<ObjectId>>,
    checkpoints: &[ObjectId],
) -> io::Result<(Vec<Revision>, usize)> {
    let mut remaining = 32 * 1024 * 1024usize;
    let mut revisions = BTreeMap::new();
    let mut parents = BTreeSet::new();
    for id in ids {
        if revisions.len() >= LIMIT {
            return Err(invalid());
        }
        let id = id?;
        let bytes = store.0.read_object(id)?;
        remaining = remaining.checked_sub(bytes.len()).ok_or_else(invalid)?;
        let d = Directory::decode(&bytes, key, signer, vault, id)?;
        parents.extend(d.parents.iter().copied());
        let r = d.revision(id, false);
        if revisions.insert(id, r).is_some() {
            return Err(invalid());
        }
    }
    if checkpoints.iter().any(|p| !revisions.contains_key(p)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing trusted checkpoint",
        ));
    }
    for r in revisions.values() {
        let mut latest = 0;
        for parent in &r.parents {
            latest = latest.max(
                revisions
                    .get(&parse_id(parent)?)
                    .ok_or_else(invalid)?
                    .generation,
            );
        }
        if latest.checked_add(1) != Some(r.generation) {
            return Err(invalid());
        }
    }
    let mut result: Vec<_> = revisions
        .into_iter()
        .map(|(id, mut r)| {
            r.head = !parents.contains(&id);
            r
        })
        .collect();
    result.sort_by_key(|r| std::cmp::Reverse(r.generation));
    Ok((result, remaining))
}

pub(crate) fn validate_heads(
    history: &[Revision],
    heads: &[ObjectId],
    generation: Option<u64>,
) -> io::Result<()> {
    let latest = history.first().map_or(0, |r| r.generation);
    let actual = history
        .iter()
        .filter(|r| r.head)
        .map(|r| parse_id(&r.snapshot))
        .collect::<io::Result<BTreeSet<_>>>()?;
    if generation.is_some_and(|g| g != latest)
        || actual.len() != heads.len()
        || heads.iter().copied().collect::<BTreeSet<_>>() != actual
    {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    #[test]
    fn native_v1_history() -> io::Result<()> {
        // Captured with the native repository writer and synthetic signing/vault keys.
        let store = Store::from_storage(crate::interoperability::Memory::default());
        let put = |bytes: &[u8]| -> io::Result<ObjectId> {
            let id = ObjectId(*blake3::hash(bytes).as_bytes());
            store.0.write_object(id, bytes)?;
            Ok(id)
        };
        let root = put(include_bytes!("repository/fixtures/root.v1"))?;
        let mid = put(include_bytes!("repository/fixtures/mid.v1"))?;
        let head = put(include_bytes!("repository/fixtures/head.v1"))?;
        put(include_bytes!("fixtures/manifest.v1"))?;
        put(include_bytes!("fixtures/chunk.v1"))?;
        let signer = ed25519_dalek::SigningKey::from_bytes(&[5; 32]).verifying_key();
        let verify = |ids: &[ObjectId], pins: &[ObjectId]| {
            scan(
                &store,
                &[6; 32],
                signer,
                [1; 16],
                ids.iter().copied().map(Ok),
                pins,
            )
        };
        let (history, remaining) = verify(&[head, root, mid], &[root, head])?;
        let used = [root, mid, head].into_iter().try_fold(0, |n, id| {
            store.0.read_object(id).map(|bytes| n + bytes.len())
        })?;
        assert_eq!(remaining, 32 * 1024 * 1024 - used);
        validate_heads(&history, &[head], Some(3))?;
        assert_eq!(history[0].snapshot, hex(head));
        assert_eq!(history[0].deleted, ["old"]);
        assert_eq!(history[0].files[0].name, "file");
        let directory = Directory::read(&store, &[6; 32], signer, [1; 16], head)?;
        assert_eq!(directory.restore(&store, "file")?, b"native fixture");
        assert!(verify(&[root, head], &[]).is_err());
        assert!(verify(&[root, root], &[]).is_err());
        assert!(verify(&[root, mid], &[head]).is_err());
        assert!(validate_heads(&history, &[mid], Some(3)).is_err());
        assert!(validate_heads(&history, &[head], Some(2)).is_err());
        assert!(Directory::read(&store, &[6; 32], signer, [2; 16], head).is_err());
        // A holder of the vault key can reseal bytes but cannot sign changes.
        let key = snapshot_key(&[6; 32]);
        let mut forged = store.get(&key, head)?;
        forged[0] ^= 1;
        let id = store.put(&key, &forged)?;
        assert!(Directory::read(&store, &[6; 32], signer, [1; 16], id).is_err());
        Ok(())
    }
}
