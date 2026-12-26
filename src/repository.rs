//! Immutable encrypted directory snapshots. The local administrator owns the signing seed.
use crate::keys::{random, Admin, Header, Slot};
use crate::{publish, FileVersion, ObjectId, Store, MAX_CHUNK};
use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read},
    path::Path,
};

use zeroize::{Zeroize, Zeroizing};

const LIMIT: usize = 4096;
const DOMAIN: &[u8] = b"cryptofile snapshot v1\0";
fn invalid() -> io::Error {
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
fn safe_name(name: &str) -> bool {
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
struct Entry {
    version: FileVersion,
    manifest: ObjectId,
    size: u64,
    key: [u8; 32],
}
impl Drop for Entry {
    fn drop(&mut self) {
        self.key.zeroize()
    }
}
#[derive(Serialize, Deserialize)]
struct Directory {
    vault: [u8; 16],
    signer: [u8; 32],
    generation: u64,
    timestamp: u64,
    changed: String,
    parents: Vec<ObjectId>,
    files: BTreeMap<String, Entry>,
    tombstones: BTreeSet<String>,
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

pub struct Repository {
    store: Store,
    vault: [u8; 16],
    key: Zeroizing<[u8; 32]>,
    signing: SigningKey,
    header: Vec<u8>,
}
fn private_root(root: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(root)?;
    }
    #[cfg(not(unix))]
    fs::create_dir(root)?;
    fs::create_dir(root.join("refs"))?;
    Ok(())
}
impl Repository {
    /// Create a fresh private directory. Keep the random recovery secret offline.
    pub fn create(root: &Path) -> io::Result<Zeroizing<[u8; 32]>> {
        private_root(root)?;
        let (slot, secret) = Admin::provision_recovery()?;
        let header = slot.recover(slot.admin_id(), &secret)?.create_vault()?;
        publish(
            &root.join("header-v1"),
            &serde_json::to_vec(&(slot, header))?,
        )?;
        Ok(secret)
    }
    pub fn open(root: &Path, secret: &[u8; 32]) -> io::Result<Self> {
        let mut bytes = Vec::new();
        File::open(root.join("header-v1"))?
            .take(8193)
            .read_to_end(&mut bytes)?;
        if bytes.len() > 8192 {
            return Err(invalid());
        }
        let (slot, header): (Slot, Header) = serde_json::from_slice(&bytes)?;
        let admin = slot.recover(header.state.admin, &Zeroizing::new(*secret))?;
        let (key, signing) = admin.repository_keys(&header, header.state)?;
        Ok(Self {
            store: Store::open(root)?,
            vault: header.state.id,
            key,
            signing,
            header: bytes,
        })
    }
    pub fn store(&self) -> &Store {
        &self.store
    }
    fn load(&self, id: ObjectId) -> io::Result<Directory> {
        Directory::read(
            &self.store,
            &self.key,
            self.signing.verifying_key(),
            self.vault,
            id,
        )
    }
    /// Rebuild from immutable publication markers. Require independently retained checkpoints.
    pub fn history(&self, checkpoints: &[ObjectId]) -> io::Result<Vec<Revision>> {
        Ok(self.scan(checkpoints)?.0)
    }
    fn scan(&self, checkpoints: &[ObjectId]) -> io::Result<(Vec<Revision>, usize)> {
        let mut remaining = 32 * 1024 * 1024usize;
        let mut revisions = BTreeMap::new();
        let mut parents = BTreeSet::new();
        for item in fs::read_dir(self.store.0.join("refs"))? {
            let name = item?.file_name();
            let name = name.to_str().ok_or_else(invalid)?;
            let Some(text) = name.strip_suffix(".ref") else {
                continue;
            };
            if revisions.len() >= LIMIT {
                return Err(invalid());
            }
            let id = parse_id(text)?;
            let object_size =
                usize::try_from(self.store.path(id).metadata()?.len()).map_err(|_| invalid())?;
            remaining = remaining.checked_sub(object_size).ok_or_else(invalid)?;
            let d = self.load(id)?;
            parents.extend(d.parents.iter().copied());
            let r = Revision {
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
                head: false,
                timestamp: d.timestamp,
                changed: d.changed,
            };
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
    pub fn restore(&self, id: ObjectId, name: &str) -> io::Result<Vec<u8>> {
        self.load(id)?.restore(&self.store, name)
    }
    /// Verify contents and return dependency order for backup or replication.
    pub fn verify(&self, id: ObjectId) -> io::Result<Vec<ObjectId>> {
        let d = self.load(id)?;
        let mut ids = Vec::new();
        for e in d.files.values() {
            let (size, chunks) =
                self.store
                    .visit_file(&e.key, e.version, e.manifest, |_| Ok(()))?;
            if size as u64 != e.size {
                return Err(invalid());
            }
            ids.extend(chunks);
            ids.push(e.manifest);
        }
        ids.push(id);
        Ok(ids)
    }
    /// Copy every published revision to a fresh offline destination. The header is the commit marker.
    pub fn backup(&self, destination: &Path) -> io::Result<()> {
        let revisions = self.history(&[])?;
        private_root(destination)?;
        let target = Store::open(destination)?;
        let mut copied = BTreeSet::new();
        for rev in revisions.iter().rev() {
            let id = parse_id(&rev.snapshot)?;
            let objects: Vec<_> = self
                .verify(id)?
                .into_iter()
                .filter(|obj| copied.insert(*obj))
                .collect();
            crate::redundancy::mirror(&self.store, &target, &objects)?;
            publish(
                &destination
                    .join("refs")
                    .join(format!("{}.ref", rev.snapshot)),
                b"",
            )?;
        }
        if !crate::redundancy::scrub(&target, &copied.into_iter().collect::<Vec<_>>()).is_empty() {
            return Err(invalid());
        }
        publish(&destination.join("header-v1"), &self.header)
    }
    pub fn enqueue(&self, id: ObjectId) -> io::Result<usize> {
        let history = self.history(&[id])?;
        if history.iter().filter(|r| r.head).count() != 1 {
            return Err(io::Error::other(
                "resolve conflicting heads before publication",
            ));
        }
        let index = history
            .iter()
            .position(|r| r.snapshot == hex(id))
            .ok_or_else(invalid)?;
        if needs_review(&history[index..]) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "bulk changes require review",
            ));
        }
        let ids = self.verify(id)?;
        let mut queue = crate::sync::Queue::open(&self.store)?;
        queue.publish(&ids, id)?;
        Ok(queue.pending())
    }
    pub fn protect(&self, id: ObjectId, percent: u8) -> io::Result<Vec<ObjectId>> {
        let mut stripes = Vec::new();
        for group in self.verify(id)?.chunks(10) {
            if let Some(layout) =
                crate::redundancy::protect(&self.store, &self.key, group, percent)?
            {
                stripes.push(layout)
            }
        }
        Ok(stripes)
    }
    pub fn repair(&self, target: &Store, layout: ObjectId) -> io::Result<()> {
        crate::redundancy::repair(&self.store, target, &self.key, layout)
    }
    pub fn import(&self, name: &str, data: &[u8]) -> io::Result<ObjectId> {
        self.change(name, Some(data))
    }
    pub fn tombstone(&self, name: &str) -> io::Result<ObjectId> {
        self.change(name, None)
    }
    fn change(&self, name: &str, data: Option<&[u8]>) -> io::Result<ObjectId> {
        if !safe_name(name) {
            return Err(invalid());
        }
        let _lock = self.store.lock("write.lock")?;
        let (history, remaining) = self.scan(&[])?;
        if history.len() >= LIMIT {
            return Err(invalid());
        }
        let mut heads = history.iter().filter(|r| r.head);
        let head = heads.next();
        if heads.next().is_some() {
            return Err(io::Error::other("conflicting heads require review"));
        }
        let mut d = if let Some(r) = head {
            let id = parse_id(&r.snapshot)?;
            let mut d = self.load(id)?;
            d.parents = vec![id];
            d
        } else {
            Directory {
                vault: self.vault,
                signer: self.signing.verifying_key().to_bytes(),
                generation: 0,
                timestamp: 0,
                changed: String::new(),
                parents: vec![],
                files: BTreeMap::new(),
                tombstones: BTreeSet::new(),
            }
        };
        d.timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| invalid())?
            .as_secs()
            .max(d.timestamp);
        d.changed = name.to_owned();
        d.generation = d.generation.checked_add(1).ok_or_else(invalid)?;
        if let Some(bytes) = data {
            let file_id = match d.files.get(name) {
                Some(e) => e.version.file_id,
                None => random()?,
            };
            let version = FileVersion {
                vault_id: self.vault,
                file_id,
                generation: d.generation,
            };
            let key = Zeroizing::new(random()?);
            let manifest = self.store.put_file(&key, version, bytes)?;
            let entry = Entry {
                version,
                key: *key,
                manifest,
                size: bytes.len() as u64,
            };
            let mut remaining_bytes = bytes;
            self.store.visit_file(&key, version, manifest, |chunk| {
                remaining_bytes = remaining_bytes.strip_prefix(chunk).ok_or_else(invalid)?;
                Ok(())
            })?;
            if !remaining_bytes.is_empty() {
                return Err(invalid());
            }
            d.tombstones.remove(name);
            d.files.insert(name.to_owned(), entry);
        } else {
            d.files.remove(name).ok_or(io::ErrorKind::NotFound)?;
            d.tombstones.insert(name.to_owned());
        }
        if d.files.len() + d.tombstones.len() > LIMIT {
            return Err(invalid());
        }
        let mut data = Zeroizing::new(vec![0; 64]);
        data.extend_from_slice(DOMAIN);
        serde_json::to_writer(&mut *data, &d)?;
        if data.len() > MAX_CHUNK || data.len() + crate::HEADER + crate::TAG > remaining {
            return Err(invalid());
        }
        let sig = self.signing.sign(&data[64..]);
        data[..64].copy_from_slice(&sig.to_bytes());
        let id = self.store.put(&snapshot_key(&self.key), &data)?;
        self.load(id)?;
        publish(
            &self.store.0.join("refs").join(format!("{}.ref", hex(id))),
            b"",
        )?;
        Ok(id)
    }
}

fn snapshot_key(key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key("cryptofile directory v1", key))
}
impl Directory {
    fn read(
        store: &Store,
        key: &[u8; 32],
        signer: ed25519_dalek::VerifyingKey,
        vault: [u8; 16],
        id: ObjectId,
    ) -> io::Result<Directory> {
        let data = Zeroizing::new(store.get(&snapshot_key(key), id)?);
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
        if d.files.iter().any(|(n, e)| {
            !safe_name(n)
                || e.version.vault_id != vault
                || e.version.generation > d.generation
                || e.size > crate::MAX_FILE as u64
        }) || d
            .tombstones
            .iter()
            .any(|n| !safe_name(n) || d.files.contains_key(n))
        {
            return Err(invalid());
        }
        Ok(d)
    }
    fn restore(&self, store: &Store, name: &str) -> io::Result<Vec<u8>> {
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
        store: &Store,
        id: ObjectId,
        name: &str,
    ) -> io::Result<Vec<u8>> {
        let (state, key) = self.active_key()?;
        let signer =
            ed25519_dalek::VerifyingKey::from_bytes(&state.admin).map_err(|_| invalid())?;
        Directory::read(store, key, signer, state.id, id)?.restore(store, name)
    }
}

// On a single branch, each revision records one change. Evaluate at publication time
// relative to that revision so waiting cannot bypass a suspicious burst.
fn needs_review(history: &[Revision]) -> bool {
    let newest = &history[0];
    let mut changed = BTreeSet::new();
    let mut deletions = 0;
    let mut existing = newest.files.len();
    for pair in history.windows(2) {
        let (revision, parent) = (&pair[0], &pair[1]);
        let age = newest.timestamp.saturating_sub(revision.timestamp);
        if age > 600 {
            break;
        }
        if parent.files.iter().any(|f| f.name == revision.changed) {
            existing = existing.max(parent.files.len());
            changed.insert(&revision.changed);
            if age <= 60 && revision.deleted.contains(&revision.changed) {
                deletions += 1;
            }
        }
    }
    crate::redundancy::pause_publication(existing, changed.len(), deletions, false)
}
