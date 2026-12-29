//! Immutable encrypted directory snapshots. The local administrator owns the signing seed.
mod announcement;
mod checkpoint;
mod conflict;
pub(crate) mod inventory;
mod maintenance;
mod pairing;
mod peers;
mod rekey;
mod replica;
pub(crate) mod restore_drive;
mod rotation;
mod stream;
mod sync;
use crate::keys::{random, Admin, Header, Secret, Slot, VerifiedPrf};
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
pub(crate) struct Directory {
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

/// Platform boundary: select a registered ES256 key before verifying each assertion.
pub trait Authenticator: VerifiedPrf {
    fn register(&mut self, rp: &str, exclude: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)>;
    fn register_for(
        &mut self,
        rp: &str,
        exclude: &[u8],
        _backup: bool,
    ) -> io::Result<(Vec<u8>, Vec<u8>)> {
        self.register(rp, exclude)
    }
    fn select(&mut self, public: &[u8]) -> io::Result<()>;
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Token {
    slot: Slot,
    public: Vec<u8>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HardwareHeader {
    header: Header,
    primary: Token,
    backup: Option<Token>,
    recovery: Option<Slot>,
}
const PROBE: &[u8] = b"Cryptofile offline recovery check v2";
const RECEIPT: &str = "recovery-verified-v2";
impl Token {
    fn second(
        &self,
        admin: Admin,
        rp: &str,
        adapter: &mut dyn Authenticator,
        backup: bool,
    ) -> io::Result<Self> {
        let exclude = self.slot.credential_id()?;
        let (id, public) = adapter.register_for(rp, exclude, backup)?;
        if id == exclude || public == self.public {
            return Err(invalid());
        }
        adapter.select(&public)?;
        let slot = admin.add_prf(rp, id, adapter)?;
        Ok(Self { slot, public })
    }
}
impl HardwareHeader {
    fn token(&self, backup: bool) -> io::Result<&Token> {
        if backup {
            self.backup.as_ref().ok_or_else(invalid)
        } else {
            Ok(&self.primary)
        }
    }
    fn encode(&self, signer: &SigningKey) -> io::Result<Vec<u8>> {
        let body = serde_json::to_vec(self)?;
        let sig = signer.sign(&[&b"cryptofile hardware header v2\0"[..], &body].concat());
        let bytes = [&sig.to_bytes()[..], &body].concat();
        if bytes.len() > HEADER_LIMIT {
            return Err(invalid());
        }
        Ok(bytes)
    }
    fn decode(bytes: &[u8]) -> io::Result<Self> {
        let (sig, body) = bytes.split_at_checked(64).ok_or_else(invalid)?;
        let h: Self = serde_json::from_slice(body)?;
        let public = ed25519_dalek::VerifyingKey::from_bytes(&h.header.state.admin)
            .map_err(|_| invalid())?;
        public
            .verify_strict(
                &[b"cryptofile hardware header v2\0", body].concat(),
                &Signature::from_slice(sig).map_err(|_| invalid())?,
            )
            .map_err(|_| invalid())?;
        Ok(h)
    }
}
const LEGACY: &str = "header-v1";
const HARDWARE: &str = "header-v2";
const HEADER_LIMIT: usize = 24576;

fn read_header(root: &Path) -> io::Result<(&'static str, Vec<u8>)> {
    let name = match (
        root.join(LEGACY).try_exists()?,
        root.join(HARDWARE).try_exists()?,
    ) {
        (true, false) => LEGACY,
        (false, true) => HARDWARE,
        _ => return Err(invalid()),
    };
    let mut bytes = Vec::new();
    File::open(root.join(name))?
        .take(HEADER_LIMIT as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > HEADER_LIMIT {
        return Err(invalid());
    }
    Ok((name, bytes))
}

pub struct Repository {
    store: Store,
    vault: [u8; 16],
    key: Zeroizing<[u8; 32]>,
    signing: SigningKey,
    checkpoint: Option<std::path::PathBuf>,
    recovery_only: bool,
    header_name: &'static str,
    header: Vec<u8>,
}
/// Routine-operation keys only; deliberately excludes the hardware admin credential.
#[derive(Clone)]
pub(crate) struct RoutineKeys {
    key: Zeroizing<[u8; 32]>,
    signing: Zeroizing<[u8; 32]>,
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
        (|| {
            private_root(root)?;
            let (slot, secret) = Admin::provision_recovery()?;
            let header = slot.recover(slot.admin_id(), &secret)?.create_vault()?;
            publish(
                &root.join("header-v1"),
                &serde_json::to_vec(&(slot, header))?,
            )?;
            Ok(secret)
        })()
        .inspect_err(|_| {
            crate::diagnostics::event("vault.create", "failure", None);
        })
    }
    pub fn open(root: &Path, secret: &[u8; 32]) -> io::Result<Self> {
        (|| {
            let (name, bytes) = read_header(root)?;
            let (slot, header) = if name == LEGACY {
                serde_json::from_slice::<(Slot, Header)>(&bytes)?
            } else {
                let h = HardwareHeader::decode(&bytes)?;
                (h.recovery.ok_or(io::ErrorKind::PermissionDenied)?, h.header)
            };
            let admin = slot
                .recover(header.state.admin, &Zeroizing::new(*secret))
                .inspect_err(|_| {
                    crate::diagnostics::event("credential.recovery", "failure", None);
                })?;
            let mut repo = Self::unlocked(root, name, bytes, &header, admin)?;
            repo.recovery_only |= name == HARDWARE;
            Ok(repo)
        })()
        .inspect_err(|_| {
            crate::diagnostics::event("vault.unlock", "failure", None);
        })
    }
    /// Create only after both external keys have independently reopened their slots.
    pub fn create_hardware(
        root: &Path,
        rp: &str,
        adapter: &mut dyn Authenticator,
        offline: bool,
    ) -> io::Result<Option<Secret>> {
        Self::setup_hardware(root, rp, adapter, offline, false)
    }
    pub(crate) fn setup_hardware(
        root: &Path,
        rp: &str,
        adapter: &mut dyn Authenticator,
        offline: bool,
        defer_backup: bool,
    ) -> io::Result<Option<Secret>> {
        (|| {
            adapter.mode().validate(rp)?;
            if root.try_exists()? {
                return Err(invalid());
            }
            let (id, public) = adapter
                .register_for(rp, &[], !defer_backup)
                .inspect_err(|_| {
                    crate::diagnostics::event("credential.register", "failure", None);
                })?;
            adapter.select(&public)?;
            let slot = Admin::provision_prf(rp, id, adapter)?;
            let admin_id = slot.admin_id();
            let first = Token { slot, public };
            let (primary, backup) = if defer_backup {
                (first, None)
            } else {
                let admin = first.slot.unlock_prf(admin_id, rp, adapter)?;
                (first.second(admin, rp, adapter, false)?, Some(first))
            };
            let unlock = |a: &mut _| primary.slot.unlock_prf(admin_id, rp, a);
            let (header, signer) = unlock(adapter)?.initialize()?;
            let (recovery, secret) = if offline {
                let (slot, secret) = unlock(adapter)?.add_recovery()?;
                slot.recover(admin_id, &secret)?
                    .open(&header, header.state)?;
                (Some(slot), Some(secret))
            } else {
                (None, None)
            };
            let bytes = HardwareHeader {
                header,
                primary,
                backup,
                recovery,
            }
            .encode(&signer)?;
            private_root(root)?;
            publish(&root.join(HARDWARE), &bytes)?;
            Ok(secret)
        })()
        .inspect_err(|_| {
            crate::diagnostics::event("vault.create_hardware", "failure", None);
        })
    }
    pub(crate) fn hardware_mode(root: &Path) -> io::Result<crate::keys::PrfMode> {
        let (name, bytes) = read_header(root)?;
        if name != HARDWARE {
            return Err(invalid());
        }
        Self::header_prf_mode(&bytes)
    }
    fn header_prf_mode(bytes: &[u8]) -> io::Result<crate::keys::PrfMode> {
        let h = HardwareHeader::decode(bytes)?;
        let mode = h.primary.slot.prf_mode()?;
        if let Some(backup) = &h.backup {
            if mode != backup.slot.prf_mode()? {
                return Err(invalid());
            }
        }
        Ok(mode)
    }
    pub fn open_hardware(
        root: &Path,
        rp: &str,
        adapter: &mut dyn Authenticator,
        backup: bool,
    ) -> io::Result<Self> {
        (|| {
            let (name, bytes) = read_header(root)?;
            if name != HARDWARE {
                return Err(invalid());
            }
            Self::unlock_hardware_header(root, bytes, rp, adapter, backup)
        })()
        .inspect_err(|_| {
            crate::diagnostics::event("vault.unlock_hardware", "failure", None);
        })
    }
    fn unlock_hardware_header(
        root: &Path,
        bytes: Vec<u8>,
        rp: &str,
        adapter: &mut dyn Authenticator,
        backup: bool,
    ) -> io::Result<Self> {
        let h = HardwareHeader::decode(&bytes)?;
        let token = h.token(backup)?;
        adapter.select(&token.public)?;
        let admin = token
            .slot
            .unlock_prf(h.header.state.admin, rp, adapter)
            .inspect_err(|_| {
                crate::diagnostics::event("credential.verify", "failure", None);
            })?;
        Self::unlocked(root, HARDWARE, bytes, &h.header, admin)
    }
    fn unlocked(
        root: &Path,
        name: &'static str,
        bytes: Vec<u8>,
        header: &Header,
        admin: Admin,
    ) -> io::Result<Self> {
        let (key, signing) = admin.repository_keys(header, header.state)?;
        Ok(Self {
            store: Store::open(root).inspect_err(|_| {
                crate::diagnostics::event("storage.open", "failure", None);
            })?,
            vault: header.state.id,
            key,
            signing,
            checkpoint: None,
            recovery_only: root.join("pinned-snapshot").try_exists()?,
            header_name: name,
            header: bytes,
        })
    }
    pub(crate) fn routine_keys(&self) -> RoutineKeys {
        RoutineKeys {
            key: self.key.clone(),
            signing: Zeroizing::new(self.signing.to_bytes()),
            header: self.header.clone(),
        }
    }
    pub(crate) fn resume_hardware(root: &Path, keys: &RoutineKeys) -> io::Result<Self> {
        let (name, bytes) = read_header(root)?;
        if name != HARDWARE || bytes != keys.header {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let header = HardwareHeader::decode(&bytes)?;
        Ok(Self {
            store: Store::open(root)?,
            vault: header.header.state.id,
            key: keys.key.clone(),
            signing: SigningKey::from_bytes(&keys.signing),
            checkpoint: None,
            recovery_only: root.join("pinned-snapshot").try_exists()?,
            header_name: name,
            header: bytes,
        })
    }
    pub(crate) fn drive_slot(&self) -> String {
        // Preserve the original credential slot for v1 and first-epoch vaults.
        let id = if self.header_name == HARDWARE
            && HardwareHeader::decode(&self.header).is_ok_and(|h| h.header.state.epoch > 1)
        {
            blake3::hash(&self.header)
        } else {
            blake3::hash(&self.vault)
        };
        format!("drive-{}", id.to_hex())
    }
    pub(crate) fn recovery_only(&self) -> bool {
        self.recovery_only
    }
    fn require_writer(&self) -> io::Result<()> {
        if self.recovery_only {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
    pub(crate) fn is_hardware(&self) -> bool {
        self.header_name == HARDWARE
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
        let marker = self.store.0.join("pinned-snapshot");
        if marker.try_exists()? {
            if !self.recovery_only
                || self.checkpoint.is_some()
                || fs::read_dir(self.store.0.join("refs"))?.next().is_some()
            {
                return Err(invalid());
            }
            let mut raw = Vec::new();
            File::open(marker)?.take(33).read_to_end(&mut raw)?;
            let id = ObjectId(raw.try_into().map_err(|_| invalid())?);
            if checkpoints.iter().any(|p| *p != id) {
                return Err(invalid());
            }
            return Ok(vec![self.load(id)?.revision(id, true)]);
        }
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
        self.validate_checkpoint(&result)?;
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
            if size != e.size {
                return Err(invalid());
            }
            ids.extend(chunks);
            ids.push(e.manifest);
        }
        ids.push(id);
        Ok(ids)
    }
    /// Count only fully authenticated objects. Queue completion alone says nothing about Drive availability.
    pub fn coverage(&self, id: ObjectId) -> io::Result<(usize, u64)> {
        let objects = self.verify(id)?.into_iter().collect::<BTreeSet<_>>();
        let mut total = 0u64;
        for obj in &objects {
            total = total
                .checked_add(self.store.path(*obj).metadata()?.len())
                .ok_or_else(invalid)?;
        }
        Ok((objects.len(), total))
    }
    pub fn scrub(&self) -> io::Result<(usize, usize)> {
        let history = self.history(&[])?;
        for rev in &history {
            self.verify(parse_id(&rev.snapshot)?)?;
        }
        let layouts = self.layouts()?;
        for &layout in &layouts {
            let ids = crate::redundancy::inventory(&self.store, &self.key, layout)?;
            if !crate::redundancy::scrub(&self.store, &ids).is_empty() {
                return Err(invalid());
            }
        }
        Ok((history.len(), layouts.len()))
    }
    /// Copy every published revision to a fresh offline destination. The header is the commit marker.
    pub fn backup(&self, destination: &Path) -> io::Result<()> {
        (|| {
            let parent = destination
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            if parent.canonicalize()?.starts_with(&self.store.0) {
                return Err(invalid());
            }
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
            for id in self.layouts()? {
                let inventory = crate::redundancy::inventory(&self.store, &self.key, id)?;
                let missing: Vec<_> = inventory
                    .into_iter()
                    .filter(|obj| copied.insert(*obj))
                    .collect();
                crate::redundancy::mirror(&self.store, &target, &missing)?;
                publish(
                    &destination.join("refs").join(format!("{}.stripe", hex(id))),
                    b"",
                )?;
            }
            if !crate::redundancy::scrub(&target, &copied.into_iter().collect::<Vec<_>>())
                .is_empty()
            {
                return Err(invalid());
            }
            if self.header_name == HARDWARE {
                let (key, version) = self.probe();
                let manifest = target.put_file(&key, version, PROBE)?;
                publish(&destination.join("drill-v2"), &manifest.0)?;
            }
            publish(&destination.join(self.header_name), &self.header)
        })()
        .inspect_err(|_| {
            crate::diagnostics::event("backup.create", "failure", None);
        })
    }
    fn probe(&self) -> (Secret, FileVersion) {
        (
            Zeroizing::new(blake3::derive_key(
                "cryptofile recovery check v2",
                &*self.key,
            )),
            FileVersion {
                vault_id: self.vault,
                file_id: self.vault,
                generation: 1,
            },
        )
    }
    fn receipt(&self) -> Vec<u8> {
        [
            &b"cryptofile verified backup v2\0"[..],
            blake3::hash(&self.header).as_bytes(),
        ]
        .concat()
    }
    pub(crate) fn needs_backup_key(&self) -> io::Result<bool> {
        Ok(self.is_hardware() && HardwareHeader::decode(&self.header)?.backup.is_none())
    }
    pub(crate) fn require_local_edit(&self) -> io::Result<()> {
        self.require_writer()?;
        if self.needs_drill()? && !self.needs_backup_key()? {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
    pub(crate) fn has_recovery_key(&self) -> io::Result<bool> {
        Ok(self.is_hardware() && HardwareHeader::decode(&self.header)?.recovery.is_some())
    }
    pub fn needs_drill(&self) -> io::Result<bool> {
        if self.header_name != HARDWARE {
            return Ok(false);
        }
        let mut sig = [0; 64];
        match File::open(self.store.0.join(RECEIPT)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(true),
            Ok(mut file) => file.read_exact(&mut sig)?,
            Err(e) => return Err(e),
        }
        self.signing
            .verifying_key()
            .verify_strict(&self.receipt(), &Signature::from_bytes(&sig))
            .map_err(|_| invalid())?;
        Ok(false)
    }
    /// Verify a separate backup using its backup slot, never the live repository key.
    pub fn drill(
        root: &Path,
        copy: &Path,
        rp: &str,
        adapter: &mut dyn Authenticator,
    ) -> io::Result<()> {
        (|| {
            let root = root.canonicalize()?;
            let copy = copy.canonicalize()?;
            if copy.starts_with(&root) || root.starts_with(&copy) {
                return Err(invalid());
            }
            let backup = Self::open_hardware(&copy, rp, adapter, true)?;
            if read_header(&root)?.1 != backup.header {
                return Err(invalid());
            }
            let mut id = [0; 32];
            File::open(copy.join("drill-v2"))?.read_exact(&mut id)?;
            let (key, version) = backup.probe();
            if backup.store.restore_file(&key, version, ObjectId(id))? != PROBE {
                return Err(invalid());
            }
            backup.scrub()?;
            publish(
                &root.join(RECEIPT),
                &backup.signing.sign(&backup.receipt()).to_bytes(),
            )
        })()
        .inspect_err(|_| {
            crate::diagnostics::event("backup.recovery_drill", "failure", None);
        })
    }
    pub fn enqueue(&self, id: ObjectId) -> io::Result<usize> {
        let _lock = self.store.lock("write.lock")?;
        let ids = self.publication_objects(id, false)?;
        let mut queue = crate::sync::Queue::open(&self.store, &self.key)?;
        queue.publish(&ids, id)?;
        Ok(queue.pending())
    }
    /// Upper bound for the encoded objects, excluding filesystem overhead.
    pub fn protection_bytes(&self, id: ObjectId, percent: u8) -> io::Result<u64> {
        self.stripe_bytes(&self.verify(id)?, percent)
    }
    fn stripe_bytes(&self, ids: &[ObjectId], percent: u8) -> io::Result<u64> {
        ids.chunks(10).try_fold(0u64, |total, group| {
            let bytes = crate::redundancy::protection_bytes(&self.store, group, percent)?;
            total.checked_add(bytes).ok_or_else(invalid)
        })
    }
    pub fn protect(&self, id: ObjectId, percent: u8) -> io::Result<Vec<ObjectId>> {
        self.protect_with_capacity(id, percent, Self::disk_capacity)
    }
    /// Query (total bytes, available bytes) on the repository volume under the writer lock.
    pub fn protect_with_capacity(
        &self,
        id: ObjectId,
        percent: u8,
        capacity: impl FnOnce(&Path) -> io::Result<(u64, u64)>,
    ) -> io::Result<Vec<ObjectId>> {
        self.require_writer()?;
        let _lock = self.store.lock("write.lock")?;
        let ids = self.verify(id)?;
        if percent != 0 && self.layouts()?.len() + ids.len().div_ceil(10) > LIMIT {
            return Err(invalid());
        }
        if percent != 0 {
            let needed = self.stripe_bytes(&ids, percent)?;
            let (total, free) = capacity(&self.store.0)?;
            if !crate::redundancy::space_available(total, free, needed) {
                return Err(io::Error::new(
                    io::ErrorKind::StorageFull,
                    "parity would breach the 10% free-space reserve",
                ));
            }
        }
        let mut stripes = Vec::new();
        for group in ids.chunks(10) {
            if let Some(layout) =
                crate::redundancy::protect(&self.store, &self.key, group, percent)?
            {
                publish(
                    &self
                        .store
                        .0
                        .join("refs")
                        .join(format!("{}.stripe", hex(layout))),
                    b"",
                )?;
                stripes.push(layout)
            }
        }
        Ok(stripes)
    }
    #[cfg(unix)]
    fn disk_capacity(path: &Path) -> io::Result<(u64, u64)> {
        let stats = rustix::fs::statvfs(path)?;
        let bytes = |blocks: u64| blocks.checked_mul(stats.f_frsize).ok_or_else(invalid);
        Ok((bytes(stats.f_blocks)?, bytes(stats.f_bavail)?))
    }
    #[cfg(windows)]
    fn disk_capacity(path: &Path) -> io::Result<(u64, u64)> {
        use std::os::windows::process::CommandExt;
        let system = std::env::var_os("SystemRoot").ok_or_else(invalid)?;
        let output = std::process::Command::new(Path::new(&system).join(
            r"System32\WindowsPowerShell\v1.0\powershell.exe",
        ))
        .creation_flags(0x08000000) // CREATE_NO_WINDOW
        .env("VAULT_SPACE_FILE", path.join("write.lock"))
        .args(["-NoProfile", "-NonInteractive", "-Command",
            "$v = Get-Volume -FilePath $env:VAULT_SPACE_FILE -ErrorAction Stop; $v.Size; $v.SizeRemaining"])
        .output()?;
        if !output.status.success() {
            return Err(io::Error::other("cannot query repository disk space"));
        }
        let mut lines = std::str::from_utf8(&output.stdout)
            .map_err(|_| invalid())?
            .lines();
        let mut bytes = || {
            lines
                .next()
                .and_then(|s| s.parse().ok())
                .ok_or_else(invalid)
        };
        Ok((bytes()?, bytes()?))
    }
    #[cfg(not(any(unix, windows)))]
    fn disk_capacity(_: &Path) -> io::Result<(u64, u64)> {
        Err(io::ErrorKind::Unsupported.into())
    }
    pub fn layouts(&self) -> io::Result<Vec<ObjectId>> {
        let mut ids = Vec::new();
        for item in fs::read_dir(self.store.0.join("refs"))? {
            let name = item?.file_name();
            if let Some(stem) = name.to_str().and_then(|s| s.strip_suffix(".stripe")) {
                if ids.len() >= LIMIT {
                    return Err(invalid());
                }
                ids.push(parse_id(stem)?);
            }
        }
        Ok(ids)
    }
    pub fn repair(&self, target: &Store, layout: ObjectId) -> io::Result<()> {
        crate::redundancy::repair(&self.store, target, &self.key, layout)
    }
    /// Read the authenticated layout from an independent copy and shards from this repository.
    pub fn repair_with_layout(
        &self,
        layouts: &Store,
        target: &Store,
        layout: ObjectId,
    ) -> io::Result<()> {
        crate::redundancy::repair_with_layout(&self.store, layouts, target, &self.key, layout)
    }
    pub fn import(&self, name: &str, data: &[u8]) -> io::Result<ObjectId> {
        if data.len() > crate::MAX_FILE {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.import_reader(name, data, data.len() as u64)
    }
    pub fn tombstone(&self, name: &str) -> io::Result<ObjectId> {
        self.change(name, None)
    }
    #[cfg(test)]
    pub(crate) fn replace_reader(
        &self,
        expected: ObjectId,
        name: &str,
        mut reader: impl Read,
        size: u64,
    ) -> io::Result<ObjectId> {
        self.replace_reader_guarded(expected, name, &mut reader, size, &|| Ok(()))
    }
    pub(crate) fn replace_reader_guarded(
        &self,
        expected: ObjectId,
        name: &str,
        mut reader: impl Read,
        size: u64,
        check: &dyn Fn() -> io::Result<()>,
    ) -> io::Result<ObjectId> {
        self.change_expected(name, Some((&mut reader, size)), Some(expected), check)
    }
    pub(crate) fn import_reader_guarded(
        &self,
        name: &str,
        mut reader: impl Read,
        size: u64,
        check: &dyn Fn() -> io::Result<()>,
    ) -> io::Result<ObjectId> {
        self.change_expected(name, Some((&mut reader, size)), None, check)
    }
    fn change(&self, name: &str, data: Option<(&mut dyn Read, u64)>) -> io::Result<ObjectId> {
        self.change_expected(name, data, None, &|| Ok(()))
    }
    fn change_expected(
        &self,
        name: &str,
        data: Option<(&mut dyn Read, u64)>,
        expected: Option<ObjectId>,
        check: &dyn Fn() -> io::Result<()>,
    ) -> io::Result<ObjectId> {
        self.require_local_edit()?;
        if !safe_name(name) {
            return Err(invalid());
        }
        let _lock = self.store.lock("write.lock")?;
        check()?;
        let (history, remaining) = self.scan(&[])?;
        if history.len() >= LIMIT {
            return Err(invalid());
        }
        let mut heads = history.iter().filter(|r| r.head);
        let head = heads.next();
        if heads.next().is_some() {
            return Err(io::Error::other("conflicting heads require review"));
        }
        if let Some(expected) = expected {
            if head.map(|r| r.snapshot.as_str()) != Some(hex(expected).as_str()) {
                return Err(invalid());
            }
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
        if expected.is_some() && !d.files.contains_key(name) {
            return Err(io::ErrorKind::NotFound.into());
        }
        d.timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| invalid())?
            .as_secs()
            .max(d.timestamp);
        d.changed = name.to_owned();
        d.generation = d.generation.checked_add(1).ok_or_else(invalid)?;
        if let Some((reader, size)) = data {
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
            let manifest = self.import_verified(&key, version, reader, size)?;
            let entry = Entry {
                version,
                key: *key,
                manifest,
                size,
            };
            d.tombstones.remove(name);
            d.files.insert(name.to_owned(), entry);
        } else {
            d.files.remove(name).ok_or(io::ErrorKind::NotFound)?;
            d.tombstones.insert(name.to_owned());
        }
        self.commit_directory_guarded(d, remaining, check)
    }
    fn commit_directory(&self, d: Directory, remaining: usize) -> io::Result<ObjectId> {
        self.commit_directory_guarded(d, remaining, &|| Ok(()))
    }
    fn commit_directory_guarded(
        &self,
        d: Directory,
        remaining: usize,
        check: &dyn Fn() -> io::Result<()>,
    ) -> io::Result<ObjectId> {
        check()?;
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
        check()?;
        self.publish_head(id, &d)?;
        Ok(id)
    }
}

fn safe_entry(name: &str) -> bool {
    name.len() <= 1024 && name.split('/').count() <= 32 && name.split('/').all(safe_name)
}
fn snapshot_key(key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key("cryptofile directory v1", key))
}
impl Directory {
    fn revision(self, id: ObjectId, head: bool) -> Revision {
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

#[cfg(test)]
#[test]
fn replacement_preserves_identity_and_rejects_ambiguous_heads() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("local");
    let other = tmp.path().join("other");
    let secret = Repository::create(&root)?;
    let repo = Repository::open(&root, &secret)?;
    let original = repo.import("note", b"old")?;
    repo.backup(&other)?;
    let updated = repo.replace_reader(original, "note", &b"new"[..], 3)?;
    let before = repo.load(original)?;
    let after = repo.load(updated)?;
    assert_eq!(
        before.files["note"].version.file_id,
        after.files["note"].version.file_id
    );
    assert_eq!(after.parents, vec![original]);
    assert!(after.generation > before.generation);
    assert!(repo
        .replace_reader(updated, "note", &b"short"[..], 6)
        .is_err());
    assert!(repo
        .replace_reader(updated, "note", &b"long"[..], 3)
        .is_err());
    assert!(repo
        .replace_reader(updated, "note", &b""[..], crate::MAX_FILE as u64 + 1)
        .is_err());
    let remote = Repository::open(&other, &secret)?;
    let branch = remote.import("note", b"branch")?;
    for object in remote.verify(branch)? {
        if !repo.store.path(object).exists() {
            fs::copy(remote.store.path(object), repo.store.path(object))?;
        }
    }
    fs::copy(
        other.join("refs").join(format!("{}.ref", hex(branch))),
        root.join("refs").join(format!("{}.ref", hex(branch))),
    )?;
    assert_eq!(repo.history(&[])?.iter().filter(|r| r.head).count(), 2);
    assert!(repo
        .replace_reader(updated, "note", &b"lost"[..], 4)
        .is_err());
    assert_eq!(repo.restore(updated, "note")?, b"new");
    assert_eq!(repo.restore(branch, "note")?, b"branch");
    Ok(())
}

#[cfg(test)]
#[test]
fn cancelled_local_edits_never_publish_revision() -> io::Result<()> {
    use std::cell::Cell;
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("vault");
    let secret = Repository::create(&root)?;
    let repo = Repository::open(&root, &secret)?;
    let previous = repo.import("note", b"old")?;
    let head = repo.import("note", b"current")?;
    for stop in 1..=3 {
        for operation in 0..6 {
            let calls = Cell::new(0);
            let check = || {
                calls.set(calls.get() + 1);
                if calls.get() == stop {
                    Err(io::ErrorKind::Interrupted.into())
                } else {
                    Ok(())
                }
            };
            let result = match operation {
                0 => repo.replace_reader_guarded(head, "note", &b"new"[..], 3, &check),
                1 => repo.import_reader_guarded("new", &b"new"[..], 3, &check),
                2 => repo.delete_entry_guarded(head, "note", &check),
                3 => repo.move_entry_guarded(head, "note", "renamed", &check),
                4 => repo.restore_version_guarded(head, previous, &check),
                _ => repo.import_reader_guarded("note", &b"new"[..], 3, &check),
            };
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
            assert_eq!(calls.get(), stop);
            let history = repo.history(&[])?;
            assert_eq!(history.len(), 2);
            assert_eq!(history.iter().filter(|r| r.head).count(), 1);
            assert_eq!(history.iter().find(|r| r.head).unwrap().snapshot, hex(head));
            assert_eq!(repo.restore(head, "note")?, b"current");
        }
    }
    let reopened = Repository::open(&root, &secret)?;
    assert_eq!(reopened.history(&[])?.len(), 2);
    Ok(())
}
