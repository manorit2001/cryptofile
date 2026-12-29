//! Trusted per-user state lives outside the repository. Never reconstruct it from refs.
use super::*;
use std::{io::Write, path::PathBuf};

#[derive(Serialize, Deserialize)]
struct Checkpoint {
    header: ObjectId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    enrollment: Option<ObjectId>,
    heads: Vec<ObjectId>,
    #[serde(default)]
    generation: Option<u64>,
    #[serde(default)]
    pending: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    replica: Option<ReplicaIntent>,
}
#[derive(Serialize, Deserialize)]
struct ReplicaIntent {
    id: ObjectId,
    heads: Vec<ObjectId>,
    generation: Option<u64>,
    latest: u64,
}
fn path(root: &Path, base: &Path) -> io::Result<PathBuf> {
    if !base.is_absolute() {
        return Err(invalid());
    }
    let root = root.canonicalize()?;
    fs::create_dir_all(base)?;
    let base = base.canonicalize()?;
    if base.starts_with(&root) {
        return Err(invalid());
    }
    Ok(base.join(
        blake3::hash(root.as_os_str().as_encoded_bytes())
            .to_hex()
            .as_str(),
    ))
}
impl Repository {
    pub fn check_identity(root: &Path, base: &Path) -> io::Result<()> {
        let (kind, bytes) = read_header(root)?;
        let pin = path(root, base)?;
        if kind == LEGACY && !pin.try_exists()? {
            return Ok(());
        }
        Self::read_pin(&pin, &bytes).map(|_| ())
    }
    pub fn initialize_checkpoint(root: &Path, base: &Path) -> io::Result<()> {
        let (_, bytes) = read_header(root)?;
        if fs::read_dir(root.join("refs"))?.next().is_some() {
            return Err(invalid());
        }
        Self::initialize_pin(root, base, &bytes, None)
    }
    pub(super) fn initialize_pin(
        root: &Path,
        base: &Path,
        bytes: &[u8],
        first: Option<ObjectId>,
    ) -> io::Result<()> {
        let initial = Checkpoint {
            header: ObjectId(*blake3::hash(bytes).as_bytes()),
            heads: first.into_iter().collect(),
            generation: Some(u64::from(first.is_some())),
            enrollment: None,
            pending: false,
            replica: None,
        };
        publish(&path(root, base)?, &serde_json::to_vec(&initial)?)
    }
    pub(super) fn publish_paired_checkpoint(
        &self,
        base: &Path,
        head: ObjectId,
        check: &impl Fn() -> io::Result<()>,
    ) -> io::Result<()> {
        let history = self.history(&[head])?;
        validate_heads(&history, &[head], None)?;
        let pin = path(&self.store.0, base)?;
        let value = Checkpoint {
            header: ObjectId(*blake3::hash(&self.header).as_bytes()),
            heads: vec![head],
            generation: Some(history[0].generation),
            enrollment: None,
            pending: false,
            replica: None,
        };
        let mut header = tempfile::NamedTempFile::new_in(&self.store.0)?;
        header.write_all(&self.header)?;
        header.as_file().sync_all()?;
        let pin_dir = pin.parent().ok_or_else(invalid)?;
        let mut checkpoint = tempfile::NamedTempFile::new_in(pin_dir)?;
        serde_json::to_writer(checkpoint.as_file_mut(), &value)?;
        checkpoint.as_file().sync_all()?;
        check()?;
        checkpoint.persist_noclobber(&pin).map_err(|e| e.error)?;
        if let Err(error) = (|| {
            #[cfg(unix)]
            File::open(pin_dir)?.sync_all()?;
            check()?;
            header
                .persist_noclobber(self.store.0.join(HARDWARE))
                .map_err(|e| e.error)?;
            #[cfg(unix)]
            if let Err(error) = File::open(&self.store.0).and_then(|dir| dir.sync_all()) {
                fs::remove_file(self.store.0.join(HARDWARE))?;
                return Err(error);
            }
            Ok(())
        })() {
            fs::remove_file(pin)?;
            return Err(error);
        }
        Ok(())
    }

    /// Only an independently pinned full backup can become a second writer.
    pub(crate) fn enroll_copy(
        root: &Path,
        base: &Path,
        rp: &str,
        adapter: &mut dyn Authenticator,
        header: ObjectId,
        head: ObjectId,
        check: impl Fn() -> io::Result<()>,
    ) -> io::Result<()> {
        let pin = path(root, base)?;
        let (kind, bytes) = read_header(root)?;
        if pin.try_exists()?
            || kind != HARDWARE
            || blake3::hash(&bytes).as_bytes() != &header.0
            || !root.join("drill-v2").is_file()
        {
            return Err(invalid());
        }
        let repo = Self::open_hardware(root, rp, adapter, false)?;
        repo.require_writer()?;
        let _lock = repo.store.lock("write.lock")?;
        repo.needs_drill()?;
        if repo.header != bytes {
            return Err(invalid());
        }
        let mut marker_file = File::open(root.join("drill-v2"))?;
        if marker_file.metadata()?.len() != 32 {
            return Err(invalid());
        }
        let mut marker = [0; 32];
        marker_file.read_exact(&mut marker)?;
        let (key, version) = repo.probe();
        if repo.store.restore_file(&key, version, ObjectId(marker))? != PROBE {
            return Err(invalid());
        }
        let history = repo.history(&[head])?;
        validate_heads(&history, &[head], None)?;
        for r in &history {
            check()?;
            repo.verify(parse_id(&r.snapshot)?)?;
        }
        let value = Checkpoint {
            header,
            heads: vec![head],
            generation: Some(history[0].generation),
            enrollment: None,
            pending: false,
            replica: None,
        };
        crate::publish_guarded(&pin, |f| f.write_all(&serde_json::to_vec(&value)?), check)
    }
    pub(crate) fn can_add_recovery(&self) -> io::Result<bool> {
        if !self.is_hardware() || self.recovery_only() || self.checkpoint.is_none() {
            return Ok(false);
        }
        let h = HardwareHeader::decode(&self.header)?;
        Ok(h.recovery.is_none())
    }

    pub(crate) fn prepare_recovery(
        root: &Path,
        base: &Path,
        rp: &str,
        adapter: &mut dyn Authenticator,
        check: impl Fn() -> io::Result<()>,
    ) -> io::Result<(Secret, ObjectId, [u8; 64])> {
        let secret = Zeroizing::new(random()?);
        let (header, proof) =
            Self::recovery_transition(root, base, rp, adapter, &secret, None, check)?;
        Ok((secret, header, proof))
    }

    pub(crate) fn confirm_recovery(
        root: &Path,
        base: &Path,
        rp: &str,
        adapter: &mut dyn Authenticator,
        secret: &Secret,
        confirmation: (ObjectId, &[u8]),
        check: impl Fn() -> io::Result<()>,
    ) -> io::Result<()> {
        Self::recovery_transition(root, base, rp, adapter, secret, Some(confirmation), check)?;
        Ok(())
    }

    fn recovery_transition(
        root: &Path,
        base: &Path,
        rp: &str,
        adapter: &mut dyn Authenticator,
        secret: &Secret,
        confirmation: Option<(ObjectId, &[u8])>,
        check: impl Fn() -> io::Result<()>,
    ) -> io::Result<(ObjectId, [u8; 64])> {
        let path = path(root, base)?;
        let store = Store::open(root)?;
        let _lock = store.lock("write.lock")?;
        let (kind, bytes) = read_header(root)?;
        let mut pin = Self::read_pin(&path, &bytes)?;
        if kind != HARDWARE
            || pin.pending
            || pin.replica.is_some()
            || pin.enrollment.is_some()
            || root.join("pinned-snapshot").try_exists()?
        {
            return Err(invalid());
        }
        let mut h = HardwareHeader::decode(&bytes)?;
        if h.recovery.is_some() || adapter.mode() != h.primary.slot.prf_mode()? {
            return Err(invalid());
        }
        let header = ObjectId(*blake3::hash(&bytes).as_bytes());
        let message = [
            b"cryptofile recovery enrollment v1\0".as_slice(),
            &header.0,
            blake3::hash(path.as_os_str().as_encoded_bytes()).as_bytes(),
            blake3::hash(&secret[..]).as_bytes(),
        ]
        .concat();
        if let Some((expected, proof)) = confirmation {
            if expected != header {
                return Err(invalid());
            }
            ed25519_dalek::VerifyingKey::from_bytes(&h.header.state.admin)
                .map_err(|_| invalid())?
                .verify_strict(
                    &message,
                    &Signature::from_slice(proof).map_err(|_| invalid())?,
                )
                .map_err(|_| invalid())?;
        }
        adapter.select(&h.primary.public)?;
        let admin = h
            .primary
            .slot
            .unlock_prf(h.header.state.admin, rp, adapter)?;
        let mut repo = Self::unlocked(root, kind, bytes, &h.header, admin)?;
        repo.require_writer()?;
        repo.checkpoint = Some(path.clone());
        let history = repo.history(&pin.heads)?;
        validate_heads(&history, &pin.heads, pin.generation)?;
        check()?;
        let proof = repo.signing.sign(&message).to_bytes();
        if confirmation.is_some() {
            repo.needs_drill()?;
            adapter.select(&h.primary.public)?;
            let admin = h
                .primary
                .slot
                .unlock_prf(h.header.state.admin, rp, adapter)?;
            let slot = admin.add_recovery_with(secret)?;
            slot.recover(h.header.state.admin, secret)?
                .open(&h.header, h.header.state)?;
            h.recovery = Some(slot);
            let updated = h.encode(&repo.signing)?;
            check()?;
            let digest = ObjectId(*blake3::hash(&updated).as_bytes());
            pin.enrollment = Some(digest);
            pin.save(&path)?;
            match fs::remove_file(root.join(RECEIPT)) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            replace(&root.join(HARDWARE), &updated)?;
            pin.header = digest;
            pin.enrollment = None;
            pin.save(&path)?;
        }
        Ok((header, proof))
    }

    pub(crate) fn add_backup_key(
        root: &Path,
        base: &Path,
        rp: &str,
        adapter: &mut dyn Authenticator,
        check: impl Fn() -> io::Result<()>,
    ) -> io::Result<()> {
        let path = path(root, base)?;
        let store = Store::open(root)?;
        let _lock = store.lock("write.lock")?;
        let (kind, bytes) = read_header(root)?;
        let mut pin = Self::read_pin(&path, &bytes)?;
        if kind != HARDWARE
            || pin.pending
            || pin.replica.is_some()
            || root.join("pinned-snapshot").try_exists()?
        {
            return Err(invalid());
        }
        let mut h = HardwareHeader::decode(&bytes)?;
        if h.backup.is_some() || adapter.mode() != h.primary.slot.prf_mode()? {
            return Err(invalid());
        }
        let admin_id = h.header.state.admin;
        adapter.select(&h.primary.public)?;
        let admin = h.primary.slot.unlock_prf(admin_id, rp, adapter)?;
        check()?;
        let backup = h.primary.second(admin, rp, adapter, true)?;
        let admin = backup.slot.unlock_prf(admin_id, rp, adapter)?;
        let mut repo = Self::unlocked(root, kind, bytes, &h.header, admin)?;
        repo.require_writer()?;
        repo.checkpoint = Some(path.clone());
        repo.history(&pin.heads)?;
        h.backup = Some(backup);
        let updated = h.encode(&repo.signing)?;
        check()?;
        // A crash during the atomic rename can leave either exact header on disk.
        let digest = ObjectId(*blake3::hash(&updated).as_bytes());
        pin.enrollment = Some(digest);
        pin.save(&path)?;
        replace(&root.join(HARDWARE), &updated)?;
        pin.header = digest;
        pin.enrollment = None;
        pin.save(&path)
    }
    pub fn checked(mut self, base: &Path) -> io::Result<Self> {
        let path = path(&self.store.0, base)?;
        let _lock = if self.recovery_only() {
            None
        } else {
            Some(self.store.lock("write.lock")?)
        };
        let mut pin = self.current_pin(&path)?;
        if pin.enrollment.take().is_some() && !self.recovery_only() {
            pin.header = ObjectId(*blake3::hash(&self.header).as_bytes());
            pin.save(&path)?;
        }
        if !pin.pending && pin.replica.is_some() {
            return Err(invalid());
        }
        if pin.pending {
            self.require_writer()?;
            // The intent is durable before the marker. Only finish that exact signed write.
            let id = if let Some(intent) = &pin.replica {
                let d = self.load(intent.id)?;
                let (heads, generation) =
                    replica_heads(&intent.heads, intent.latest, intent.id, &d)?;
                if pin.heads != heads || pin.generation != Some(generation) {
                    return Err(invalid());
                }
                if !self.marker(intent.id).try_exists()? {
                    let history = self.history(&intent.heads)?;
                    validate_heads(&history, &intent.heads, intent.generation)?;
                    if history.first().map_or(0, |r| r.generation) != intent.latest {
                        return Err(invalid());
                    }
                }
                intent.id
            } else {
                let [id] = pin.heads[..] else {
                    return Err(invalid());
                };
                id
            };
            let d = self.load(id)?;
            if pin.replica.is_none() && pin.generation != Some(d.generation) {
                return Err(invalid());
            }
            let marker = self.marker(id);
            if !marker.try_exists()? {
                if pin.replica.is_none() {
                    let history = self.history(&d.parents)?;
                    validate_heads(&history, &d.parents, Some(d.generation - 1))?;
                }
                publish(&marker, b"")?;
            }
        }
        let history = self.history(&pin.heads)?;
        validate_heads(&history, &pin.heads, pin.generation)?;
        if pin.pending {
            pin.pending = false;
            pin.replica = None;
            pin.save(&path)?;
        }
        self.checkpoint = Some(path);
        Ok(self)
    }
    fn current_pin(&self, path: &Path) -> io::Result<Checkpoint> {
        let (name, bytes) = read_header(&self.store.0)?;
        if name != self.header_name || bytes != self.header {
            return Err(invalid());
        }
        Self::read_pin(path, &bytes)
    }
    pub(super) fn validate_checkpoint(&self, history: &[Revision]) -> io::Result<()> {
        let Some(path) = &self.checkpoint else {
            return Ok(());
        };
        let pin = self.current_pin(path)?;
        if pin.pending || pin.replica.is_some() {
            return Err(invalid());
        }
        validate_heads(history, &pin.heads, pin.generation)
    }
    fn read_pin(path: &Path, header: &[u8]) -> io::Result<Checkpoint> {
        let file = File::open(path)?;
        if file.metadata()?.len() > 1024 * 1024 {
            return Err(invalid());
        }
        let pin: Checkpoint = serde_json::from_reader(file.take(1024 * 1024))?;
        let digest = ObjectId(*blake3::hash(header).as_bytes());
        if pin.header != digest && pin.enrollment != Some(digest) {
            return Err(invalid());
        }
        Ok(pin)
    }
    fn marker(&self, id: ObjectId) -> PathBuf {
        self.store.0.join("refs").join(format!("{}.ref", hex(id)))
    }
    pub(super) fn publish_replica(
        &self,
        id: ObjectId,
        d: &Directory,
        history: &[Revision],
    ) -> io::Result<()> {
        let marker = self.marker(id);
        let Some(path) = &self.checkpoint else {
            return publish(&marker, b"");
        };
        let mut pin = self.current_pin(path)?;
        if pin.pending || pin.replica.is_some() || marker.try_exists()? {
            return Err(invalid());
        }
        validate_heads(history, &pin.heads, pin.generation)?;
        let latest = history.first().map_or(0, |r| r.generation);
        let (heads, generation) = replica_heads(&pin.heads, latest, id, d)?;
        pin.replica = Some(ReplicaIntent {
            id,
            heads: std::mem::replace(&mut pin.heads, heads),
            generation: pin.generation,
            latest,
        });
        pin.generation = Some(generation);
        pin.pending = true;
        pin.save(path)?;
        publish(&marker, b"")?;
        pin.pending = false;
        pin.replica = None;
        pin.save(path)
    }
    pub(super) fn publish_head(&self, id: ObjectId, d: &Directory) -> io::Result<()> {
        let marker = self.marker(id);
        let Some(path) = &self.checkpoint else {
            return publish(&marker, b"");
        };
        let mut pin = self.current_pin(path)?;
        if pin.pending
            || pin.replica.is_some()
            || pin.heads.len() != d.parents.len()
            || !pin.heads.iter().all(|id| d.parents.contains(id))
            || pin.generation.is_some_and(|g| g != d.generation - 1)
        {
            return Err(invalid());
        }
        pin.heads = vec![id];
        pin.generation = Some(d.generation);
        pin.pending = true;
        pin.save(path)?;
        publish(&marker, b"")?;
        pin.pending = false;
        pin.save(path)
    }
}

fn replica_heads(
    prior: &[ObjectId],
    latest: u64,
    id: ObjectId,
    d: &Directory,
) -> io::Result<(Vec<ObjectId>, u64)> {
    let mut heads: BTreeSet<_> = prior.iter().copied().collect();
    if heads.len() != prior.len() || heads.contains(&id) || d.parents.contains(&id) {
        return Err(invalid());
    }
    for parent in &d.parents {
        heads.remove(parent);
    }
    heads.insert(id);
    Ok((heads.into_iter().collect(), latest.max(d.generation)))
}
fn validate_heads(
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

impl Checkpoint {
    fn save(&self, path: &Path) -> io::Result<()> {
        replace(path, &serde_json::to_vec(self)?)
    }
}
fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let base = path.parent().ok_or_else(invalid)?;
    let mut temp = tempfile::NamedTempFile::new_in(base)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|e| e.error)?;
    #[cfg(unix)]
    File::open(base)?.sync_all()?;
    Ok(())
}
