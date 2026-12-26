//! Trusted per-user state lives outside the repository. Never reconstruct it from refs.
use super::*;
use std::{io::Write, path::PathBuf};

#[derive(Serialize, Deserialize)]
struct Checkpoint {
    header: ObjectId,
    heads: Vec<ObjectId>,
    #[serde(default)]
    generation: Option<u64>,
    #[serde(default)]
    pending: bool,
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
            pending: false,
        };
        publish(&path(root, base)?, &serde_json::to_vec(&initial)?)
    }
    pub fn checked(mut self, base: &Path) -> io::Result<Self> {
        let path = path(&self.store.0, base)?;
        let _lock = if self.recovery_only() {
            None
        } else {
            Some(self.store.lock("write.lock")?)
        };
        let mut pin = self.current_pin(&path)?;
        if pin.pending {
            self.require_writer()?;
            // The intent is durable before the marker. Only finish that exact signed write.
            let [id] = pin.heads[..] else {
                return Err(invalid());
            };
            let d = self.load(id)?;
            if pin.generation != Some(d.generation) {
                return Err(invalid());
            }
            let marker = self.marker(id);
            if !marker.try_exists()? {
                let history = self.history(&d.parents)?;
                validate_heads(&history, &d.parents, Some(d.generation - 1))?;
                publish(&marker, b"")?;
            }
        }
        let history = self.history(&pin.heads)?;
        validate_heads(&history, &pin.heads, pin.generation)?;
        if pin.pending {
            pin.pending = false;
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
        if pin.pending {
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
        if pin.header.0 != *blake3::hash(header).as_bytes() {
            return Err(invalid());
        }
        Ok(pin)
    }
    fn marker(&self, id: ObjectId) -> PathBuf {
        self.store.0.join("refs").join(format!("{}.ref", hex(id)))
    }
    pub(super) fn publish_head(&self, id: ObjectId, d: &Directory) -> io::Result<()> {
        let marker = self.marker(id);
        let Some(path) = &self.checkpoint else {
            return publish(&marker, b"");
        };
        let mut pin = self.current_pin(path)?;
        if pin.pending
            || pin.heads != d.parents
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
        let base = path.parent().ok_or_else(invalid)?;
        let mut temp = tempfile::NamedTempFile::new_in(base)?;
        temp.write_all(&serde_json::to_vec(self)?)?;
        temp.as_file().sync_all()?;
        temp.persist(path).map_err(|e| e.error)?;
        #[cfg(unix)]
        File::open(base)?.sync_all()?;
        Ok(())
    }
}
