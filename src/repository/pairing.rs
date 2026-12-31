//! First enrollment from an authenticated pairing package or a Drive listing.
use super::{sync::sync_error, *};
use crate::sync::{Drive, Queue};

use crate::pairing_channel::{Package, MAGIC, MAX_PACKAGE, PREFIX_LEN};

impl Repository {
    pub(crate) fn pairing_drive(&self, token: &str) -> Drive {
        Drive::new(token).for_vault(&self.vault)
    }

    pub(crate) fn pairing_package(
        &self,
        drive: &Drive,
        check: &impl Fn() -> io::Result<()>,
    ) -> io::Result<Vec<u8>> {
        if self.checkpoint.is_none() || !self.is_hardware() {
            return Err(invalid());
        }
        let _lock = self.store.lock("write.lock")?;
        self.require_local_edit()?;
        check()?;
        let history = self.history(&[])?;
        let mut heads = history.iter().filter(|revision| revision.head);
        let head = parse_id(&heads.next().ok_or_else(invalid)?.snapshot)?;
        if heads.next().is_some() || PREFIX_LEN + self.header.len() >= MAX_PACKAGE {
            return Err(invalid());
        }
        let queue = Queue::open(&self.store, &self.key)?;
        queue.check_account(drive).map_err(sync_error)?;
        let announcements = drive
            .announcements(&self.announcement_prefix(), check)
            .map_err(sync_error)?;
        if announcements.len() > LIMIT {
            return Err(invalid());
        }
        for (digest, remote) in announcements {
            check()?;
            let ((announced_head, wanted), cached) = match self.open_announcement(digest) {
                Ok(value) => (value, true),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    let bytes = drive.retrieve(digest, &remote).map_err(sync_error)?;
                    (self.decode_announcement(digest, &bytes)?, false)
                }
                Err(e) => return Err(e),
            };
            if announced_head != head {
                continue;
            }
            let mut verified = BTreeSet::new();
            for revision in &history {
                check()?;
                verified.extend(self.verify(parse_id(&revision.snapshot)?)?);
            }
            if verified != wanted {
                return Err(invalid());
            }
            // Ensure the selected announcement is still retrievable, even on a local cache hit.
            if cached {
                check()?;
                drive.retrieve(digest, &remote).map_err(sync_error)?;
            }
            let package = [
                MAGIC.as_slice(),
                blake3::hash(&self.header).as_bytes(),
                &head.0,
                &digest.0,
                &self.header,
            ]
            .concat();
            check()?;
            return Ok(package);
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "sync the current head before pairing",
        ))
    }

    pub(crate) fn pairing_mode(package: &[u8]) -> io::Result<crate::keys::PrfMode> {
        Self::header_prf_mode(Package::parse(package)?.header)
    }

    pub(crate) fn drive_header(
        drive: &Drive,
        vault: &[u8; 16],
        check: &impl Fn() -> io::Result<()>,
    ) -> io::Result<Vec<u8>> {
        let headers = drive
            .announcements(&crate::sync::drive_header_prefix(vault), check)
            .map_err(sync_error)?;
        if headers.len() > HardwareHeader::DRIVE_LIMIT {
            return Err(invalid());
        }
        let mut candidates = Vec::new();
        for (id, remote) in headers {
            check()?;
            let bytes = drive.retrieve_header(id, &remote).map_err(sync_error)?;
            candidates.push((HardwareHeader::decode(&bytes)?, bytes));
        }
        let bytes = HardwareHeader::select_drive(vault, candidates)?;
        check()?;
        Ok(bytes)
    }

    /// Only first enrollment relies on Drive listing every current announcement.
    pub(crate) fn accept_drive(
        root: &Path,
        base: &Path,
        header: &[u8],
        drive: Drive,
        rp: &str,
        adapter: &mut dyn Authenticator,
        check: &impl Fn() -> io::Result<()>,
    ) -> io::Result<Self> {
        Self::accept(root, base, (header, None), drive, rp, adapter, check)
    }

    /// The caller authenticates the package and binds this Drive session to the paired account.
    pub(crate) fn accept_pairing(
        root: &Path,
        base: &Path,
        package: &[u8],
        drive: Drive,
        rp: &str,
        adapter: &mut dyn Authenticator,
        check: &impl Fn() -> io::Result<()>,
    ) -> io::Result<Self> {
        let package = Package::parse(package)?;
        Self::accept(
            root,
            base,
            (package.header, Some((package.announcement, package.head))),
            drive,
            rp,
            adapter,
            check,
        )
    }

    fn accept(
        root: &Path,
        base: &Path,
        (header, pin): (&[u8], Option<(ObjectId, ObjectId)>),
        drive: Drive,
        rp: &str,
        adapter: &mut dyn Authenticator,
        check: &impl Fn() -> io::Result<()>,
    ) -> io::Result<Self> {
        if Self::header_prf_mode(header)? != adapter.mode() {
            return Err(invalid());
        }
        check()?;
        if root.try_exists()? {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let parent = root
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let stage = tempfile::tempdir_in(parent)?;
        fs::create_dir(stage.path().join("refs"))?;
        let mut repo =
            Self::unlock_hardware_header(stage.path(), header.to_vec(), rp, adapter, false)?;
        check()?;
        let drive = drive.for_vault(&repo.vault);
        let account = drive.permission_id().map_err(sync_error)?;
        let announcements = drive
            .announcements(&repo.announcement_prefix(), check)
            .map_err(sync_error)?;
        if announcements.len() > LIMIT {
            return Err(invalid());
        }
        let mut advertised = Vec::new();
        let mut candidate: Option<(ObjectId, BTreeSet<ObjectId>)> = None;
        for (digest, remote) in announcements {
            if pin.is_some_and(|(id, _)| id != digest) {
                continue;
            }
            check()?;
            let bytes = drive.retrieve(digest, &remote).map_err(sync_error)?;
            let (head, wanted) = repo.decode_announcement(digest, &bytes)?;
            if pin.is_some_and(|(_, expected)| expected != head) {
                return Err(invalid());
            }
            advertised.push(head);
            // A descendant's complete inventory includes every ancestor plus itself.
            if candidate
                .as_ref()
                .is_none_or(|(_, ids)| wanted.len() > ids.len())
            {
                candidate = Some((head, wanted));
            }
        }
        let (head, wanted) = candidate.ok_or_else(invalid)?;
        let found = drive
            .discover_in_vault(&repo.vault, &wanted, check)
            .map_err(sync_error)?;
        if found.len() != wanted.len() {
            return Err(invalid());
        }
        let mut cache = if pin.is_none() {
            check()?;
            Resume::open(stage.path(), root, &repo.vault, account).ok()
        } else {
            None
        };
        if let Some(cache) = &cache {
            cache.prune(&wanted, check)?;
        }
        for (&id, remote) in &found {
            check()?;
            let bytes = match cache.as_ref().and_then(|cache| cache.read(id).ok()) {
                Some(bytes) => bytes,
                None => {
                    let bytes = drive.retrieve(id, remote).map_err(sync_error)?;
                    if let Some(cache) = &cache {
                        check()?;
                        let _ = cache.save(id, &bytes);
                    }
                    bytes
                }
            };
            Resume::stage(&mut cache, check, || {
                crate::publish_guarded(
                    &repo.store.path(id),
                    |f| std::io::Write::write_all(f, &bytes),
                    check,
                )
            })?;
        }
        // Leave room for history, queue and checkpoint writes.
        if let Some(cache) = cache {
            cache.clear(check)?;
        }
        repo.integrate(head, &wanted, check)?;
        if advertised.len() > 1 {
            // Only refs reached by walking signed parents were staged by integrate.
            repo.history(&advertised)?;
        }
        check()?;
        Queue::open(&repo.store, &repo.key)?
            .seed_verified_downloads(&drive, found)
            .map_err(sync_error)?;
        // Linking within one filesystem publishes without ever replacing an existing file.
        check()?;
        private_root(root)?;
        let mut linked = Vec::new();
        let result = (|| {
            for (from, to) in [
                (stage.path().to_path_buf(), root.to_path_buf()),
                (stage.path().join("refs"), root.join("refs")),
            ] {
                for entry in fs::read_dir(from)? {
                    check()?;
                    let entry = entry?;
                    if entry.file_type()?.is_file() {
                        let destination = to.join(entry.file_name());
                        fs::hard_link(entry.path(), &destination)?;
                        linked.push(destination);
                    }
                }
            }
            #[cfg(unix)]
            File::open(root.join("refs"))?.sync_all()?;
            repo.store = Store::open(root)?;
            repo.publish_paired_checkpoint(base, head, check)
        })();
        if result.is_err() {
            for file in linked.into_iter().rev() {
                let _ = fs::remove_file(file);
            }
            let _ = fs::remove_dir(root.join("refs"));
            let _ = fs::remove_dir(root);
        }
        result.map(|()| repo)
    }
}

// A disposable sibling; only the fresh stage can reach checkpoint publication.
struct Resume {
    path: std::path::PathBuf,
    scope: blake3::Hasher,
    #[cfg(unix)]
    dir: File,
    #[cfg(windows)]
    _guard: File,
}

impl Resume {
    fn open(stage: &Path, root: &Path, vault: &[u8; 16], account: &str) -> io::Result<Self> {
        let destination = blake3::hash(root.file_name().ok_or_else(invalid)?.as_encoded_bytes());
        let path = stage
            .parent()
            .ok_or_else(invalid)?
            .join(format!(".cryptofile-resume-{}", destination.to_hex()));
        #[cfg(unix)]
        let created =
            std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), 0o700).create(&path);
        #[cfg(not(unix))]
        let created = fs::create_dir(&path);
        if let Err(e) = created {
            if e.kind() != io::ErrorKind::AlreadyExists {
                return Err(e);
            }
        }
        #[cfg(unix)]
        let dir = {
            use rustix::fs::{open, Mode, OFlags};
            use std::os::unix::fs::MetadataExt;
            let dir = File::from(open(
                &path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )?);
            let meta = dir.metadata()?;
            if meta.mode() & 0o077 != 0 || meta.uid() != stage.metadata()?.uid() {
                return Err(invalid());
            }
            dir
        };
        #[cfg(windows)]
        let guard = {
            use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
            // Open the directory itself, denying rename/delete while using child paths.
            let dir = File::options()
                .read(true)
                .share_mode(3)
                .custom_flags(0x02000000 | 0x00200000)
                .open(&path)?;
            if !dir.metadata()?.is_dir() || dir.metadata()?.file_attributes() & 0x400 != 0 {
                return Err(invalid());
            }
            dir
        };
        let mut scope = blake3::Hasher::new();
        scope
            .update(destination.as_bytes())
            .update(vault)
            .update(account.as_bytes());
        Ok(Self {
            path,
            scope,
            #[cfg(unix)]
            dir,
            #[cfg(windows)]
            _guard: guard,
        })
    }

    fn name(&self, id: ObjectId) -> String {
        format!(
            "{}.part",
            self.scope.clone().update(&id.0).finalize().to_hex()
        )
    }

    fn prune(
        &self,
        wanted: &BTreeSet<ObjectId>,
        check: &impl Fn() -> io::Result<()>,
    ) -> io::Result<()> {
        let keep: BTreeSet<_> = wanted.iter().map(|&id| self.name(id)).collect();
        #[cfg(unix)]
        let entries = rustix::fs::Dir::read_from(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| entry.file_name().to_str().ok().map(str::to_owned));
        #[cfg(not(unix))]
        let entries = fs::read_dir(&self.path)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| entry.file_name().into_string().ok());
        for name in entries {
            check()?;
            if name
                .strip_suffix(".part")
                .is_some_and(|s| parse_id(s).is_ok())
                && !keep.contains(&name)
            {
                self.remove(&name);
            }
        }
        Ok(())
    }

    fn clear(self, check: &impl Fn() -> io::Result<()>) -> io::Result<()> {
        self.prune(&BTreeSet::new(), check)?;
        #[cfg(windows)]
        drop(self._guard);
        let _ = fs::remove_dir(self.path);
        Ok(())
    }

    fn stage(
        cache: &mut Option<Self>,
        check: &impl Fn() -> io::Result<()>,
        write: impl Fn() -> io::Result<()>,
    ) -> io::Result<()> {
        match write() {
            Err(e) if e.kind() == io::ErrorKind::StorageFull && cache.is_some() => {
                cache.take().unwrap().clear(check)?;
                check()?;
                write()
            }
            result => result,
        }
    }

    fn remove(&self, name: &str) {
        #[cfg(unix)]
        let _ = rustix::fs::unlinkat(&self.dir, name, rustix::fs::AtFlags::empty());
        #[cfg(not(unix))]
        let _ = fs::remove_file(self.path.join(name));
    }

    fn read(&self, id: ObjectId) -> io::Result<Vec<u8>> {
        let name = self.name(id);
        #[cfg(unix)]
        let file = {
            use rustix::fs::{openat, Mode, OFlags};
            use std::os::unix::fs::MetadataExt;
            let file = File::from(openat(
                &self.dir,
                name.as_str(),
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )?);
            let meta = file.metadata()?;
            if meta.nlink() != 1 || meta.mode() & 0o077 != 0 {
                return Err(invalid());
            }
            file
        };
        #[cfg(windows)]
        let file = {
            use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
            let file = File::options()
                .read(true)
                .custom_flags(0x00200000)
                .open(self.path.join(name))?;
            if file.metadata()?.file_attributes() & 0x400 != 0 {
                return Err(invalid());
            }
            file
        };
        if !file.metadata()?.is_file() {
            return Err(invalid());
        }
        let mut bytes = Vec::new();
        file.take(crate::MAX_OBJECT as u64 + 1)
            .read_to_end(&mut bytes)?;
        crate::sync::verify(id, &bytes).map_err(sync_error)?;
        Ok(bytes)
    }

    fn save(&self, id: ObjectId, bytes: &[u8]) -> io::Result<()> {
        use std::io::Write;
        let name = self.name(id);
        self.remove(&name);
        #[cfg(unix)]
        let mut file = {
            use rustix::fs::{openat, Mode, OFlags};
            File::from(openat(
                &self.dir,
                name.as_str(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )?)
        };
        #[cfg(not(unix))]
        let mut file = File::create_new(self.path.join(&name))?;
        file.write_all(bytes).inspect_err(|_| self.remove(&name))
    }
}

#[cfg(test)]
mod resume_tests;
#[cfg(test)]
mod tests;
