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
        if headers.len() > 64 {
            return Err(invalid());
        }
        let mut candidates = Vec::new();
        for (id, remote) in headers {
            check()?;
            let bytes = drive.retrieve_header(id, &remote).map_err(sync_error)?;
            let h = HardwareHeader::decode(&bytes)?;
            if h.header.state.id != *vault {
                return Err(invalid());
            }
            h.prf_mode()?;
            candidates.push((h, bytes));
        }
        let index = candidates
            .iter()
            .enumerate()
            .max_by_key(|(_, (h, _))| {
                (
                    h.header.state.epoch,
                    h.backup.is_some(),
                    h.recovery.is_some(),
                )
            })
            .map(|(i, _)| i)
            .ok_or(io::ErrorKind::NotFound)?;
        let (newest, bytes) = candidates.swap_remove(index);
        // Enrollment may append slots without advancing the epoch. Every earlier
        // header must be a strict subset with all common fields unchanged.
        for (older, _) in candidates {
            if older.header.state.epoch != newest.header.state.epoch {
                continue;
            }
            let added = (older.backup.is_none() && newest.backup.is_some())
                || (older.recovery.is_none() && newest.recovery.is_some());
            if !added
                || serde_json::to_vec(&older.header)? != serde_json::to_vec(&newest.header)?
                || serde_json::to_vec(&older.primary)? != serde_json::to_vec(&newest.primary)?
                || (older.backup.is_some()
                    && serde_json::to_vec(&older.backup)? != serde_json::to_vec(&newest.backup)?)
                || (older.recovery.is_some()
                    && serde_json::to_vec(&older.recovery)?
                        != serde_json::to_vec(&newest.recovery)?)
            {
                return Err(invalid());
            }
        }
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
        drive.permission_id().map_err(sync_error)?;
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
        for (&id, remote) in &found {
            check()?;
            let bytes = drive.retrieve(id, remote).map_err(sync_error)?;
            crate::publish_guarded(
                &repo.store.path(id),
                |f| std::io::Write::write_all(f, &bytes),
                check,
            )?;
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

#[cfg(test)]
mod tests;
