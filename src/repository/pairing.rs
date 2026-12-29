//! Enrollment from a package authenticated by the caller's owner pairing session.
use super::{sync::sync_error, *};
use crate::sync::{Drive, Queue};

const MAGIC: &[u8; 8] = b"CFPAIR01";
const PREFIX_LEN: usize = MAGIC.len() + 3 * 32;
const MAX_PACKAGE: usize = 64 * 1024;

struct Package<'a> {
    header: &'a [u8],
    head: ObjectId,
    announcement: ObjectId,
}

impl<'a> Package<'a> {
    fn parse(bytes: &'a [u8]) -> io::Result<Self> {
        if !(PREFIX_LEN + 1..MAX_PACKAGE).contains(&bytes.len()) || !bytes.starts_with(MAGIC) {
            return Err(invalid());
        }
        let (pins, header) = bytes.split_at(PREFIX_LEN);
        let [header_pin, head, announcement] = pins[MAGIC.len()..].as_chunks::<32>().0 else {
            return Err(invalid());
        };
        if header.len() > HEADER_LIMIT || blake3::hash(header).as_bytes() != header_pin {
            return Err(invalid());
        }
        Ok(Self {
            header,
            head: ObjectId(*head),
            announcement: ObjectId(*announcement),
        })
    }
}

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
        if Self::header_prf_mode(package.header)? != adapter.mode() {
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
        let mut repo = Self::unlock_hardware_header(
            stage.path(),
            package.header.to_vec(),
            rp,
            adapter,
            false,
        )?;
        check()?;
        let drive = drive.for_vault(&repo.vault);
        drive.permission_id().map_err(sync_error)?;
        let announcements = drive
            .announcements(&repo.announcement_prefix(), check)
            .map_err(sync_error)?;
        if announcements.len() > LIMIT {
            return Err(invalid());
        }
        let remote = announcements
            .get(&package.announcement)
            .ok_or_else(invalid)?;
        check()?;
        let bytes = drive
            .retrieve(package.announcement, remote)
            .map_err(sync_error)?;
        let (head, wanted) = repo.decode_announcement(package.announcement, &bytes)?;
        if head != package.head {
            return Err(invalid());
        }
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
