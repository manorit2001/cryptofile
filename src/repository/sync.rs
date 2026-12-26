use super::*;
use crate::sync::{Drive, Error, Queue};

pub(super) fn sync_error(error: Error) -> io::Error {
    match error {
        Error::Local(error) => error,
        Error::Unauthorized | Error::AccountMismatch => {
            io::Error::new(io::ErrorKind::PermissionDenied, format!("{error:?}"))
        }
        Error::Corrupt | Error::InvalidResponse => {
            io::Error::new(io::ErrorKind::InvalidData, format!("{error:?}"))
        }
        _ => io::Error::other(format!("{error:?}")),
    }
}

impl Repository {
    pub(super) fn publication_objects(
        &self,
        snapshot: ObjectId,
        require_head: bool,
    ) -> io::Result<Vec<ObjectId>> {
        self.require_writer()?;
        if self.needs_drill()? {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let history = self.history(&[snapshot])?;
        if history.iter().filter(|r| r.head).count() != 1 {
            return Err(io::Error::other(
                "resolve conflicting heads before publication",
            ));
        }
        let index = history
            .iter()
            .position(|r| r.snapshot == hex(snapshot))
            .ok_or_else(invalid)?;
        if require_head && !history[index].head {
            return Err(invalid());
        }
        if needs_review(&history[index..]) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "bulk changes require review",
            ));
        }
        self.verify(snapshot)
    }
    /// Compare remote ciphertext to the authenticated local object IDs without uploading.
    pub fn check_drive(
        &self,
        snapshot: ObjectId,
        token: &str,
        check: impl Fn() -> io::Result<()>,
    ) -> io::Result<(usize, usize)> {
        self.require_writer()?;
        let _lock = self.store.lock("write.lock")?;
        let ids = self.verify(snapshot)?.into_iter().collect::<BTreeSet<_>>();
        let mut queue = Queue::open(&self.store, &self.key)?;
        let drive = Drive::new(token);
        let mut verified = 0;
        for id in &ids {
            check()?;
            if queue.reconcile(&drive, *id).map_err(sync_error)? {
                verified += 1;
            }
        }
        Ok((verified, ids.len()))
    }
    /// Bound each foreground run so an interrupted transfer can resume on the next request.
    pub fn sync_drive(
        &self,
        snapshot: ObjectId,
        token: &str,
        check: impl Fn() -> io::Result<()>,
    ) -> io::Result<usize> {
        self.upload(snapshot, token, check, false)
    }
    pub(crate) fn sync_current(
        &self,
        snapshot: ObjectId,
        token: &str,
        check: impl Fn() -> io::Result<()>,
    ) -> io::Result<usize> {
        self.upload(snapshot, token, check, true)
    }
    fn upload(
        &self,
        snapshot: ObjectId,
        token: &str,
        check: impl Fn() -> io::Result<()>,
        automatic: bool,
    ) -> io::Result<usize> {
        check()?;
        let _lock = self.store.lock("write.lock")?;
        let ids = self.publication_objects(snapshot, automatic)?;
        let mut queue = Queue::open(&self.store, &self.key)?;
        if !queue.contains_only_uploads(&ids) {
            return Err(io::Error::other("unrelated queued work requires review"));
        }
        let drive = Drive::new(token);
        if !automatic {
            let account = drive.permission_id().map_err(sync_error)?;
            queue.bind_account(account).map_err(sync_error)?;
        }
        queue.check_account(&drive).map_err(sync_error)?;
        check()?;
        queue.publish(&ids, snapshot)?;
        if !queue.uploads_ordered(&ids) {
            return Err(io::Error::other("queued dependency order requires review"));
        }
        for _ in 0..64 {
            check()?;
            if queue.step(&drive, |_| None).map_err(sync_error)?.is_none() {
                break;
            }
        }
        Ok(queue.pending())
    }
}
