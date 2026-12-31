//! Drive listings are hints. Only a complete, signed ancestry may advance a checkpoint.
use super::{sync::sync_error, *};
use crate::sync::{Drive, Queue};

impl Repository {
    pub(super) fn announcement_prefix(&self) -> String {
        format!("cf-head-v1-{}-", blake3::hash(&self.header).to_hex())
    }

    fn ensure_drive_header(
        &self,
        drive: &Drive,
        check: &impl Fn() -> io::Result<()>,
    ) -> io::Result<()> {
        if !self.is_hardware() {
            return Ok(());
        }
        let prefix = crate::sync::drive_header_prefix(&self.vault);
        let id = ObjectId(*blake3::hash(&self.header).as_bytes());
        let headers = drive.announcements(&prefix, check).map_err(sync_error)?;
        if let Some(remote) = headers.get(&id) {
            check()?;
            drive.retrieve_header(id, remote).map_err(sync_error)?;
        } else {
            drive
                .announce_bytes(&prefix, &self.header, check)
                .map_err(sync_error)?;
        }
        Ok(())
    }

    fn seal_announcement(
        &self,
        id: ObjectId,
        objects: &BTreeSet<ObjectId>,
    ) -> io::Result<ObjectId> {
        self.store.put(
            &crate::history::announcement::key(&self.key),
            &self.announcement(id, objects)?,
        )
    }
    pub(super) fn open_announcement(
        &self,
        digest: ObjectId,
    ) -> io::Result<(ObjectId, BTreeSet<ObjectId>)> {
        self.read_announcement(
            &self
                .store
                .get(&crate::history::announcement::key(&self.key), digest)?,
        )
    }
    pub(super) fn decode_announcement(
        &self,
        id: ObjectId,
        bytes: &[u8],
    ) -> io::Result<(ObjectId, BTreeSet<ObjectId>)> {
        crate::history::announcement::decode(
            bytes,
            id,
            &self.key,
            &self.header,
            self.signing.verifying_key(),
        )
    }
    pub(crate) fn bind_replica(&self, token: &str) -> io::Result<()> {
        let drive = Drive::new(token);
        let _lock = self.store.lock("write.lock")?;
        let mut queue = Queue::open(&self.store, &self.key)?;
        queue
            .bind_account(drive.permission_id().map_err(sync_error)?)
            .map_err(sync_error)
    }
    pub(crate) fn replicate(
        &self,
        token: &str,
        reviewed: Option<ObjectId>,
        check: impl Fn() -> io::Result<()>,
    ) -> io::Result<(&'static str, usize)> {
        self.replication_pass(&Drive::new(token).for_vault(&self.vault), reviewed, check)
    }
    fn replication_pass(
        &self,
        drive: &Drive,
        reviewed: Option<ObjectId>,
        check: impl Fn() -> io::Result<()>,
    ) -> io::Result<(&'static str, usize)> {
        self.require_local_edit()?;
        if self.checkpoint.is_none() {
            return Err(invalid());
        }
        let _lock = self.store.lock("write.lock")?;
        let mut queue = Queue::open(&self.store, &self.key)?;
        check()?;
        queue.check_account(drive).map_err(sync_error)?;
        let prefix = self.announcement_prefix();
        let announcements = drive.announcements(&prefix, &check).map_err(sync_error)?;
        if announcements.len() > LIMIT {
            return Err(invalid());
        }
        let mut known = self
            .history(&[])?
            .into_iter()
            .map(|r| r.snapshot)
            .collect::<BTreeSet<_>>();
        let mut announced = BTreeSet::new();
        let mut objects = None;
        let mut changed = false;
        let mut budget = 64;
        for (&digest, remote) in &announcements {
            check()?;
            let cache = self.store.path(digest);
            if !cache.try_exists()? {
                let bytes = drive.retrieve(digest, remote).map_err(sync_error)?;
                crate::publish_guarded(&cache, |f| std::io::Write::write_all(f, &bytes), &check)?;
            }
            let (id, wanted) = self.open_announcement(digest)?;
            announced.insert(id);
            if known.contains(&hex(id)) {
                continue;
            }
            if objects.is_none() {
                objects = Some(drive.announcements("", &check).map_err(sync_error)?);
            }
            let available = objects.as_ref().ok_or_else(invalid)?;
            let missing: Vec<_> = wanted
                .iter()
                .filter(|&&obj| !self.store.path(obj).exists())
                .copied()
                .collect();
            for (i, &obj) in missing.iter().enumerate() {
                check()?;
                if budget == 0 {
                    return Ok((
                        if changed { "changed" } else { "pending" },
                        missing.len() - i,
                    ));
                }
                let bytes = drive
                    .retrieve(obj, available.get(&obj).ok_or_else(invalid)?)
                    .map_err(sync_error)?;
                crate::publish_guarded(
                    &self.store.path(obj),
                    |f| std::io::Write::write_all(f, &bytes),
                    &check,
                )?;
                budget -= 1;
            }
            self.integrate(id, &wanted, &check)?;
            changed = true;
            known.extend(self.history(&[])?.into_iter().map(|r| r.snapshot));
        }
        let history = self.history(&[])?;
        let mut heads = history.iter().filter(|r| r.head);
        let Some(head) = heads.next() else {
            return Ok(("current", 0));
        };
        if heads.next().is_some() {
            return Ok(("conflict", 0));
        }
        if changed {
            return Ok(("changed", 0));
        }
        let id = parse_id(&head.snapshot)?;
        let mut all = BTreeSet::new();
        for r in history.iter().rev() {
            check()?;
            all.extend(self.verify(parse_id(&r.snapshot)?)?);
        }
        if announced.contains(&id) {
            self.ensure_drive_header(drive, &check)?;
            return Ok(("current", 0));
        }
        if needs_review(&history) && reviewed != Some(id) {
            return Ok(("review", queue.pending()));
        }
        let ids = all.iter().copied().collect::<Vec<_>>();
        if !queue.contains_only_uploads(&ids) {
            return Err(invalid());
        }
        if queue.pending() == 0 {
            let existing = drive.announcements("", &check).map_err(sync_error)?;
            let reusable: Vec<_> = ids
                .iter()
                .filter(|&&obj| queue.remote_id(obj).is_none() && existing.contains_key(&obj))
                .copied()
                .collect();
            for (i, obj) in reusable.iter().enumerate() {
                check()?;
                if budget == 0 {
                    return Ok(("pending", reusable.len() - i));
                }
                queue
                    .adopt(drive, *obj, &existing[obj])
                    .map_err(sync_error)?;
                budget -= 1;
            }
        }
        queue.publish(&ids, id)?;
        for _ in 0..budget {
            check()?;
            if queue.step(drive, |_| None).map_err(sync_error)?.is_none() {
                break;
            }
        }
        if queue.pending() != 0 {
            return Ok(("pending", queue.pending()));
        }
        check()?;
        let digest = self.seal_announcement(id, &all)?;
        self.ensure_drive_header(drive, &check)?;
        drive
            .announce(&prefix, &self.store, digest, &check)
            .map_err(sync_error)?;
        Ok(("current", 0))
    }

    pub(super) fn integrate(
        &self,
        head: ObjectId,
        wanted: &BTreeSet<ObjectId>,
        check: &impl Fn() -> io::Result<()>,
    ) -> io::Result<()> {
        let (mut history, mut remaining) = self.scan(&[])?;
        let known = history
            .iter()
            .map(|r| parse_id(&r.snapshot))
            .collect::<io::Result<BTreeSet<_>>>()?;
        let mut pending = vec![head];
        let mut generations = BTreeMap::new();
        let mut verified = BTreeSet::new();
        let mut incoming = Vec::new();
        while let Some(id) = pending.pop() {
            check()?;
            if generations.contains_key(&id) {
                continue;
            }
            if !wanted.contains(&id) || generations.len() >= LIMIT {
                return Err(invalid());
            }
            let d = self.load(id)?;
            generations.insert(id, d.generation);
            pending.extend(d.parents.iter().copied());
            verified.extend(self.verify(id)?);
            if !known.contains(&id) {
                remaining = remaining
                    .checked_sub(
                        usize::try_from(self.store.path(id).metadata()?.len())
                            .map_err(|_| invalid())?,
                    )
                    .ok_or_else(invalid)?;
                incoming.push((d.generation, id));
            }
        }
        if &verified != wanted || incoming.len() + known.len() > LIMIT {
            return Err(invalid());
        }
        incoming.sort_unstable();
        for &(generation, id) in &incoming {
            let d = self.load(id)?;
            let mut latest = 0;
            for parent in &d.parents {
                latest = latest.max(*generations.get(parent).ok_or_else(invalid)?);
            }
            if latest.checked_add(1) != Some(generation) {
                return Err(invalid());
            }
        }
        for (_, id) in incoming {
            check()?;
            let d = self.load(id)?;
            self.publish_replica(id, &d, &history)?;
            if self.checkpoint.is_some() {
                history = self.history(&[])?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod browser_fixture;

#[cfg(test)]
mod tests {
    use super::*;
    impl Repository {
        pub(crate) fn bind_offline_drive(&self) -> io::Result<Drive> {
            Queue::open(&self.store, &self.key)?
                .bind_account("fixture")
                .map_err(sync_error)?;
            Ok(Drive::offline().for_vault(&self.vault))
        }

        pub(crate) fn sync_fixture(
            &self,
            drive: &Drive,
            reviewed: Option<ObjectId>,
        ) -> io::Result<(&'static str, usize)> {
            self.replication_pass(drive, reviewed, || Ok(()))
        }
    }

    #[derive(Default)]
    struct Hardware(u8);
    impl Authenticator for Hardware {
        fn register(&mut self, _: &str, exclude: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
            let id = if exclude.is_empty() { 1 } else { 2 };
            Ok((vec![id], vec![id]))
        }
        fn select(&mut self, public: &[u8]) -> io::Result<()> {
            self.0 = public[0];
            Ok(())
        }
    }
    impl crate::keys::VerifiedPrf for Hardware {
        fn mode(&self) -> crate::keys::PrfMode {
            crate::keys::PrfMode::Ctap2HmacSecret
        }
        fn evaluate(
            &mut self,
            _: &str,
            id: &[u8],
            salt: &[u8; 32],
            _: &[u8; 32],
        ) -> io::Result<Secret> {
            if id != [self.0] {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let mut secret = Secret::new(*salt);
            secret[0] ^= self.0;
            Ok(secret)
        }
    }

    #[test]
    fn deferred_hardware_two_owner_sync_and_later_credentials() -> io::Result<()> {
        let rp = crate::keys::CTAP2_RP_ID;
        for recovery_first in [false, true] {
            let tmp = tempfile::tempdir()?;
            let a = tmp.path().join("a");
            let b = tmp.path().join("b");
            let pins = tmp.path().join("pins");
            let mut hardware = Hardware::default();
            Repository::setup_hardware(&a, rp, &mut hardware, false, true)?;
            Repository::initialize_checkpoint(&a, &pins)?;
            let open = |root: &Path, hardware: &mut Hardware| {
                Repository::open_hardware(root, rp, hardware, false)?.checked(&pins)
            };
            let first = open(&a, &mut hardware)?;
            let base = first.import("base", b"base")?;
            first.backup(&b)?;
            assert_eq!(fs::metadata(b.join("drill-v2"))?.len(), 32);
            let drive_slot = first.drive_slot();
            let header = ObjectId(*blake3::hash(&first.header).as_bytes());
            let marker = fs::read(b.join("drill-v2"))?;
            assert!(Repository::enroll_copy(
                &b,
                &pins,
                rp,
                &mut hardware,
                ObjectId([0; 32]),
                base,
                || Ok(())
            )
            .is_err());
            assert!(Repository::enroll_copy(
                &b,
                &pins,
                rp,
                &mut hardware,
                header,
                ObjectId([0; 32]),
                || Ok(())
            )
            .is_err());
            fs::remove_file(b.join("drill-v2"))?;
            assert!(
                Repository::enroll_copy(&b, &pins, rp, &mut hardware, header, base, || Ok(()))
                    .is_err()
            );
            fs::write(b.join("drill-v2"), [0; 32])?;
            assert!(
                Repository::enroll_copy(&b, &pins, rp, &mut hardware, header, base, || Ok(()))
                    .is_err()
            );
            fs::write(b.join("drill-v2"), [&marker[..], &[0]].concat())?;
            assert!(
                Repository::enroll_copy(&b, &pins, rp, &mut hardware, header, base, || Ok(()))
                    .is_err()
            );
            fs::write(b.join("drill-v2"), &marker)?;
            assert!(
                Repository::enroll_copy(&b, &pins, rp, &mut hardware, header, base, || Err(
                    io::ErrorKind::Interrupted.into()
                ))
                .is_err()
            );
            Repository::enroll_copy(&b, &pins, rp, &mut hardware, header, base, || Ok(()))?;
            let second = open(&b, &mut hardware)?;
            let drive = Drive::offline();
            for repo in [&first, &second] {
                Queue::open(&repo.store, &repo.key)?
                    .bind_account("fixture")
                    .map_err(sync_error)?;
                assert!(repo.needs_backup_key()?);
                assert!(repo.needs_drill()?);
            }
            let edited = first.import("first", b"first")?;
            first.replication_pass(&drive, None, || Ok(()))?;
            assert_eq!(
                second.replication_pass(&drive, None, || Ok(()))?.0,
                "changed"
            );
            assert_eq!(second.restore(edited, "first")?, b"first");
            let next = second.import("second", b"second")?;
            second.replication_pass(&drive, None, || Ok(()))?;
            assert_eq!(
                first.replication_pass(&drive, None, || Ok(()))?.0,
                "changed"
            );
            assert_eq!(first.restore(next, "second")?, b"second");
            fs::write(a.join(RECEIPT), [0; 64])?;
            assert!(first.replication_pass(&drive, None, || Ok(())).is_err());
            assert!(first.enqueue(next).is_err());
            fs::remove_file(a.join(RECEIPT))?;
            if !recovery_first {
                Repository::add_backup_key(&a, &pins, rp, &mut hardware, || Ok(()))?;
                let copy = tmp.path().join("verified");
                open(&a, &mut hardware)?.backup(&copy)?;
                Repository::drill(&a, &copy, rp, &mut hardware)?;
                assert!(!open(&a, &mut hardware)?.needs_drill()?);
            }
            let (secret, old_header, proof) =
                Repository::prepare_recovery(&a, &pins, rp, &mut hardware, || Ok(()))?;
            let original = fs::read(a.join(HARDWARE))?;
            assert!(Repository::confirm_recovery(
                &a,
                &pins,
                rp,
                &mut hardware,
                &secret,
                (old_header, &proof),
                || Err(io::ErrorKind::Interrupted.into())
            )
            .is_err());
            assert_eq!(fs::read(a.join(HARDWARE))?, original);
            if !recovery_first {
                assert!(!open(&a, &mut hardware)?.needs_drill()?);
                let receipt = fs::read(a.join(RECEIPT))?;
                fs::write(a.join(RECEIPT), [0; 64])?;
                assert!(Repository::confirm_recovery(
                    &a,
                    &pins,
                    rp,
                    &mut hardware,
                    &secret,
                    (old_header, &proof),
                    || Ok(())
                )
                .is_err());
                assert_eq!(fs::read(a.join(HARDWARE))?, original);
                fs::write(a.join(RECEIPT), receipt)?;
            }
            Repository::confirm_recovery(
                &a,
                &pins,
                rp,
                &mut hardware,
                &secret,
                (old_header, &proof),
                || Ok(()),
            )?;
            let recovered = Repository::open(&a, &secret)?.checked(&pins)?;
            assert!(recovered.recovery_only());
            assert!(recovered.enqueue(next).is_err());
            assert_eq!(recovered.restore(next, "second")?, b"second");
            if recovery_first {
                let current = open(&a, &mut hardware)?;
                assert!(current.has_recovery_key()?);
                current.require_local_edit()?;
                Repository::add_backup_key(&a, &pins, rp, &mut hardware, || Ok(()))?;
            }
            let updated = open(&a, &mut hardware)?;
            assert_eq!(updated.drive_slot(), drive_slot);
            assert!(updated.needs_drill()?);
            assert!(updated.require_local_edit().is_err());
            assert!(updated.replication_pass(&drive, None, || Ok(())).is_err());
            let fresh = tmp.path().join("fresh");
            updated.backup(&fresh)?;
            Repository::drill(&a, &fresh, rp, &mut hardware)?;
            let current = open(&a, &mut hardware)?;
            current.require_local_edit()?;
            let new_epoch = current.import("after-enrollment", b"new header")?;
            current.replication_pass(&drive, None, || Ok(()))?;
            // Old owners stay on the old authenticated header; they cannot join the new namespace.
            assert_ne!(second.header, updated.header);
            assert_eq!(
                second.replication_pass(&drive, None, || Ok(()))?.0,
                "current"
            );
            assert!(second.restore(new_epoch, "after-enrollment").is_err());
        }
        Ok(())
    }

    #[test]
    fn paired_owner_requires_exact_synced_history_and_fresh_local_checkpoint() -> io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let owner = tmp.path().join("owner");
        let pins = tmp.path().join("pins");
        let rp = crate::keys::CTAP2_RP_ID;
        let mut hardware = Hardware::default();
        Repository::setup_hardware(&owner, rp, &mut hardware, false, true)?;
        Repository::initialize_checkpoint(&owner, &pins)?;
        let repo = Repository::open_hardware(&owner, rp, &mut hardware, false)?.checked(&pins)?;
        let first = repo.import("first", b"parent")?;
        let head = repo.import("second", b"current")?;
        let drive = Drive::offline().for_vault(&repo.vault);
        let check = || Ok(());
        assert!(repo.pairing_package(&drive, &check).is_err());
        Queue::open(&repo.store, &repo.key)?
            .bind_account("fixture")
            .map_err(sync_error)?;
        assert_eq!(
            repo.pairing_package(&drive, &check).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(repo.replication_pass(&drive, None, check)?, ("current", 0));
        let prefix = crate::sync::drive_header_prefix(&repo.vault);
        let digest = ObjectId(*blake3::hash(&repo.header).as_bytes());
        let headers = drive.announcements(&prefix, &check).map_err(sync_error)?;
        assert_eq!(headers.len(), 1);
        let remote = &headers[&digest];
        assert_eq!(
            drive.retrieve_header(digest, remote).map_err(sync_error)?,
            repo.header
        );
        assert!(drive.retrieve(digest, remote).is_err());
        drive
            .fixture
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .files
            .get_mut(remote)
            .unwrap()
            .0 = "unrelated".into();
        assert_eq!(repo.replication_pass(&drive, None, check)?, ("current", 0));
        assert!(drive
            .announcements(&prefix, &check)
            .map_err(sync_error)?
            .contains_key(&digest));
        let package = repo.pairing_package(&drive, &check)?;
        assert!(Repository::pairing_mode(&package)? == crate::keys::PrfMode::Ctap2HmacSecret);
        let fixture = drive.fixture.as_ref().unwrap();
        let new_drive = || {
            let receiver = Drive::offline();
            receiver.fixture.as_ref().unwrap().lock().unwrap().files =
                fixture.lock().unwrap().files.clone();
            receiver
        };
        let mut tampered = package.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(Repository::pairing_mode(&tampered).is_err());
        let mut wrong_head = package.clone();
        wrong_head[40] ^= 1;
        let bad = tmp.path().join("bad");
        assert!(Repository::accept_pairing(
            &bad,
            &pins,
            &wrong_head,
            new_drive(),
            rp,
            &mut hardware,
            &check
        )
        .is_err());
        assert!(!bad.exists());
        let corrupt = new_drive();
        let remote = Queue::open(&repo.store, &repo.key)?
            .remote_id(first)
            .unwrap()
            .to_owned();
        corrupt
            .fixture
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .files
            .get_mut(&remote)
            .unwrap()
            .1[0] ^= 1;
        assert!(Repository::accept_pairing(
            &bad,
            &pins,
            &package,
            corrupt,
            rp,
            &mut hardware,
            &check
        )
        .is_err());
        assert!(!bad.exists());

        let cancelled = tmp.path().join("cancelled");
        let cancel_after_staging = || {
            if cancelled.join("refs").exists() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            Ok(())
        };
        assert_eq!(
            Repository::accept_pairing(
                &cancelled,
                &pins,
                &package,
                new_drive(),
                rp,
                &mut hardware,
                &cancel_after_staging
            )
            .err()
            .unwrap()
            .kind(),
            io::ErrorKind::Interrupted
        );
        assert!(!cancelled.exists());

        let receiver = cancelled;
        let paired = Repository::accept_pairing(
            &receiver,
            &pins,
            &package,
            new_drive(),
            rp,
            &mut hardware,
            &check,
        )?
        .checked(&pins)?;
        assert_eq!(paired.restore(first, "first")?, b"parent");
        assert_eq!(paired.restore(head, "second")?, b"current");
        {
            let queue = Queue::open(&paired.store, &paired.key)?;
            queue.check_account(&drive).map_err(sync_error)?;
            assert_eq!(queue.remote_id(first), Some(remote.as_str()));
            assert!(queue.remote_id(head).is_some());
        }
        assert!(paired.needs_drill()?);
        assert!(!receiver.join("drill-v2").exists());
        assert!(Repository::accept_pairing(
            &receiver,
            &pins,
            &package,
            new_drive(),
            rp,
            &mut hardware,
            &check
        )
        .is_err());
        assert_eq!(paired.restore(head, "second")?, b"current");

        Repository::add_backup_key(&owner, &pins, rp, &mut hardware, check)?;
        let repo = Repository::open_hardware(&owner, rp, &mut hardware, false)?.checked(&pins)?;
        assert!(repo.pairing_package(&drive, &check).is_err());
        let backup = tmp.path().join("backup");
        repo.backup(&backup)?;
        Repository::drill(&owner, &backup, rp, &mut hardware)?;
        assert_eq!(repo.replication_pass(&drive, None, check)?, ("current", 0));
        let package = repo.pairing_package(&drive, &check)?;
        let pair = Repository::accept_pairing(
            &tmp.path().join("two-keys"),
            &pins,
            &package,
            new_drive(),
            rp,
            &mut hardware,
            &check,
        )?
        .checked(&pins)?;
        assert!(pair.needs_drill()?);
        assert!(pair.require_local_edit().is_err());
        Ok(())
    }

    #[test]
    fn offline_two_owner_replication() -> io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let a = tmp.path().join("a");
        let b = tmp.path().join("b");
        let pins = tmp.path().join("pins");
        let secret = Repository::create(&a)?;
        Repository::initialize_checkpoint(&a, &pins)?;
        let first = Repository::open(&a, &secret)?.checked(&pins)?;
        let base = first.import("memo", b"base")?;
        first.backup(&b)?;
        Repository::initialize_pin(&b, &pins, &first.header, Some(base))?;
        let second = Repository::open(&b, &secret)?.checked(&pins)?;
        let drive = Drive::offline();
        let fixture = drive.fixture.as_ref().unwrap();
        for repo in [&first, &second] {
            Queue::open(&repo.store, &repo.key)?
                .bind_account("fixture")
                .map_err(sync_error)?;
        }
        let tick = |repo: &Repository| {
            repo.replication_pass(&drive, None, || {
                if fixture.lock().unwrap().locked {
                    Err(io::ErrorKind::Interrupted.into())
                } else {
                    Ok(())
                }
            })
        };
        let edited = first.import("new", b"edited")?;
        fixture.lock().unwrap().interrupt_upload = true;
        assert!(tick(&first).is_err());
        assert!(drive.announcements("", &|| Ok(())).unwrap().is_empty());
        assert_eq!(
            tick(&Repository::open(&a, &secret)?.checked(&pins)?)?,
            ("current", 0)
        );
        assert!(fixture.lock().unwrap().resumed);
        fixture.lock().unwrap().interrupt_download = true;
        assert!(tick(&second).is_err());
        fixture.lock().unwrap().lock_on_download = true;
        assert_eq!(
            tick(&second).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
        assert_eq!(second.history(&[])?.len(), 1);
        fixture.lock().unwrap().locked = false;
        assert_eq!(tick(&second)?, ("changed", 0));
        assert_eq!(second.restore(edited, "new")?, b"edited");
        let other = first.import("left", b"left")?;
        let branch = second.import("right", b"concurrent")?;
        assert_eq!(tick(&first)?, ("current", 0));
        assert_eq!(tick(&second)?, ("conflict", 0));
        let merged = second.resolve(branch, &[branch, other])?;
        assert_eq!(tick(&second)?, ("current", 0));
        assert_eq!(tick(&first)?, ("changed", 0));
        assert_eq!(first.restore(merged, "right")?, b"concurrent");
        assert_eq!(tick(&first)?, ("current", 0));
        let replacement = first.import("memo", b"replacement")?;
        assert_eq!(tick(&first)?, ("review", 0));
        assert_eq!(tick(&second)?, ("current", 0));
        assert_eq!(
            first.replication_pass(&drive, Some(merged), || Ok(()))?.0,
            "review"
        );
        assert_eq!(
            first
                .replication_pass(&drive, Some(replacement), || Ok(()))?
                .0,
            "current"
        );
        assert_eq!(tick(&second)?.0, "changed");
        assert_eq!(second.restore(replacement, "memo")?, b"replacement");
        let deletion = second.tombstone("memo")?;
        assert_eq!(tick(&second)?.0, "review");
        assert_eq!(
            second
                .replication_pass(&drive, Some(deletion), || Ok(()))?
                .0,
            "current"
        );
        assert_eq!(tick(&first)?.0, "changed");
        assert!(first.restore(deletion, "memo").is_err());
        assert_eq!(first.restore(replacement, "memo")?, b"replacement");
        assert_eq!(second.restore(base, "memo")?, b"base");
        for repo in [&first, &second] {
            let history = repo.history(&[])?;
            for snapshot in [base, edited, other, branch, merged, replacement, deletion] {
                assert!(history.iter().any(|entry| entry.snapshot == hex(snapshot)));
            }
        }
        for (id, remote) in drive.announcements("", &|| Ok(())).map_err(sync_error)? {
            let bytes = drive.retrieve(id, &remote).map_err(sync_error)?;
            for plaintext in [b"replacement".as_slice(), b"concurrent", b"edited"] {
                assert!(!bytes
                    .windows(plaintext.len())
                    .any(|window| window == plaintext));
            }
        }
        Ok(())
    }
    #[test]
    fn signed_replica_preserves_delete_edit_conflict_across_restart() -> io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("local");
        let other = tmp.path().join("remote");
        let pins = tmp.path().join("pins");
        let secret = Repository::create(&root)?;
        Repository::initialize_checkpoint(&root, &pins)?;
        let local = Repository::open(&root, &secret)?.checked(&pins)?;
        let base = local.import("memo", b"base")?;
        local.backup(&other)?;
        let remote = Repository::open(&other, &secret)?;
        let deletion = local.tombstone("memo")?;
        let edit = remote.import("memo", b"edit")?;
        let latest = remote.import("second", b"other")?;
        let mut ids = BTreeSet::new();
        for snapshot in [base, edit, latest] {
            ids.extend(remote.verify(snapshot)?);
        }
        let digest = remote.seal_announcement(latest, &ids)?;
        let bytes = crate::sync::read(&remote.store, digest).map_err(sync_error)?;
        assert!(!bytes.windows(32).any(|w| w == latest.0));
        publish(&local.store.path(digest), &bytes)?;
        let (head, wanted) = local.open_announcement(digest)?;
        assert!(local.integrate(head, &wanted, &|| Ok(())).is_err());
        for &id in ids.iter().rev() {
            if !local.store.path(id).exists() {
                fs::copy(remote.store.path(id), local.store.path(id))?;
            }
        }
        let mut incomplete = wanted.clone();
        incomplete.remove(&edit);
        assert!(local.integrate(head, &incomplete, &|| Ok(())).is_err());
        assert!(local
            .integrate(head, &wanted, &|| Err(io::ErrorKind::Interrupted.into()))
            .is_err());
        assert_eq!(local.history(&[])?.len(), 2);
        local.integrate(head, &wanted, &|| Ok(()))?;
        let reopened = Repository::open(&root, &secret)?.checked(&pins)?;
        let heads = reopened
            .history(&[])?
            .into_iter()
            .filter(|r| r.head)
            .map(|r| parse_id(&r.snapshot))
            .collect::<io::Result<Vec<_>>>()?;
        assert_eq!(heads, vec![latest, deletion]);
        assert!(reopened.import("memo", b"overwrite").is_err());
        let resolved = reopened.resolve(latest, &heads)?;
        assert_eq!(reopened.restore(resolved, "memo")?, b"edit");
        reopened.integrate(head, &wanted, &|| Ok(()))?;
        let final_history = Repository::open(&root, &secret)?
            .checked(&pins)?
            .history(&[])?;
        assert_eq!(final_history.len(), 5);
        assert_eq!(final_history[0].snapshot, hex(resolved));
        Ok(())
    }
}
