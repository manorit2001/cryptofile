use super::*;

impl Repository {
    /// Copy the reviewed head into a fresh epoch. Existing grants still read the source.
    pub fn rotate_copy(
        &self,
        destination: &Path,
        base: &Path,
        expected: ObjectId,
        hardware: (&str, &mut dyn Authenticator, bool),
        check: impl Fn() -> io::Result<()>,
    ) -> io::Result<ObjectId> {
        self.require_writer()?;
        if !self.is_hardware()
            || self.checkpoint.is_none()
            || self.needs_drill()?
            || !destination.is_absolute()
            || destination.try_exists()?
            || destination
                .parent()
                .ok_or_else(invalid)?
                .canonicalize()?
                .starts_with(&self.store.0)
        {
            return Err(invalid());
        }
        let _lock = self.store.lock("write.lock")?;
        let validate = || {
            let history = self.history(&[expected])?;
            if history.iter().filter(|r| r.head).count() != 1
                || !history
                    .iter()
                    .any(|r| r.head && r.snapshot == hex(expected))
                || read_header(&self.store.0)?.1 != self.header
            {
                return Err(invalid());
            }
            Ok(())
        };
        validate()?;
        check()?;
        let (rp, adapter, backup) = hardware;
        let mut h = HardwareHeader::decode(&self.header)?;
        let token = if backup { &h.backup } else { &h.primary };
        adapter.select(&token.public)?;
        let admin = token.slot.unlock_prf(h.header.state.admin, rp, adapter)?;
        h.header = admin.rotated_header(&h.header, h.header.state)?;
        let bytes = h.encode(&self.signing)?;
        let mut directory = self.load(expected)?;
        check()?;
        private_root(destination)?;
        let target = Self::unlocked(destination, HARDWARE, bytes, h.header, admin)?;
        directory.files = self.rekey_files(&directory, &target, &check)?;
        directory.parents.clear();
        directory.tombstones.clear();
        directory.changed.clear();
        directory.generation = 1;
        let id = target.commit_directory(directory, MAX_CHUNK + crate::HEADER + crate::TAG)?;
        target.verify(id)?;
        validate()?;
        check()?;
        Self::initialize_pin(destination, base, &target.header, Some(id))?;
        crate::publish_guarded(
            &destination.join(HARDWARE),
            |file| std::io::Write::write_all(file, &target.header),
            check,
        )?;
        Ok(id)
    }
}
