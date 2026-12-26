use super::*;

impl Repository {
    /// Preserve every branch. The chosen tree becomes the next signed revision.
    pub fn resolve(&self, chosen: ObjectId, reviewed: &[ObjectId]) -> io::Result<ObjectId> {
        if reviewed.len() < 2 || reviewed.len() > LIMIT {
            return Err(invalid());
        }
        self.revise(chosen, reviewed, |d| {
            d.changed.clear();
            Ok(())
        })
    }
    pub(crate) fn delete_entry(&self, expected: ObjectId, name: &str) -> io::Result<ObjectId> {
        self.revise(expected, &[expected], |d| {
            d.files.remove(name).ok_or(io::ErrorKind::NotFound)?;
            d.tombstones.insert(name.to_owned());
            d.changed = name.to_owned();
            Ok(())
        })
    }
    pub(crate) fn restore_version(
        &self,
        expected: ObjectId,
        previous: ObjectId,
    ) -> io::Result<ObjectId> {
        if previous == expected {
            return Err(invalid());
        }
        self.revise(previous, &[expected], |d| {
            d.changed.clear();
            Ok(())
        })
    }
    pub fn move_entry(
        &self,
        expected: ObjectId,
        name: &str,
        destination: &str,
    ) -> io::Result<ObjectId> {
        if !safe_entry(destination) {
            return Err(invalid());
        }
        self.revise(expected, &[expected], |d| {
            if d.files.contains_key(destination) {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            let entry = d.files.remove(name).ok_or(io::ErrorKind::NotFound)?;
            d.files.insert(destination.to_owned(), entry);
            d.tombstones.remove(destination);
            d.tombstones.insert(name.to_owned());
            d.changed = name.to_owned();
            Ok(())
        })
    }
    fn revise(
        &self,
        chosen: ObjectId,
        reviewed: &[ObjectId],
        edit: impl FnOnce(&mut Directory) -> io::Result<()>,
    ) -> io::Result<ObjectId> {
        self.require_writer()?;
        if self.needs_drill()? {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let _lock = self.store.lock("write.lock")?;
        let (history, remaining) = self.scan(reviewed)?;
        let heads = history
            .iter()
            .filter(|r| r.head)
            .map(|r| parse_id(&r.snapshot))
            .collect::<io::Result<Vec<_>>>()?;
        if history.len() >= LIMIT
            || (reviewed.len() > 1 && !heads.contains(&chosen))
            || !history.iter().any(|r| r.snapshot == hex(chosen))
            || heads.len() != reviewed.len()
            || !heads.iter().all(|id| reviewed.contains(id))
        {
            return Err(invalid());
        }
        self.verify(chosen)?;
        let mut d = self.load(chosen)?;
        d.parents = heads;
        d.generation = history[0].generation.checked_add(1).ok_or_else(invalid)?;
        d.timestamp = history
            .iter()
            .map(|r| r.timestamp)
            .max()
            .unwrap_or_default()
            .max(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_err(|_| invalid())?
                    .as_secs(),
            );
        edit(&mut d)?;
        self.commit_directory(d, remaining)
    }
}
