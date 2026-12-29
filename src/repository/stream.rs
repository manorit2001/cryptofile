use super::{invalid, Directory, ObjectId, Repository, Store};
use std::io::{self, Read, Write};

impl Repository {
    /// Import exactly `size` bytes. A short or growing source aborts publication.
    pub fn import_reader(
        &self,
        name: &str,
        mut reader: impl Read,
        size: u64,
    ) -> io::Result<ObjectId> {
        self.change(name, Some((&mut reader, size)))
    }

    /// Stage output privately: later authentication or I/O errors may leave a prefix.
    pub fn restore_to(&self, id: ObjectId, name: &str, writer: impl Write) -> io::Result<()> {
        self.load(id)?.restore_to(&self.store, name, writer)
    }
}
impl Directory {
    pub(crate) fn restore_to(
        &self,
        store: &Store,
        name: &str,
        mut writer: impl Write,
    ) -> io::Result<()> {
        let entry = self.files.get(name).ok_or(io::ErrorKind::NotFound)?;
        let (size, _) = store.visit_file(&entry.key, entry.version, entry.manifest, |chunk| {
            writer.write_all(chunk)
        })?;
        if size != entry.size {
            return Err(invalid());
        }
        Ok(())
    }
}
