use super::{random, Directory, Entry, FileVersion, Repository};
use std::{collections::BTreeMap, io};
use zeroize::Zeroizing;

impl Repository {
    pub(super) fn rekey_files(
        &self,
        source: &Directory,
        target: &Repository,
        check: &impl Fn() -> io::Result<()>,
    ) -> io::Result<BTreeMap<String, Entry>> {
        let mut files = BTreeMap::new();
        for (name, entry) in &source.files {
            check()?;
            let key = Zeroizing::new(random()?);
            let version = FileVersion {
                vault_id: target.vault,
                file_id: random()?,
                generation: 1,
            };
            let manifest = self.store.rekey_file(
                (&entry.key, entry.version, entry.manifest),
                entry.size,
                (&target.store, &key, version),
                check,
            )?;
            files.insert(
                name.clone(),
                Entry {
                    version,
                    manifest,
                    size: entry.size,
                    key: *key,
                },
            );
        }
        Ok(files)
    }
}
