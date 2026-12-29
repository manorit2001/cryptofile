//! Stage signed directory revisions. Publication belongs to the caller.
use super::*;
use crate::{keys::random, MAX_CHUNK};
use ed25519_dalek::{Signer, SigningKey};
use std::io::Read;

pub(crate) struct Writer<'a, B> {
    pub store: &'a Store<B>,
    pub key: &'a [u8; 32],
    pub vault: [u8; 16],
    pub signing: &'a SigningKey,
}

#[cfg(any(test, target_arch = "wasm32"))]
pub(crate) enum Edit<'a> {
    Add(&'a [u8]),
    Replace(&'a [u8]),
    Delete,
    Rename(&'a str),
}

impl<B: ObjectStorage> Writer<'_, B> {
    #[cfg(any(test, target_arch = "wasm32"))]
    pub(crate) fn create(
        &self,
        snapshots: &[ObjectId],
        head: ObjectId,
        timestamp: u64,
        name: &str,
        edit: Edit<'_>,
    ) -> io::Result<ObjectId> {
        let (history, remaining) = scan(
            self.store,
            self.key,
            self.signing.verifying_key(),
            self.vault,
            snapshots.iter().copied().map(Ok),
            &[head],
        )?;
        let mut d = self.prepare(&history, Some(head), timestamp, name)?;
        let exists = d.files.contains_key(name);
        match edit {
            Edit::Add(_) if exists => return Err(io::ErrorKind::AlreadyExists.into()),
            Edit::Replace(_) if !exists => return Err(io::ErrorKind::NotFound.into()),
            Edit::Add(bytes) | Edit::Replace(bytes) => {
                if bytes.len() > crate::MAX_FILE {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                self.put(&mut d, name, bytes, bytes.len() as u64)?;
            }
            Edit::Delete => {
                d.remove(name)?;
            }
            Edit::Rename(to) => {
                if !safe_name(to) {
                    return Err(invalid());
                }
                if d.files.contains_key(to) {
                    return Err(io::ErrorKind::AlreadyExists.into());
                }
                let entry = d.remove(name)?;
                d.tombstones.remove(to);
                d.files.insert(to.to_owned(), entry);
            }
        }
        self.sign(&d, remaining)
    }

    pub(crate) fn prepare(
        &self,
        history: &[Revision],
        expected: Option<ObjectId>,
        timestamp: u64,
        name: &str,
    ) -> io::Result<Directory> {
        if !safe_name(name) {
            return Err(invalid());
        }
        if history.len() >= LIMIT {
            return Err(invalid());
        }
        let mut heads = history.iter().filter(|r| r.head);
        let head = heads.next();
        if heads.next().is_some() {
            return Err(io::Error::other("conflicting heads require review"));
        }
        if let Some(expected) = expected {
            if head.map(|r| r.snapshot.as_str()) != Some(hex(expected).as_str()) {
                return Err(invalid());
            }
        }
        let mut d = if let Some(r) = head {
            let id = parse_id(&r.snapshot)?;
            let mut d = Directory::read(
                self.store,
                self.key,
                self.signing.verifying_key(),
                self.vault,
                id,
            )?;
            d.parents = vec![id];
            d
        } else {
            Directory {
                vault: self.vault,
                signer: self.signing.verifying_key().to_bytes(),
                generation: 0,
                timestamp: 0,
                changed: String::new(),
                parents: vec![],
                files: BTreeMap::new(),
                tombstones: BTreeSet::new(),
            }
        };
        d.timestamp = timestamp.max(d.timestamp);
        d.changed = name.to_owned();
        d.generation = d.generation.checked_add(1).ok_or_else(invalid)?;
        Ok(d)
    }

    pub(crate) fn put(
        &self,
        d: &mut Directory,
        name: &str,
        reader: impl Read,
        size: u64,
    ) -> io::Result<()> {
        let file_id = match d.files.get(name) {
            Some(e) => e.version.file_id,
            None => random()?,
        };
        let version = FileVersion {
            vault_id: self.vault,
            file_id,
            generation: d.generation,
        };
        let key = Zeroizing::new(random()?);
        let manifest = self.import_verified(&key, version, reader, size)?;
        let entry = Entry {
            version,
            key: *key,
            manifest,
            size,
        };
        d.tombstones.remove(name);
        d.files.insert(name.to_owned(), entry);
        Ok(())
    }

    fn import_verified(
        &self,
        key: &[u8; 32],
        version: FileVersion,
        reader: impl Read,
        size: u64,
    ) -> io::Result<ObjectId> {
        let (manifest, expected) = self.store.put_reader(key, version, reader, size)?;
        // Compare authenticated readback with the original stream before publishing the head.
        let mut digest = blake3::Hasher::new();
        let (actual, _) = self.store.visit_file(key, version, manifest, |chunk| {
            digest.update(chunk);
            Ok(())
        })?;
        if actual != size || digest.finalize() != expected {
            return Err(invalid());
        }
        Ok(manifest)
    }

    pub(crate) fn sign(&self, d: &Directory, remaining: usize) -> io::Result<ObjectId> {
        if d.files.len() + d.tombstones.len() > LIMIT {
            return Err(invalid());
        }
        let mut data = Zeroizing::new(vec![0; 64]);
        data.extend_from_slice(DOMAIN);
        serde_json::to_writer(&mut *data, d)?;
        if data.len() > MAX_CHUNK || data.len() + crate::HEADER + crate::TAG > remaining {
            return Err(invalid());
        }
        let sig = self.signing.sign(&data[64..]);
        data[..64].copy_from_slice(&sig.to_bytes());
        let id = self.store.put(&snapshot_key(self.key), &data)?;
        Directory::read(
            self.store,
            self.key,
            self.signing.verifying_key(),
            self.vault,
            id,
        )?;
        Ok(id)
    }
}

impl Directory {
    pub(crate) fn remove(&mut self, name: &str) -> io::Result<Entry> {
        let entry = self.files.remove(name).ok_or(io::ErrorKind::NotFound)?;
        self.tombstones.insert(name.to_owned());
        Ok(entry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    #[test]
    fn edits_require_one_exact_head_and_preserve_identity() -> io::Result<()> {
        let store = Store::from_storage(crate::interoperability::Memory::default());
        let writer = Writer {
            store: &store,
            key: &[6; 32],
            vault: [1; 16],
            signing: &SigningKey::from_bytes(&[5; 32]),
        };
        let read = |id| {
            Directory::read(
                &store,
                writer.key,
                writer.signing.verifying_key(),
                writer.vault,
                id,
            )
        };
        let bytes = include_bytes!("../repository/fixtures/root.v1");
        let root = ObjectId(*blake3::hash(bytes).as_bytes());
        store.0.write_object(root, bytes)?;
        let add = writer.create(&[root], root, 100, "new", Edit::Add(b"one"))?;
        let first = read(add)?;
        let ids = [root, add];
        assert!(writer.create(&ids, root, 101, "new", Edit::Delete).is_err());
        assert!(writer
            .create(&[add], add, 101, "new", Edit::Delete)
            .is_err());
        assert!(writer
            .create(&ids, add, 101, "new", Edit::Add(b""))
            .is_err());
        assert!(writer
            .create(&ids, add, 101, "missing", Edit::Replace(b""))
            .is_err());
        for to in ["../bad", "CON", "new"] {
            assert!(writer
                .create(&ids, add, 101, "new", Edit::Rename(to))
                .is_err());
        }
        let replace = writer.create(&ids, add, 99, "new", Edit::Replace(b"two"))?;
        let second = read(replace)?;
        assert_eq!(second.timestamp, first.timestamp);
        assert_eq!(
            second.files["new"].version.file_id,
            first.files["new"].version.file_id
        );
        assert_ne!(second.files["new"].manifest, first.files["new"].manifest);
        let rename = writer.create(
            &[root, add, replace],
            replace,
            102,
            "new",
            Edit::Rename("moved"),
        )?;
        let moved = read(rename)?;
        assert_eq!(moved.files["moved"].manifest, second.files["new"].manifest);
        assert_eq!(moved.restore(&store, "moved")?, b"two");
        assert!(moved.tombstones.contains("new"));
        assert_eq!(moved.changed, "new");
        let delete = writer.create(
            &[root, add, replace, rename],
            rename,
            103,
            "moved",
            Edit::Delete,
        )?;
        let last = read(delete)?;
        assert_eq!(last.parents, [rename]);
        assert_eq!(last.generation, 5);
        assert!(last.tombstones.contains("moved"));
        assert!(!last.files.contains_key("moved"));
        let fork = writer.create(&ids, add, 101, "new", Edit::Delete)?;
        assert!(writer
            .create(
                &[root, add, fork, replace],
                replace,
                104,
                "new",
                Edit::Delete
            )
            .is_err());
        assert!(writer.sign(&last, 0).is_err());
        Ok(())
    }
}
