//! Build a Drive announcement from verified snapshots and authenticated manifests.
use super::*;

#[wasm_bindgen]
pub fn object_id(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

#[wasm_bindgen]
pub struct DriveInventory {
    session: std::rc::Rc<()>,
    header_hash: [u8; 32],
    head: ObjectId,
    pending: BTreeMap<ObjectId, Entry>,
    objects: BTreeSet<ObjectId>,
}

impl DriveInventory {
    fn check(&self, session: &mut VaultSession) -> io::Result<()> {
        if !std::rc::Rc::ptr_eq(&self.session, &session.identity)
            || self.header_hash != session.header_hash()
        {
            return Err(invalid());
        }
        session.vault.active_key()?;
        Ok(())
    }

    fn complete(&self) -> io::Result<()> {
        if !self.pending.is_empty() {
            return Err(invalid());
        }
        Ok(())
    }

    fn include(&mut self, id: ObjectId) -> io::Result<()> {
        // The signed announcement must fit in one chunk, including its framing.
        if self.objects.len() >= (crate::MAX_CHUNK - (8 + 32 + 4 + 64)) / 32
            && !self.objects.contains(&id)
        {
            return Err(invalid());
        }
        self.objects.insert(id);
        Ok(())
    }
}

#[wasm_bindgen]
impl VaultSession {
    pub fn new_inventory(
        &mut self,
        objects: &SnapshotObjects,
        head: &str,
    ) -> Result<DriveInventory, JsError> {
        let mut inventory = DriveInventory {
            session: self.identity.clone(),
            header_hash: self.header_hash(),
            head: objects.verified_head(head)?,
            pending: BTreeMap::new(),
            objects: objects.snapshots.iter().copied().collect(),
        };
        for &id in &objects.snapshots {
            let directory = self.directory(objects.objects.get(&id).ok_or_else(invalid)?, id)?;
            for entry in directory.files.into_values() {
                inventory.include(entry.manifest)?;
                if let Some(old) = inventory.pending.insert(entry.manifest, entry) {
                    let new = &inventory.pending[&old.manifest];
                    if old.version != new.version || old.size != new.size || old.key != new.key {
                        return Err(invalid().into());
                    }
                }
            }
        }
        Ok(inventory)
    }
}

#[wasm_bindgen]
impl DriveInventory {
    pub fn manifests(&self) -> Result<String, JsError> {
        ids_json(self.pending.keys().copied())
    }

    pub fn add_manifest(
        &mut self,
        session: &mut VaultSession,
        id: &str,
        bytes: &[u8],
    ) -> Result<(), JsError> {
        self.check(session)?;
        let id = parse_id(id)?;
        let file = self.pending.get(&id).ok_or_else(invalid)?;
        let mut staged = SnapshotObjects::new();
        staged.add(bytes, false)?;
        let (size, chunks) =
            Store::from_storage(&staged)
                .visit_manifest(&file.key, file.version, id, |_, _| Ok(()))?;
        if size != file.size {
            return Err(invalid().into());
        }
        for chunk in chunks {
            self.include(chunk)?;
        }
        self.pending.remove(&id);
        Ok(())
    }

    pub fn ids(&self) -> Result<String, JsError> {
        self.complete()?;
        ids_json(self.objects.iter().copied())
    }

    pub fn seal(&self, session: &mut VaultSession, header: &[u8]) -> Result<Vec<u8>, JsError> {
        self.complete()?;
        self.check(session)?;
        if blake3::hash(header).as_bytes() != &self.header_hash {
            return Err(invalid().into());
        }
        let body = Zeroizing::new(announcement::encode(
            self.head,
            &self.objects,
            header,
            session.writer()?,
        )?);
        let key = announcement::key(session.vault.active_key()?.1);
        Ok(crate::encrypt_chunk(&key, &body)?.1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        history::edit::{Edit, Writer},
        interoperability::Memory,
        keys::Admin,
    };
    use wasm_bindgen_test::wasm_bindgen_test as test;

    #[test]
    fn include_deleted_files_and_require_every_manifest() -> Result<(), JsError> {
        let (slot, secret) = Admin::provision_recovery()?;
        let admin = || slot.recover(slot.admin_id(), &secret);
        let (header, signer) = admin()?.initialize()?;
        let open = || {
            Ok::<_, io::Error>(VaultSession::for_test(
                admin()?.open(&header, header.state)?,
            ))
        };
        let mut session = open()?;
        let store = Store::from_storage(Memory::default());
        let (state, key) = session.vault.active_key()?;
        let writer = Writer {
            store: &store,
            key,
            vault: state.id,
            signing: &signer,
        };
        let mut d = writer.prepare(&[], None, 1, "file")?;
        writer.put(&mut d, "file", &b"first"[..], 5)?;
        let root = writer.sign(&d, MAX_BYTES)?;
        let next = writer.create(&[root], root, 2, "file", Edit::Replace(b"second"))?;
        let head = writer.create(&[root, next], next, 3, "file", Edit::Delete)?;
        let mut staged = SnapshotObjects::new();
        let mut expected = BTreeSet::from([root, next, head]);
        for id in [root, next, head] {
            staged.add(&store.0.read_object(id)?, true)?;
        }
        for id in [root, next] {
            let d = Directory::read(&store, key, signer.verifying_key(), state.id, id)?;
            let file = &d.files["file"];
            expected.insert(file.manifest);
            expected.extend(
                store
                    .visit_file(&file.key, file.version, file.manifest, |_| Ok(()))?
                    .1,
            );
        }
        let head = hex(head);
        assert!(session.new_inventory(&staged, &head).is_err());
        session.verify_history(&mut staged, &head, None)?;
        assert!(session.new_inventory(&staged, &hex(root)).is_err());
        staged.add(&[42; 100], false)?;
        let mut inventory = session.new_inventory(&staged, &head)?;
        let manifests: Vec<String> = serde_json::from_str(&inventory.manifests()?)?;
        assert_eq!(manifests.len(), 2);
        for id in manifests {
            let bytes = store.0.read_object(parse_id(&id)?)?;
            assert_eq!(object_id(&bytes), id);
            assert!(inventory.add_manifest(&mut open()?, &id, &bytes).is_err());
            assert!(inventory
                .add_manifest(&mut session, &id, &[42; 100])
                .is_err());
            assert!(inventory.ids().is_err());
            inventory.add_manifest(&mut session, &id, &bytes)?;
            assert!(inventory.add_manifest(&mut session, &id, &bytes).is_err());
        }
        assert_eq!(inventory.ids()?, ids_json(expected)?);
        assert!(inventory.seal(&mut session, b"wrong header").is_err());
        session.lock();
        assert!(inventory.check(&mut session).is_err());
        session = open()?;
        assert!(inventory.check(&mut session).is_err());
        Ok(())
    }
}
