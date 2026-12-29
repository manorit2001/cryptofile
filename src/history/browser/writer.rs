use super::*;
use crate::history::edit::{Edit, Writer};
use std::cell::RefCell;

// Keep the verified input immutable. A failed edit drops the entire output batch.
struct Stage<'a> {
    base: &'a SnapshotObjects,
    pending: RefCell<BTreeMap<ObjectId, Vec<u8>>>,
}

impl ObjectStorage for Stage<'_> {
    fn read_object(&self, id: ObjectId) -> io::Result<Vec<u8>> {
        match self.pending.borrow().get(&id) {
            Some(bytes) => Ok(bytes.clone()),
            None => self.base.read_object(id),
        }
    }

    fn write_object(&self, id: ObjectId, bytes: &[u8]) -> io::Result<()> {
        let mut pending = self.pending.borrow_mut();
        if pending.len() >= 18
            || bytes.len() > MAX_OBJECT
            || self.base.objects.contains_key(&id)
            || pending.contains_key(&id)
            || blake3::hash(bytes).as_bytes() != &id.0
        {
            return Err(invalid());
        }
        pending.insert(id, bytes.to_vec());
        Ok(())
    }
}

#[wasm_bindgen]
pub struct LocalRevision {
    head: ObjectId,
    pending: BTreeMap<ObjectId, Vec<u8>>,
}

#[wasm_bindgen]
impl LocalRevision {
    pub fn head(&self) -> String {
        hex(self.head)
    }
    pub fn ids(&self) -> Result<String, JsError> {
        ids_json(self.pending.keys().copied())
    }
    pub fn take(&mut self, id: &str) -> Result<Vec<u8>, JsError> {
        Ok(self.pending.remove(&parse_id(id)?).ok_or_else(invalid)?)
    }
}

#[wasm_bindgen]
impl VaultSession {
    pub fn header_id(&self) -> String {
        hex(ObjectId(self.header_hash()))
    }

    pub fn edit(
        &mut self,
        base: &SnapshotObjects,
        head: &str,
        kind: &str,
        name: &str,
        target: &str,
        bytes: Vec<u8>,
    ) -> Result<LocalRevision, JsError> {
        let bytes = Zeroizing::new(bytes);
        let head = base.verified_head(head)?;
        let edit = match kind {
            "add" if target.is_empty() => Edit::Add(&bytes),
            "replace" if target.is_empty() => Edit::Replace(&bytes),
            "rename" if bytes.is_empty() => Edit::Rename(target),
            "delete" if bytes.is_empty() && target.is_empty() => Edit::Delete,
            _ => return Err(invalid().into()),
        };
        let (state, key) = self.vault.active_key()?;
        let key = Zeroizing::new(*key);
        let store = Store::from_storage(Stage {
            base,
            pending: RefCell::default(),
        });
        let writer = Writer {
            store: &store,
            key: &key,
            vault: state.id,
            signing: self.writer()?,
        };
        let now = web_time::SystemTime::now()
            .duration_since(web_time::UNIX_EPOCH)?
            .as_secs();
        let head = writer.create(&base.snapshots, head, now, name, edit)?;
        Ok(LocalRevision {
            head,
            pending: store.0.pending.into_inner(),
        })
    }
}
