use super::*;
use crate::manifest::{drill_probe, DRILL_CONTENT};
use web_time::{Duration, Instant};

#[wasm_bindgen]
pub struct BackupDrill {
    header: [u8; 32],
    checked: Instant,
}

impl BackupDrill {
    pub(crate) fn authorize(self, header: &[u8]) -> io::Result<()> {
        if self.checked.elapsed() >= Duration::from_secs(300)
            || self.header != *blake3::hash(header).as_bytes()
        {
            return Err(invalid());
        }
        Ok(())
    }
}

#[wasm_bindgen]
impl SnapshotObjects {
    pub fn backup_object(&self, id: &str) -> Result<Vec<u8>, JsError> {
        Ok(self.read_object(parse_id(id)?)?)
    }
}

#[wasm_bindgen]
impl VaultSession {
    pub fn verify_backup_copy(
        &mut self,
        header: &[u8],
        marker: &[u8],
        objects: &SnapshotObjects,
        layouts: Vec<String>,
    ) -> Result<BackupDrill, JsError> {
        if !self.backup || marker.len() != 32 {
            return Err(invalid().into());
        }
        self.scrub_backup(header, marker, objects, layouts)?;
        Ok(BackupDrill {
            header: self.header_hash(),
            checked: Instant::now(),
        })
    }

    // Offline history has no trusted head. Never promote it to a paired checkpoint.
    pub fn backup_history(
        &mut self,
        header: &[u8],
        marker: &[u8],
        objects: &SnapshotObjects,
        layouts: Vec<String>,
    ) -> Result<String, JsError> {
        let history = self.scrub_backup(header, marker, objects, layouts)?;
        Ok(serde_json::to_string(&history)?)
    }

    // Only mutate a disposable staging store. Never give repaired history a trusted head.
    pub fn repair_backup(
        &mut self,
        objects: &mut SnapshotObjects,
        layouts: Vec<String>,
        missing_snapshots: Vec<String>,
    ) -> Result<String, JsError> {
        if objects.verified.is_some()
            || layouts.is_empty()
            || layouts.len() > LIMIT
            || missing_snapshots.len() > LIMIT - objects.snapshots.len()
        {
            return Err(invalid().into());
        }
        let (_, key) = self.vault.active_key()?;
        let mut missing = missing_snapshots
            .iter()
            .map(|s| parse_id(s))
            .collect::<io::Result<BTreeSet<_>>>()?;
        let mut repaired = Vec::new();
        for layout in layouts {
            let id = parse_id(&layout)?;
            let store = Store::from_storage(&*objects);
            if crate::redundancy::verify_layout(&store, key, id).is_ok() {
                continue;
            }
            for (expected, bytes) in crate::redundancy::reconstruct(&store, key, id)? {
                if objects.add(&bytes, missing.remove(&expected))? != hex(expected) {
                    return Err(invalid().into());
                }
                repaired.push(expected);
            }
        }
        if !missing.is_empty() || repaired.is_empty() {
            return Err(invalid().into());
        }
        ids_json(repaired)
    }

    pub fn restore_backup_file(
        &mut self,
        objects: &SnapshotObjects,
        revision: &str,
        name: &str,
    ) -> Result<Vec<u8>, JsError> {
        let id = parse_id(revision)?;
        if !objects.snapshots.contains(&id) {
            return Err(invalid().into());
        }
        Ok(self
            .vault
            .restore_snapshot(&Store::from_storage(objects), id, name)?)
    }
}

impl VaultSession {
    fn scrub_backup(
        &mut self,
        header: &[u8],
        marker: &[u8],
        objects: &SnapshotObjects,
        layouts: Vec<String>,
    ) -> io::Result<Vec<Revision>> {
        if self.header_hash() != *blake3::hash(header).as_bytes()
            || objects.snapshots.is_empty()
            || layouts.len() > LIMIT
        {
            return Err(invalid());
        }
        let store = Store::from_storage(objects);
        let (state, key) = self.vault.active_key()?;
        if !marker.is_empty() || HardwareHeader::decode(header).is_ok() {
            let (secret, version) = drill_probe(state.id, key);
            let probe = ObjectId(marker.try_into().map_err(|_| invalid())?);
            if store.restore_file(&secret, version, probe)? != DRILL_CONTENT {
                return Err(invalid());
            }
        }
        for layout in layouts {
            crate::redundancy::verify_layout(&store, key, parse_id(&layout)?)?;
        }
        let signer = VerifyingKey::from_bytes(&state.admin).map_err(|_| invalid())?;
        let (history, _) = scan(
            &store,
            key,
            signer,
            state.id,
            objects.snapshots.iter().copied().map(Ok),
            &[],
        )?;
        for revision in &history {
            let id = parse_id(&revision.snapshot)?;
            let directory = Directory::read(&store, key, signer, state.id, id)?;
            for entry in directory.files.values() {
                let (size, _) =
                    store.visit_file(&entry.key, entry.version, entry.manifest, |_| Ok(()))?;
                if size != entry.size {
                    return Err(invalid());
                }
            }
        }
        Ok(history)
    }
}
