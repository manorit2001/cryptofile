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
impl VaultSession {
    pub fn verify_backup_copy(
        &mut self,
        header: &[u8],
        marker: &[u8],
        objects: &SnapshotObjects,
    ) -> Result<BackupDrill, JsError> {
        if !self.backup
            || self.header_hash() != *blake3::hash(header).as_bytes()
            || objects.snapshots.is_empty()
        {
            return Err(invalid().into());
        }
        let store = Store::from_storage(objects);
        let (state, key) = self.vault.active_key()?;
        let (secret, version) = drill_probe(state.id, key);
        let probe = ObjectId(marker.try_into().map_err(|_| invalid())?);
        if store.restore_file(&secret, version, probe)? != DRILL_CONTENT {
            return Err(invalid().into());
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
        for revision in history {
            let id = parse_id(&revision.snapshot)?;
            let directory = Directory::read(&store, key, signer, state.id, id)?;
            for entry in directory.files.values() {
                let (size, _) =
                    store.visit_file(&entry.key, entry.version, entry.manifest, |_| Ok(()))?;
                if size != entry.size {
                    return Err(invalid().into());
                }
            }
        }
        Ok(BackupDrill {
            header: self.header_hash(),
            checked: Instant::now(),
        })
    }
}
