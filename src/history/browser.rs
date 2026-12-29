//! Verify staged ciphertext and prepare local revisions against a paired checkpoint.
mod drill;
pub(crate) use drill::BackupDrill;
mod publication;
mod sync;
mod writer;
use super::*;
use crate::{
    keys::HardwareHeader, pairing_channel::browser::Invitation, webauthn::browser::VaultSession,
    MAX_OBJECT,
};
use wasm_bindgen::prelude::*;

// Allow a complete history plus one maximum-sized file and its manifest.
const MAX_BYTES: usize = 32 * 1024 * 1024 + crate::MAX_FILE + 2 * MAX_OBJECT;

#[wasm_bindgen]
#[derive(Default)]
pub struct SnapshotObjects {
    objects: BTreeMap<ObjectId, Vec<u8>>,
    bytes: usize,
    snapshots: Vec<ObjectId>,
    verified: Option<ObjectId>,
    selected: Option<ObjectId>,
}

#[wasm_bindgen]
impl SnapshotObjects {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }

    /// Select an authenticated ancestor for reads without moving the writer head.
    pub fn select_revision(&mut self, head: &str, revision: &str) -> Result<(), JsError> {
        self.verified_head(head)?;
        let id = parse_id(revision)?;
        if !self.snapshots.contains(&id) {
            return Err(invalid().into());
        }
        self.clear_files();
        self.selected = Some(id);
        Ok(())
    }

    /// Release staged manifests and chunks without invalidating verified history.
    pub fn clear_files(&mut self) {
        let snapshots: BTreeSet<_> = self.snapshots.iter().copied().collect();
        self.objects.retain(|id, _| snapshots.contains(id));
        self.bytes = self.objects.values().map(Vec::len).sum();
    }

    /// Stage ciphertext; set snapshot only for directory revisions. Adding a
    /// revision invalidates verification. File objects can be added on demand.
    pub fn add(&mut self, bytes: &[u8], snapshot: bool) -> Result<String, JsError> {
        let max = if !snapshot && bytes.starts_with(b"vault-parity-v1") {
            crate::redundancy::MAX_SHARD
        } else {
            MAX_OBJECT
        };
        if !(crate::HEADER + crate::TAG..=max).contains(&bytes.len())
            || bytes.len() > MAX_BYTES - self.bytes
            || self.objects.len() >= 2 * LIMIT
            || (snapshot && self.snapshots.len() >= LIMIT)
        {
            return Err(invalid().into());
        }
        let id = ObjectId(*blake3::hash(bytes).as_bytes());
        if self.objects.contains_key(&id) {
            return Err(invalid().into());
        }
        self.objects.insert(id, bytes.to_vec());
        self.bytes += bytes.len();
        if snapshot {
            self.verified = None;
            self.snapshots.push(id);
        }
        Ok(hex(id))
    }
}

impl ObjectStorage for &SnapshotObjects {
    fn read_object(&self, id: ObjectId) -> io::Result<Vec<u8>> {
        self.objects.get(&id).cloned().ok_or_else(invalid)
    }

    fn write_object(&self, _: ObjectId, _: &[u8]) -> io::Result<()> {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

impl SnapshotObjects {
    fn verified_head(&self, trusted_head: &str) -> io::Result<ObjectId> {
        let head = parse_id(trusted_head)?;
        if self.verified != Some(head) {
            return Err(invalid());
        }
        Ok(head)
    }
}

impl VaultSession {
    fn directory(&mut self, bytes: &[u8], id: ObjectId) -> io::Result<Directory> {
        let (state, key) = self.vault.active_key()?;
        let signer = VerifyingKey::from_bytes(&state.admin).map_err(|_| invalid())?;
        Directory::decode(bytes, key, signer, state.id, id)
    }

    fn file_entry(
        &mut self,
        objects: &SnapshotObjects,
        head: &str,
        name: &str,
    ) -> io::Result<Entry> {
        let id = objects.verified_head(head)?;
        let id = objects.selected.unwrap_or(id);
        let bytes = objects.objects.get(&id).ok_or_else(invalid)?;
        self.directory(bytes, id)?
            .files
            .remove(name)
            .ok_or_else(invalid)
    }
}

fn ids_json(ids: impl IntoIterator<Item = ObjectId>) -> Result<String, JsError> {
    Ok(serde_json::to_string(
        &ids.into_iter().map(hex).collect::<Vec<_>>(),
    )?)
}

#[wasm_bindgen]
impl VaultSession {
    pub fn vault_id(&mut self) -> Result<String, JsError> {
        let (state, _) = self.vault.active_key()?;
        Ok(format!("{:032x}", u128::from_be_bytes(state.id)))
    }

    /// Authenticate the invitation's inventory. Callers must still verify the
    /// reachable history and check downloaded objects against these IDs.
    pub fn verify_announcement(
        &mut self,
        bytes: &[u8],
        invitation: &Invitation,
    ) -> Result<String, JsError> {
        let (state, key) = self.vault.active_key()?;
        let header = invitation.header();
        if HardwareHeader::decode(&header)?.header.state != state {
            return Err(invalid().into());
        }
        let signer = VerifyingKey::from_bytes(&state.admin).map_err(|_| invalid())?;
        let id = parse_id(&invitation.announcement())?;
        let (head, inventory) = announcement::decode(bytes, id, key, &header, signer)?;
        if head != parse_id(&invitation.head())? {
            return Err(invalid().into());
        }
        ids_json(inventory)
    }

    /// Start with the independently paired head, then follow only returned IDs.
    /// Individual snapshots do not establish complete history or freshness.
    pub fn snapshot_parents(&mut self, bytes: &[u8], expected_id: &str) -> Result<String, JsError> {
        ids_json(self.directory(bytes, parse_id(expected_id)?)?.parents)
    }

    pub fn file_manifest(
        &mut self,
        objects: &SnapshotObjects,
        head: &str,
        name: &str,
    ) -> Result<String, JsError> {
        Ok(hex(self.file_entry(objects, head, name)?.manifest))
    }

    /// Authenticate the staged manifest before requesting any file chunks.
    pub fn file_chunks(
        &mut self,
        objects: &SnapshotObjects,
        head: &str,
        name: &str,
    ) -> Result<String, JsError> {
        let file = self.file_entry(objects, head, name)?;
        let (size, ids) = Store::from_storage(objects).visit_manifest(
            &file.key,
            file.version,
            file.manifest,
            |_, _| Ok(()),
        )?;
        if size != file.size {
            return Err(invalid().into());
        }
        ids_json(ids)
    }

    /// Use the paired head or the latest independently retained checkpoint.
    /// Omit generation only for an invitation that pins the head alone.
    pub fn verify_history(
        &mut self,
        objects: &mut SnapshotObjects,
        trusted_head: &str,
        generation: Option<f64>,
    ) -> Result<String, JsError> {
        objects.verified = None;
        objects.selected = None;
        let head = parse_id(trusted_head)?;
        let store = Store::from_storage(&*objects);
        let bytes = objects.objects.get(&head).ok_or_else(invalid)?;
        let latest = self.directory(bytes, head)?.generation;
        if generation.is_some_and(|g| g != latest as f64) {
            return Err(invalid().into());
        }
        let history = self
            .vault
            .verify_history(&store, &objects.snapshots, &[head], latest)?;
        let json = serde_json::to_string(&history)?;
        objects.verified = Some(head);
        Ok(json)
    }

    /// Read only from the exact verified head, rechecking the active vault.
    pub fn restore_snapshot(
        &mut self,
        objects: &SnapshotObjects,
        trusted_head: &str,
        name: &str,
    ) -> Result<Vec<u8>, JsError> {
        let head = objects.verified_head(trusted_head)?;
        let head = objects.selected.unwrap_or(head);
        Ok(self
            .vault
            .restore_snapshot(&Store::from_storage(objects), head, name)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{interoperability::Memory, keys::Admin};
    use ed25519_dalek::{Signer, SigningKey};
    use wasm_bindgen_test::wasm_bindgen_test as test;

    fn session() -> io::Result<(VaultSession, SigningKey)> {
        let (slot, secret) = Admin::provision_recovery()?;
        let admin = || slot.recover(slot.admin_id(), &secret);
        let (header, signer) = admin()?.initialize()?;
        let vault = admin()?.open(&header, header.state)?;
        Ok((VaultSession::for_test(vault), signer))
    }

    #[test]
    fn full_size_parity_is_only_staged_as_a_shard() {
        let mut objects = SnapshotObjects::new();
        let mut bytes = b"vault-parity-v1".to_vec();
        bytes.resize(crate::redundancy::MAX_SHARD, 0);
        assert!(objects.add(&bytes, true).is_err());
        assert!(objects.add(&bytes, false).is_ok());
        bytes.push(0);
        assert!(objects.add(&bytes, false).is_err());
    }

    #[test]
    fn announcement_is_bound_to_the_invitation() -> Result<(), JsError> {
        use crate::pairing_channel::{
            browser::{Join, Offer},
            MAGIC,
        };
        let (slot, secret) = Admin::provision_recovery()?;
        let admin = || slot.recover(slot.admin_id(), &secret);
        let (header, signer) = admin()?.initialize()?;
        let mut vault = admin()?.open(&header, header.state)?;
        let header = HardwareHeader {
            header,
            primary: crate::keys::Token {
                slot,
                public: vec![],
            },
            backup: None,
            recovery: None,
        }
        .encode(&signer)?;
        let head = ObjectId([2; 32]);
        let other = ObjectId([1; 32]);
        let body = announcement::encode(head, &BTreeSet::from([head, other]), &header, &signer)?;
        let (id, mut bytes) =
            crate::encrypt_chunk(&announcement::key(vault.active_key()?.1), &body)?;
        let invite = |pin: ObjectId| -> Result<Invitation, JsError> {
            let package = [
                MAGIC.as_slice(),
                blake3::hash(&header).as_bytes(),
                &pin.0,
                &id.0,
                &header,
            ]
            .concat();
            let offer = Offer::create()?;
            let join = Join::create(&offer.message(), "fixture")?;
            let message = offer.accept(&join.reply(), "fixture")?.approve(&package)?;
            join.finish().receive(&message)
        };
        let mut unlocked = VaultSession::for_test(vault);
        let invitation = invite(head)?;
        assert_eq!(
            unlocked.verify_announcement(&bytes, &invitation)?,
            serde_json::to_string(&[hex(other), hex(head)])?
        );
        assert!(unlocked
            .verify_announcement(&bytes, &invite(other)?)
            .is_err());
        assert!(session()?
            .0
            .verify_announcement(&bytes, &invitation)
            .is_err());
        bytes[0] ^= 1;
        assert!(unlocked.verify_announcement(&bytes, &invitation).is_err());
        bytes[0] ^= 1;
        unlocked.lock();
        assert!(unlocked.verify_announcement(&bytes, &invitation).is_err());
        Ok(())
    }

    #[test]
    fn paired_head_required_for_reads() -> Result<(), JsError> {
        let (mut session_a, signer) = session()?;
        assert_eq!(session_a.vault_id()?.len(), 32);
        let (state, key) = session_a.vault.active_key()?;
        let mut objects = SnapshotObjects::new();
        // Rebind the native fixture to the ephemeral test vault and its signer.
        let fixture = include_bytes!("../repository/fixtures/head.v1");
        let mut d = Directory::decode(
            fixture,
            &[6; 32],
            SigningKey::from_bytes(&[5; 32]).verifying_key(),
            [1; 16],
            ObjectId(*blake3::hash(fixture).as_bytes()),
        )?;
        d.vault = state.id;
        d.signer = state.admin;
        d.parents.clear();
        d.generation = 1;
        let file = d.files.get_mut("file").unwrap();
        file.version.vault_id = state.id;
        file.version.generation = 1;
        let store = Store::from_storage(Memory::default());
        file.manifest = store.put_file(&file.key, file.version, b"native fixture")?;
        let (_, chunks) = store.visit_file(&file.key, file.version, file.manifest, |_| Ok(()))?;
        let manifest = file.manifest;
        let seal = |d: &Directory| -> io::Result<Vec<u8>> {
            let mut body = DOMAIN.to_vec();
            serde_json::to_writer(&mut body, d)?;
            let mut signed = signer.sign(&body).to_bytes().to_vec();
            signed.extend(body);
            Ok(crate::encrypt_chunk(&snapshot_key(key), &signed)?.1)
        };
        let first = seal(&d)?;
        let root = objects.add(&first, true)?;
        d.parents.push(parse_id(&root)?);
        d.generation = 2;
        let second = seal(&d)?;
        let head = objects.add(&second, true)?;
        d.files.get_mut("file").unwrap().size += 1;
        let mut inconsistent = SnapshotObjects::new();
        inconsistent.add(&first, true)?;
        let wrong_size = inconsistent.add(&seal(&d)?, true)?;
        inconsistent.add(&store.0.read_object(manifest)?, false)?;
        session_a.verify_history(&mut inconsistent, &wrong_size, None)?;
        assert!(session_a
            .file_chunks(&inconsistent, &wrong_size, "file")
            .is_err());
        assert_eq!(session_a.snapshot_parents(&first, &root)?, "[]");
        assert_eq!(
            session_a.snapshot_parents(&second, &head)?,
            serde_json::to_string(&[&root])?
        );
        assert!(session_a.snapshot_parents(&second, &root).is_err());
        assert!(session_a.file_manifest(&objects, &head, "file").is_err());
        let mut partial = SnapshotObjects::new();
        partial.add(&second, true)?;
        assert!(session_a.verify_history(&mut partial, &head, None).is_err());
        let mut stale = SnapshotObjects::new();
        stale.add(&first, true)?;
        assert!(session_a.verify_history(&mut stale, &head, None).is_err());
        assert!(objects.add(&first, true).is_err());
        assert!(objects.add(&vec![0; MAX_OBJECT + 1], false).is_err());
        assert!(session_a.restore_snapshot(&objects, &head, "file").is_err());
        assert!(session_a.verify_history(&mut objects, &root, None).is_err());
        assert!(session_a
            .verify_history(&mut objects, &head, Some(1.0))
            .is_err());
        let history = session_a.verify_history(&mut objects, &head, None)?;
        let history: serde_json::Value = serde_json::from_str(&history)?;
        assert_eq!(history[0]["snapshot"], head);
        assert_eq!(history[0]["generation"], 2);
        assert!(session_a.restore_snapshot(&objects, &head, "file").is_err());
        assert_eq!(
            session_a.file_manifest(&objects, &head, "file")?,
            hex(manifest)
        );
        assert!(session_a.file_manifest(&objects, &root, "file").is_err());
        assert!(session_a.file_manifest(&objects, &head, "missing").is_err());
        assert!(session_a.file_chunks(&objects, &head, "file").is_err());
        objects.add(&store.0.read_object(manifest)?, false)?;
        assert_eq!(
            session_a.file_chunks(&objects, &head, "file")?,
            serde_json::to_string(&[hex(chunks[0])])?
        );
        assert!(session_a.file_chunks(&objects, &root, "file").is_err());
        objects.add(&store.0.read_object(chunks[0])?, false)?;
        assert_eq!(
            session_a.restore_snapshot(&objects, &head, "file")?,
            b"native fixture"
        );
        assert!(session_a.restore_snapshot(&objects, &root, "file").is_err());
        assert!(objects.select_revision(&root, &head).is_err());
        assert!(objects.select_revision(&head, &hex(manifest)).is_err());
        objects.select_revision(&head, &root)?;
        assert_eq!(objects.verified_head(&head)?, parse_id(&head)?);
        objects.select_revision(&head, &head)?;
        objects.clear_files();
        assert_eq!(objects.bytes, first.len() + second.len());
        assert_eq!(objects.objects.len(), 2);
        assert!(session_a.file_chunks(&objects, &head, "file").is_err());
        objects.add(&store.0.read_object(manifest)?, false)?;
        objects.add(&store.0.read_object(chunks[0])?, false)?;
        assert_eq!(
            session_a.restore_snapshot(&objects, &head, "file")?,
            b"native fixture"
        );
        let (mut other, _) = session()?;
        assert!(other.snapshot_parents(&second, &head).is_err());
        assert!(other.file_manifest(&objects, &head, "file").is_err());
        assert!(other.file_chunks(&objects, &head, "file").is_err());
        assert!(other.restore_snapshot(&objects, &head, "file").is_err());
        assert!(other.verify_history(&mut objects, &head, None).is_err());
        assert!(session_a.restore_snapshot(&objects, &head, "file").is_err());
        session_a.verify_history(&mut objects, &head, Some(2.0))?;
        session_a.lock();
        assert!(session_a.vault_id().is_err());
        assert!(session_a.snapshot_parents(&second, &head).is_err());
        assert!(session_a.file_manifest(&objects, &head, "file").is_err());
        assert!(session_a.file_chunks(&objects, &head, "file").is_err());
        assert!(session_a.restore_snapshot(&objects, &head, "file").is_err());
        assert!(session_a.verify_history(&mut objects, &head, None).is_err());
        Ok(())
    }
}
