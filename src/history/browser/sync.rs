use super::*;

#[wasm_bindgen]
impl VaultSession {
    pub fn sync_prefix(&self) -> String {
        format!("cf-head-v1-{}-", self.header_id())
    }

    /// Authenticate a listing candidate without treating it as a checkpoint.
    pub fn inspect_announcement(
        &mut self,
        bytes: &[u8],
        id: &str,
        header: &[u8],
    ) -> Result<String, JsError> {
        if *blake3::hash(header).as_bytes() != self.header_hash() {
            return Err(invalid().into());
        }
        let (state, key) = self.vault.active_key()?;
        let signer = VerifyingKey::from_bytes(&state.admin).map_err(|_| invalid())?;
        let (head, inventory) = announcement::decode(bytes, parse_id(id)?, key, header, signer)?;
        Ok(serde_json::json!({
            "head": hex(head),
            "inventory": inventory.into_iter().map(hex).collect::<Vec<_>>(),
        })
        .to_string())
    }

    /// Compare the complete union without authorizing edits on either branch.
    pub fn sync_path(
        &mut self,
        objects: &SnapshotObjects,
        local: &str,
        remote: &str,
    ) -> Result<String, JsError> {
        let local = parse_id(local)?;
        let remote = parse_id(remote)?;
        let (state, key) = self.vault.active_key()?;
        let signer = VerifyingKey::from_bytes(&state.admin).map_err(|_| invalid())?;
        let (history, _) = scan(
            &Store::from_storage(objects),
            key,
            signer,
            state.id,
            objects.snapshots.iter().copied().map(Ok),
            &[local, remote],
        )?;
        // Both checkpoints are present. In a complete DAG a sole tip descends
        // from every revision, including the other checkpoint.
        let mut tips = BTreeSet::new();
        for revision in history.iter().filter(|r| r.head) {
            let id = parse_id(&revision.snapshot)?;
            if id != local && id != remote {
                return Err(invalid().into());
            }
            tips.insert(id);
        }
        Ok(match (tips.contains(&local), tips.contains(&remote)) {
            (true, true) if local == remote => "equal",
            (true, true) => "conflict",
            (true, false) => "ahead",
            (false, true) => "behind",
            (false, false) => return Err(invalid().into()),
        }
        .into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Admin;
    use ed25519_dalek::Signer;
    use wasm_bindgen_test::wasm_bindgen_test as test;

    #[test]
    fn reject_valid_announcement_for_another_header() -> Result<(), JsError> {
        let (slot, secret) = Admin::provision_recovery()?;
        let admin = || slot.recover(slot.admin_id(), &secret);
        let (header, signer) = admin()?.initialize()?;
        let mut vault = admin()?.open(&header, header.state)?;
        let head = ObjectId([1; 32]);
        let other = b"other header";
        let body = announcement::encode(head, &BTreeSet::from([head]), other, &signer)?;
        let (id, bytes) = crate::encrypt_chunk(&announcement::key(vault.active_key()?.1), &body)?;
        let mut session = VaultSession::for_test(vault);
        assert_eq!(
            session.sync_prefix(),
            format!("cf-head-v1-{}-", "00".repeat(32))
        );
        assert!(session
            .inspect_announcement(&bytes, &hex(id), other)
            .is_err());
        Ok(())
    }

    #[test]
    fn compare_only_complete_signed_branches() -> Result<(), JsError> {
        let (slot, secret) = Admin::provision_recovery()?;
        let admin = || slot.recover(slot.admin_id(), &secret);
        let (header, signer) = admin()?.initialize()?;
        let mut vault = admin()?.open(&header, header.state)?;
        let (state, key) = vault.active_key()?;
        let seal = |parents, generation| -> io::Result<Vec<u8>> {
            let directory = Directory {
                vault: state.id,
                signer: state.admin,
                generation,
                timestamp: 0,
                changed: String::new(),
                parents,
                files: BTreeMap::new(),
                tombstones: BTreeSet::new(),
            };
            let mut body = DOMAIN.to_vec();
            serde_json::to_writer(&mut body, &directory)?;
            let mut signed = signer.sign(&body).to_bytes().to_vec();
            signed.extend(body);
            Ok(crate::encrypt_chunk(&snapshot_key(key), &signed)?.1)
        };
        let mut objects = SnapshotObjects::new();
        let root = objects.add(&seal(vec![], 1)?, true)?;
        let child = seal(vec![parse_id(&root)?], 2)?;
        let branch = seal(vec![parse_id(&root)?], 2)?;
        let next = seal(vec![ObjectId(*blake3::hash(&child).as_bytes())], 3)?;
        let mut session = VaultSession::for_test(vault);
        assert_eq!(session.sync_path(&objects, &root, &root)?, "equal");
        let a = objects.add(&child, true)?;
        assert_eq!(session.sync_path(&objects, &root, &a)?, "behind");
        assert_eq!(session.sync_path(&objects, &a, &root)?, "ahead");
        assert!(objects.verified_head(&a).is_err());
        let b = objects.add(&branch, true)?;
        let c = objects.add(&next, true)?;
        assert_eq!(session.sync_path(&objects, &c, &b)?, "conflict");
        assert!(session.sync_path(&objects, &c, &a).is_err());
        objects.snapshots.remove(0);
        assert!(session.sync_path(&objects, &c, &b).is_err());
        Ok(())
    }
}
