//! Enrollment messages contain public data only; device secrets stay in platform custody.
use super::*;
use crate::keys::{Device, Grant, Request};

fn trusted_header(root: &Path, header_hash: [u8; 32]) -> io::Result<Header> {
    let (kind, bytes) = read_header(root)?;
    if *blake3::hash(&bytes).as_bytes() != header_hash {
        return Err(invalid());
    }
    if kind == HARDWARE {
        Ok(HardwareHeader::decode(&bytes)?.header)
    } else {
        let (_, header): (Slot, Header) = serde_json::from_slice(&bytes)?;
        Ok(header)
    }
}

impl Repository {
    pub(crate) fn peer_header(&self) -> String {
        blake3::hash(&self.header).to_hex().to_string()
    }
    /// The hash must come from an independently trusted checkpoint, not the repository.
    pub fn peer_request(
        root: &Path,
        header_hash: [u8; 32],
        device: &Device,
    ) -> io::Result<Request> {
        device.request(trusted_header(root, header_hash)?.state)
    }

    fn approval_header(&self) -> io::Result<Header> {
        self.require_writer()?;
        if self.checkpoint.is_none() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.history(&[])?;
        let (kind, bytes) = read_header(&self.store.0)?;
        if kind != self.header_name || bytes != self.header {
            return Err(invalid());
        }
        trusted_header(&self.store.0, *blake3::hash(&self.header).as_bytes())
    }

    /// Legacy approval explicitly reauthenticates with the recovery secret.
    pub fn approve_peer_legacy(
        &self,
        secret: &[u8; 32],
        request: Request,
        confirmed: [u8; 32],
    ) -> io::Result<Grant> {
        let header = self.approval_header()?;
        if self.header_name != LEGACY {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let (slot, _): (Slot, Header) = serde_json::from_slice(&self.header)?;
        slot.recover(header.state.admin, &Zeroizing::new(*secret))?
            .approve(&header, header.state, request, confirmed)
    }

    /// Approval requires a fresh assertion even when an owner session is unlocked.
    pub fn approve_peer_hardware(
        &self,
        rp: &str,
        adapter: &mut dyn Authenticator,
        backup: bool,
        request: Request,
        confirmed: [u8; 32],
    ) -> io::Result<Grant> {
        let header = self.approval_header()?;
        if self.header_name != HARDWARE {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let h = HardwareHeader::decode(&self.header)?;
        let token = if backup { h.backup } else { h.primary };
        adapter.select(&token.public)?;
        let admin = token.slot.unlock_prf(header.state.admin, rp, adapter)?;
        // Recheck the checkpoint after waiting for the user and hardware.
        self.approval_header()?;
        admin.approve(&header, header.state, request, confirmed)
    }

    /// Open only a snapshot whose ID was independently pinned by the caller.
    pub fn peer_list(
        root: &Path,
        header_hash: [u8; 32],
        snapshot: ObjectId,
        device: &Device,
        request: Request,
        grant: &Grant,
    ) -> io::Result<Vec<FileInfo>> {
        let (_, directory) =
            Self::peer_directory(root, header_hash, snapshot, device, request, grant)?;
        Ok(directory
            .files
            .into_iter()
            .map(|(name, e)| FileInfo { name, size: e.size })
            .collect())
    }

    pub(crate) fn peer_directory(
        root: &Path,
        header_hash: [u8; 32],
        snapshot: ObjectId,
        device: &Device,
        request: Request,
        grant: &Grant,
    ) -> io::Result<(Store, Directory)> {
        let header = trusted_header(root, header_hash)?;
        let mut vault = device.unlock(header.state, request, grant)?;
        let store = Store::open(root)?;
        let (state, key) = vault.active_key()?;
        let signer =
            ed25519_dalek::VerifyingKey::from_bytes(&state.admin).map_err(|_| invalid())?;
        let directory = Directory::read(&store, key, signer, state.id, snapshot)?;
        Ok((store, directory))
    }
    /// Restore only from the caller's independently pinned snapshot.
    pub fn peer_restore(
        root: &Path,
        header_hash: [u8; 32],
        snapshot: ObjectId,
        name: &str,
        device: &Device,
        request: Request,
        grant: &Grant,
    ) -> io::Result<Vec<u8>> {
        let (store, directory) =
            Self::peer_directory(root, header_hash, snapshot, device, request, grant)?;
        directory.restore(&store, name)
    }
}
