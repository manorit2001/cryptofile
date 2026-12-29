//! Experimental key envelopes and offline pairing. See docs/keys.md for trust boundaries.
use crate::{FileVersion, ObjectId, Store};
use chacha20poly1305::{
    aead::{Aead, Payload},
    KeyInit, XChaCha20Poly1305,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
#[cfg(not(target_arch = "wasm32"))]
use std::time::Instant;
use std::{io, time::Duration};
#[cfg(target_arch = "wasm32")]
use web_time::Instant;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

pub(crate) const HEADER_LIMIT: usize = 24576;
type Key = [u8; 32];
pub type Secret = Zeroizing<Key>;
const IDLE: Duration = Duration::from_secs(300);
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "key verification failed")
}
pub(crate) fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::getrandom(&mut bytes).map_err(|_| io::Error::other("entropy unavailable"))?;
    Ok(bytes)
}
fn encode(value: impl Serialize) -> io::Result<Vec<u8>> {
    Ok(serde_json::to_vec(&value)?)
}
fn derive(label: &'static str, key: &Key) -> Secret {
    Zeroizing::new(blake3::derive_key(label, key))
}

#[derive(Serialize, Deserialize)]
struct Wrap {
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
}
impl Wrap {
    fn seal(
        label: &'static str,
        key: &Key,
        context: impl Serialize,
        secret: &Key,
    ) -> io::Result<Self> {
        let nonce = random()?;
        let cipher = XChaCha20Poly1305::new((&*derive(label, key)).into());
        let ciphertext = cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: secret,
                    aad: &encode(context)?,
                },
            )
            .map_err(|_| invalid())?;
        Ok(Self { nonce, ciphertext })
    }
    fn open(&self, label: &'static str, key: &Key, context: impl Serialize) -> io::Result<Secret> {
        if self.ciphertext.len() != 48 {
            return Err(invalid());
        }
        let cipher = XChaCha20Poly1305::new((&*derive(label, key)).into());
        let plain = Zeroizing::new(
            cipher
                .decrypt(
                    (&self.nonce).into(),
                    Payload {
                        msg: &self.ciphertext,
                        aad: &encode(context)?,
                    },
                )
                .map_err(|_| invalid())?,
        );
        Ok(Zeroizing::new(
            plain.as_slice().try_into().map_err(|_| invalid())?,
        ))
    }
}
const RECOVERY: &str = "cryptofile recovery v1";
const PRF: &str = "cryptofile webauthn prf v1";
const VAULT: &str = "cryptofile vault v1";
const FILE: &str = "cryptofile file key v1";
const GRANT: &str = "cryptofile grant v1";

/// Permanent application scope for direct CTAP2, never a WebAuthn origin.
pub const CTAP2_RP_ID: &str = "com.manorit.cryptofile";

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrfMode {
    #[default]
    WebAuthn,
    Ctap2HmacSecret,
    Passkey,
}
impl PrfMode {
    fn legacy(&self) -> bool {
        *self == Self::WebAuthn
    }
    pub(crate) fn validate(self, rp: &str) -> io::Result<()> {
        if rp.is_empty() || (self == Self::Ctap2HmacSecret && rp != CTAP2_RP_ID) {
            return Err(invalid());
        }
        Ok(())
    }
}

/// A trusted adapter must verify the assertion, origin, challenge, credential, UP and UV.
/// Return Unsupported when no WebAuthn PRF result is available.
pub trait VerifiedPrf {
    fn mode(&self) -> PrfMode {
        PrfMode::WebAuthn
    }
    fn evaluate(
        &mut self,
        rp: &str,
        credential: &[u8],
        salt: &Key,
        challenge: &Key,
    ) -> io::Result<Secret>;
}
#[derive(Serialize, Deserialize)]
struct Credential {
    #[serde(default, skip_serializing_if = "PrfMode::legacy")]
    mode: PrfMode,
    rp: String,
    id: Vec<u8>,
    salt: Key,
}
impl Credential {
    fn validate(&self, rp: &str, mode: PrfMode) -> io::Result<()> {
        self.mode.validate(rp)?;
        if self.mode != mode || rp != self.rp || self.id.is_empty() || self.id.len() > 1023 {
            return Err(invalid());
        }
        Ok(())
    }
    fn evaluate(&self, rp: &str, adapter: &mut (impl VerifiedPrf + ?Sized)) -> io::Result<Secret> {
        self.validate(rp, adapter.mode())?;
        adapter.evaluate(rp, &self.id, &self.salt, &random()?)
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Token {
    pub(crate) slot: Slot,
    pub(crate) public: Vec<u8>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HardwareHeader {
    pub(crate) header: Header,
    pub(crate) primary: Token,
    pub(crate) backup: Option<Token>,
    pub(crate) recovery: Option<Slot>,
}
pub(crate) fn drill_payload(header: &[u8]) -> Vec<u8> {
    [
        &b"cryptofile verified backup v2\0"[..],
        blake3::hash(header).as_bytes(),
    ]
    .concat()
}

pub(crate) fn verify_drill(admin: &Key, header: &[u8], receipt: &[u8]) -> io::Result<()> {
    let signature = Signature::from_slice(receipt).map_err(|_| invalid())?;
    VerifyingKey::from_bytes(admin)
        .and_then(|key| key.verify_strict(&drill_payload(header), &signature))
        .map_err(|_| invalid())
}

impl HardwareHeader {
    pub(crate) const DRIVE_LIMIT: usize = 64;

    pub(crate) fn select_drive(
        vault: &[u8; 16],
        mut candidates: Vec<(Self, Vec<u8>)>,
    ) -> io::Result<Vec<u8>> {
        for (h, _) in &candidates {
            if h.header.state.id != *vault {
                return Err(invalid());
            }
            h.prf_mode()?;
        }
        candidates.sort_unstable_by_key(|(h, _)| {
            (
                h.header.state.epoch,
                h.backup.is_some(),
                h.recovery.is_some(),
            )
        });
        let (mut newer, bytes) = candidates.pop().ok_or(io::ErrorKind::NotFound)?;
        for (older, _) in candidates.into_iter().rev() {
            if older.header.state.admin != newer.header.state.admin {
                return Err(invalid());
            }
            if older.header.state.epoch != newer.header.state.epoch {
                continue;
            }
            // Enrollment may append slots without advancing the epoch.
            let added = (older.backup.is_none() && newer.backup.is_some())
                || (older.recovery.is_none() && newer.recovery.is_some());
            if !added
                || serde_json::to_vec(&older.header)? != serde_json::to_vec(&newer.header)?
                || serde_json::to_vec(&older.primary)? != serde_json::to_vec(&newer.primary)?
                || (older.backup.is_some()
                    && serde_json::to_vec(&older.backup)? != serde_json::to_vec(&newer.backup)?)
                || (older.recovery.is_some()
                    && serde_json::to_vec(&older.recovery)? != serde_json::to_vec(&newer.recovery)?)
            {
                return Err(invalid());
            }
            newer = older;
        }
        Ok(bytes)
    }

    pub(crate) fn prf_mode(&self) -> io::Result<PrfMode> {
        let mode = self.primary.slot.prf_mode()?;
        if let Some(backup) = &self.backup {
            if mode != backup.slot.prf_mode()? {
                return Err(invalid());
            }
        }
        Ok(mode)
    }
    pub(crate) fn token(&self, backup: bool) -> io::Result<&Token> {
        if backup {
            self.backup.as_ref().ok_or_else(invalid)
        } else {
            Ok(&self.primary)
        }
    }
    #[cfg(any(not(target_arch = "wasm32"), test))]
    pub(crate) fn encode(&self, signer: &SigningKey) -> io::Result<Vec<u8>> {
        let body = serde_json::to_vec(self)?;
        let sig = signer.sign(&[&b"cryptofile hardware header v2\0"[..], &body].concat());
        let bytes = [&sig.to_bytes()[..], &body].concat();
        if bytes.len() > HEADER_LIMIT {
            return Err(invalid());
        }
        Ok(bytes)
    }
    pub(crate) fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() > HEADER_LIMIT {
            return Err(invalid());
        }
        let (sig, body) = bytes.split_at_checked(64).ok_or_else(invalid)?;
        let h: Self = serde_json::from_slice(body)?;
        let public = ed25519_dalek::VerifyingKey::from_bytes(&h.header.state.admin)
            .map_err(|_| invalid())?;
        public
            .verify_strict(
                &[b"cryptofile hardware header v2\0", body].concat(),
                &Signature::from_slice(sig).map_err(|_| invalid())?,
            )
            .map_err(|_| invalid())?;
        Ok(h)
    }
}

#[derive(Serialize, Deserialize)]
pub struct Slot {
    admin: Key,
    credential: Option<Credential>,
    wrapped: Wrap,
}
fn signing(master: &Key) -> SigningKey {
    SigningKey::from_bytes(&derive("cryptofile admin signing v1", master))
}
impl Slot {
    #[cfg(target_arch = "wasm32")]
    pub(crate) fn passkey(&self, rp: &str) -> io::Result<(&[u8], &Key)> {
        let credential = self.credential.as_ref().ok_or_else(invalid)?;
        credential.validate(rp, PrfMode::Passkey)?;
        Ok((&credential.id, &credential.salt))
    }
    #[cfg(target_arch = "wasm32")]
    pub(crate) fn open_passkey(
        &self,
        header: &Header,
        prf: Secret,
        writer: bool,
    ) -> io::Result<Vault> {
        let admin = self.unlock(header.state.admin, PRF, &prf)?;
        let mut vault = Vault::new(header.state, admin.vault_key(header, header.state)?);
        if writer {
            vault.writer = Some(signing(&admin.master));
        }
        Ok(vault)
    }

    pub(crate) fn prf_mode(&self) -> io::Result<PrfMode> {
        self.credential.as_ref().map(|c| c.mode).ok_or_else(invalid)
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn credential_id(&self) -> io::Result<&[u8]> {
        self.credential
            .as_ref()
            .map(|c| c.id.as_slice())
            .ok_or_else(invalid)
    }
    pub fn admin_id(&self) -> Key {
        self.admin
    }
    fn create(master: &Key, credential: Option<Credential>, key: &Key) -> io::Result<Self> {
        let admin = signing(master).verifying_key().to_bytes();
        let label = if credential.is_some() { PRF } else { RECOVERY };
        let wrapped = Wrap::seal(label, key, (admin, &credential), master)?;
        Ok(Self {
            admin,
            credential,
            wrapped,
        })
    }
    fn unlock(&self, expected: Key, label: &'static str, key: &Key) -> io::Result<Admin> {
        if expected != self.admin {
            return Err(invalid());
        }
        let master = self
            .wrapped
            .open(label, key, (expected, &self.credential))?;
        if signing(&master).verifying_key().to_bytes() != expected {
            return Err(invalid());
        }
        Ok(Admin {
            master,
            verified: Instant::now(),
        })
    }
    pub fn recover(&self, expected: Key, secret: &Secret) -> io::Result<Admin> {
        if self.credential.is_some() {
            return Err(invalid());
        }
        self.unlock(expected, RECOVERY, secret)
    }
    pub fn unlock_prf(
        &self,
        expected: Key,
        rp: &str,
        adapter: &mut (impl VerifiedPrf + ?Sized),
    ) -> io::Result<Admin> {
        if self.admin != expected {
            return Err(invalid());
        }
        let key = self
            .credential
            .as_ref()
            .ok_or_else(invalid)?
            .evaluate(rp, adapter)?;
        self.unlock(expected, PRF, &key)
    }
}

/// Single-use administrator authorization. Provisioning returns only a slot;
/// it must be independently reopened before any vault can be created.
pub struct Admin {
    master: Secret,
    verified: Instant,
}
impl Admin {
    fn fresh(&self) -> io::Result<()> {
        if self.verified.elapsed() >= IDLE {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
    fn generate() -> io::Result<Self> {
        Ok(Self {
            master: Zeroizing::new(random()?),
            verified: Instant::now(),
        })
    }
    pub fn provision_recovery() -> io::Result<(Slot, Secret)> {
        Self::generate()?.add_recovery()
    }
    pub fn provision_prf(
        rp: &str,
        id: Vec<u8>,
        adapter: &mut (impl VerifiedPrf + ?Sized),
    ) -> io::Result<Slot> {
        Self::generate()?.add_prf(rp, id, adapter)
    }
    pub fn add_recovery(self) -> io::Result<(Slot, Secret)> {
        self.fresh()?;
        let secret = Zeroizing::new(random()?);
        let slot = self.add_recovery_with(&secret)?;
        Ok((slot, secret))
    }
    pub(crate) fn add_recovery_with(self, secret: &Secret) -> io::Result<Slot> {
        self.fresh()?;
        Slot::create(&self.master, None, secret)
    }
    pub fn add_prf(
        self,
        rp: &str,
        id: Vec<u8>,
        adapter: &mut (impl VerifiedPrf + ?Sized),
    ) -> io::Result<Slot> {
        self.fresh()?;
        let credential = Credential {
            mode: adapter.mode(),
            rp: rp.into(),
            id,
            salt: random()?,
        };
        let key = credential.evaluate(rp, adapter)?;
        self.fresh()?;
        Slot::create(&self.master, Some(credential), &key)
    }
    pub fn create_vault(self) -> io::Result<Header> {
        self.header(random()?, 1)
    }
    #[cfg(any(not(target_arch = "wasm32"), test))]
    pub(crate) fn initialize(self) -> io::Result<(Header, SigningKey)> {
        Ok((self.header(random()?, 1)?, signing(&self.master)))
    }
    fn header(&self, id: [u8; 16], epoch: u64) -> io::Result<Header> {
        self.fresh()?;
        let state = VaultState {
            id,
            epoch,
            admin: signing(&self.master).verifying_key().to_bytes(),
        };
        let key = Zeroizing::new(random()?);
        Ok(Header {
            state,
            wrapped: Wrap::seal(VAULT, &self.master, state, &key)?,
        })
    }
    fn vault_key(&self, header: &Header, trusted: VaultState) -> io::Result<Secret> {
        self.fresh()?;
        if header.state != trusted
            || trusted.admin != signing(&self.master).verifying_key().to_bytes()
        {
            return Err(invalid());
        }
        header.wrapped.open(VAULT, &self.master, trusted)
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn repository_keys(
        self,
        header: &Header,
        trusted: VaultState,
    ) -> io::Result<(Secret, SigningKey)> {
        Ok((self.vault_key(header, trusted)?, signing(&self.master)))
    }
    pub fn open(self, header: &Header, trusted: VaultState) -> io::Result<Vault> {
        Ok(Vault::new(trusted, self.vault_key(header, trusted)?))
    }
    /// Persist the new header and trusted state together, then reapprove retained devices.
    /// Old grants still unlock old copies; close existing sessions separately.
    pub fn rotate(self, header: &Header, trusted: VaultState) -> io::Result<Header> {
        self.rotated_header(header, trusted)
    }
    pub(crate) fn rotated_header(
        &self,
        header: &Header,
        trusted: VaultState,
    ) -> io::Result<Header> {
        self.vault_key(header, trusted)?;
        self.header(
            trusted.id,
            trusted.epoch.checked_add(1).ok_or_else(invalid)?,
        )
    }
    /// Compare the code from the intended device over a trusted channel before approval.
    pub fn approve(
        self,
        header: &Header,
        trusted: VaultState,
        request: Request,
        confirmed: Key,
    ) -> io::Result<Grant> {
        let vault = self.vault_key(header, trusted)?;
        if request.state != trusted || request.code()? != confirmed {
            return Err(invalid());
        }
        let ephemeral = StaticSecret::from(random::<32>()?);
        let sender = PublicKey::from(&ephemeral).to_bytes();
        let shared = ephemeral.diffie_hellman(&PublicKey::from(request.device));
        if !shared.was_contributory() {
            return Err(invalid());
        }
        let wrapped = Wrap::seal(GRANT, shared.as_bytes(), (request, sender), &vault)?;
        let signature = signing(&self.master)
            .sign(&encode((GRANT, request, sender, &wrapped))?)
            .to_bytes()
            .to_vec();
        Ok(Grant {
            request,
            sender,
            wrapped,
            signature,
        })
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultState {
    pub id: [u8; 16],
    pub epoch: u64,
    pub admin: Key,
}
#[derive(Serialize, Deserialize)]
pub struct Header {
    pub state: VaultState,
    wrapped: Wrap,
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    state: VaultState,
    device: Key,
    challenge: Key,
}
impl Request {
    pub fn code(&self) -> io::Result<Key> {
        Ok(blake3::derive_key(
            "cryptofile pairing confirmation v1",
            &encode(self)?,
        ))
    }
}
#[derive(Serialize, Deserialize)]
pub struct Grant {
    request: Request,
    sender: Key,
    wrapped: Wrap,
    signature: Vec<u8>,
}

/// Software X25519 key. Protect the secret and persist the original request locally.
pub struct Device(StaticSecret);
impl Device {
    pub fn generate() -> io::Result<Self> {
        Ok(Self(StaticSecret::from(random::<32>()?)))
    }
    pub fn from_secret(secret: Secret) -> Self {
        Self(StaticSecret::from(*secret))
    }
    pub fn secret(&self) -> Secret {
        Zeroizing::new(self.0.to_bytes())
    }
    pub fn request(&self, state: VaultState) -> io::Result<Request> {
        Ok(Request {
            state,
            device: PublicKey::from(&self.0).to_bytes(),
            challenge: random()?,
        })
    }
    /// Supply the independently pinned current state and the locally saved request.
    /// Replaying an old pin alongside an old grant restores access to that epoch.
    pub fn unlock(
        &self,
        trusted: VaultState,
        original: Request,
        grant: &Grant,
    ) -> io::Result<Vault> {
        if grant.wrapped.ciphertext.len() != 48
            || original != grant.request
            || original.state != trusted
            || original.device != PublicKey::from(&self.0).to_bytes()
        {
            return Err(invalid());
        }
        let signed = encode((GRANT, original, grant.sender, &grant.wrapped))?;
        VerifyingKey::from_bytes(&trusted.admin)
            .map_err(|_| invalid())?
            .verify_strict(
                &signed,
                &Signature::from_slice(&grant.signature).map_err(|_| invalid())?,
            )
            .map_err(|_| invalid())?;
        let shared = self.0.diffie_hellman(&PublicKey::from(grant.sender));
        if !shared.was_contributory() {
            return Err(invalid());
        }
        let key = grant
            .wrapped
            .open(GRANT, shared.as_bytes(), (original, grant.sender))?;
        Ok(Vault::new(trusted, key))
    }
}
#[derive(Serialize, Deserialize)]
pub struct FileKey(Wrap);
pub struct Vault {
    state: VaultState,
    key: Option<Secret>,
    last: Instant,
    #[cfg(target_arch = "wasm32")]
    writer: Option<SigningKey>,
}
impl Vault {
    fn new(state: VaultState, key: Secret) -> Self {
        Self {
            state,
            key: Some(key),
            last: Instant::now(),
            #[cfg(target_arch = "wasm32")]
            writer: None,
        }
    }
    pub fn lock(&mut self) {
        self.key = None;
        #[cfg(target_arch = "wasm32")]
        {
            self.writer = None;
        }
    }
    #[cfg(target_arch = "wasm32")]
    pub(crate) fn writer(&mut self) -> io::Result<&SigningKey> {
        self.active_key()?;
        self.writer
            .as_ref()
            .ok_or_else(|| io::ErrorKind::PermissionDenied.into())
    }
    fn key(&mut self, version: FileVersion) -> io::Result<&Key> {
        if version.vault_id != self.state.id {
            return Err(invalid());
        }
        Ok(self.active_key()?.1)
    }
    pub(crate) fn active_key(&mut self) -> io::Result<(VaultState, &Key)> {
        if self.last.elapsed() >= IDLE {
            self.lock()
        }
        let key = self.key.as_deref().ok_or(io::ErrorKind::PermissionDenied)?;
        self.last = Instant::now();
        Ok((self.state, key))
    }
    pub fn put_file(
        &mut self,
        store: &Store<impl crate::ObjectStorage>,
        version: FileVersion,
        plain: &[u8],
    ) -> io::Result<(ObjectId, FileKey)> {
        let context = (self.state, version.file_id, version.generation);
        let key = Zeroizing::new(random()?);
        let wrapped = Wrap::seal(FILE, self.key(version)?, context, &key)?;
        Ok((store.put_file(&key, version, plain)?, FileKey(wrapped)))
    }
    pub fn restore_file(
        &mut self,
        store: &Store<impl crate::ObjectStorage>,
        version: FileVersion,
        id: ObjectId,
        file: &FileKey,
    ) -> io::Result<Vec<u8>> {
        let context = (self.state, version.file_id, version.generation);
        let key = file.0.open(FILE, self.key(version)?, context)?;
        store.restore_file(&key, version, id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;
    fn roundtrip<T: Serialize + serde::de::DeserializeOwned>(value: &T) -> T {
        serde_json::from_slice(&encode(value).unwrap()).unwrap()
    }
    #[test]
    fn offline_recovery_pairing_rotation_and_lock() -> io::Result<()> {
        let (primary, secret) = Admin::provision_recovery()?;
        let id = primary.admin_id();
        let (backup, offline) = primary.recover(id, &secret)?.add_recovery()?;
        assert!(primary.recover(id, &offline).is_err());
        assert!(backup.recover([0; 32], &offline).is_err());
        let header = primary.recover(id, &secret)?.create_vault()?;
        drop((primary, secret));
        let backup = roundtrip(&backup);
        let header = roundtrip(&header);
        let admin = || backup.recover(id, &offline);
        let state = header.state;
        let device = Device::generate()?;
        let original = device.request(state)?;
        let grant = admin()?.approve(&header, state, roundtrip(&original), original.code()?)?;
        let restored = Device::from_secret(device.secret());
        let mut peer = restored.unlock(state, original, &roundtrip(&grant))?;
        let store = Store::from_storage(crate::interoperability::Memory::default());
        let version = FileVersion {
            vault_id: state.id,
            file_id: [9; 16],
            generation: 1,
        };
        let (object, file) = peer.put_file(&store, version, b"offline")?;
        let mut owner = admin()?.open(&header, state)?;
        assert_eq!(
            owner.restore_file(&store, version, object, &roundtrip(&file))?,
            b"offline"
        );
        assert!(owner
            .restore_file(
                &store,
                FileVersion {
                    generation: 2,
                    ..version
                },
                object,
                &file
            )
            .is_err());
        let rotated = admin()?.rotate(&header, state)?;
        assert_eq!(rotated.state.epoch, 2);
        assert!(restored.unlock(rotated.state, original, &grant).is_err());
        assert!(admin()?.open(&header, rotated.state).is_err());
        let mut next = admin()?.open(&rotated, rotated.state)?;
        let (new_id, new_key) = next.put_file(&store, version, b"new")?;
        assert!(peer
            .restore_file(&store, version, new_id, &new_key)
            .is_err());
        // The browser's monotonic clock may be younger than IDLE.
        #[cfg(not(target_arch = "wasm32"))]
        {
            peer.last -= IDLE;
            assert!(peer.restore_file(&store, version, object, &file).is_err());
            assert!(peer.key.is_none());
        }
        owner.lock();
        assert!(owner.put_file(&store, version, b"locked").is_err());
        Ok(())
    }
    #[test]
    fn reject_substitution_replay_and_tampering() -> io::Result<()> {
        let (slot, secret) = Admin::provision_recovery()?;
        let admin = || slot.recover(slot.admin_id(), &secret);
        let mut header = admin()?.create_vault()?;
        let state = header.state;
        let device = Device::generate()?;
        let request = device.request(state)?;
        let other = Device::generate()?;
        let substituted = Request {
            device: other.request(state)?.device,
            ..request
        };
        assert!(admin()?
            .approve(&header, state, substituted, request.code()?)
            .is_err());
        let weak = Request {
            device: [0; 32],
            ..request
        };
        assert!(admin()?
            .approve(&header, state, weak, weak.code()?)
            .is_err());
        // The browser's monotonic clock may be younger than IDLE.
        #[cfg(not(target_arch = "wasm32"))]
        {
            let mut expired = admin()?;
            expired.verified -= IDLE;
            assert!(expired
                .approve(&header, state, request, request.code()?)
                .is_err());
        }
        let mut grant = admin()?.approve(&header, state, request, request.code()?)?;
        assert!(device
            .unlock(state, device.request(state)?, &grant)
            .is_err());
        assert!(other.unlock(state, request, &grant).is_err());
        grant.signature[0] ^= 1;
        assert!(device.unlock(state, request, &grant).is_err());
        grant.signature[0] ^= 1;
        grant.wrapped.ciphertext[0] ^= 1;
        assert!(device.unlock(state, request, &grant).is_err());
        header.wrapped.nonce[0] ^= 1;
        assert!(admin()?.open(&header, state).is_err());
        Ok(())
    }
    #[test]
    fn unavailable_prf_fails_closed() {
        struct Unavailable;
        impl VerifiedPrf for Unavailable {
            fn evaluate(&mut self, _: &str, _: &[u8], _: &Key, _: &Key) -> io::Result<Secret> {
                Err(io::ErrorKind::Unsupported.into())
            }
        }
        assert!(
            matches!(Admin::provision_prf("example.org",vec![1],&mut Unavailable),Err(e) if e.kind()==io::ErrorKind::Unsupported)
        );
    }
    #[test]
    fn direct_ctap_is_scoped_and_cannot_fall_back_to_webauthn() {
        struct Fixture(PrfMode);
        impl VerifiedPrf for Fixture {
            fn mode(&self) -> PrfMode {
                self.0
            }
            fn evaluate(&mut self, rp: &str, _: &[u8], _: &Key, _: &Key) -> io::Result<Secret> {
                assert_eq!(rp, "com.manorit.cryptofile");
                assert!(self.0 == PrfMode::Ctap2HmacSecret);
                Ok(Zeroizing::new([11; 32]))
            }
        }
        let mut direct = Fixture(PrfMode::Ctap2HmacSecret);
        assert!(Admin::provision_prf("other.example", vec![1], &mut direct).is_err());
        let slot = Admin::provision_prf(CTAP2_RP_ID, vec![1], &mut direct).unwrap();
        let slot: Slot = serde_json::from_slice(&serde_json::to_vec(&slot).unwrap()).unwrap();
        assert!(slot
            .unlock_prf(slot.admin_id(), CTAP2_RP_ID, &mut direct)
            .is_ok());
        assert!(slot
            .unlock_prf(
                slot.admin_id(),
                CTAP2_RP_ID,
                &mut Fixture(PrfMode::WebAuthn)
            )
            .is_err());
    }
}
