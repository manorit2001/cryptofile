//! One-use browser assertions over a hardware header pinned during pairing.
use super::{assertion_options, verify_assertion};
use crate::history::browser::BackupDrill;
use crate::keys::{
    random, verify_drill, HardwareHeader, Header, PrfMode, Secret, Slot, Vault, HEADER_LIMIT,
};
use ed25519_dalek::SigningKey;
use std::io;
use wasm_bindgen::prelude::*;
use web_time::{Duration, Instant};
use zeroize::Zeroize;

fn failed() -> JsError {
    JsError::new("Passkey unlock failed")
}

fn expected_rp(origin: &str) -> Result<&'static str, JsError> {
    if origin == "https://cryptofile-app.github.io" {
        return Ok("cryptofile-app.github.io");
    }
    if cfg!(debug_assertions)
        && origin
            .strip_prefix("http://localhost:")
            .and_then(|port| port.parse::<u16>().ok())
            .is_some_and(|port| port != 0 && origin == format!("http://localhost:{port}"))
    {
        return Ok("localhost");
    }
    Err(failed())
}

/// Select a signed wrapped header from Drive's digest-to-bytes map.
#[wasm_bindgen]
pub fn select_drive_header(vault_id: &str, headers: &js_sys::Map) -> Result<Vec<u8>, JsError> {
    let invalid = || JsError::new("Invalid Drive header selection");
    if vault_id.len() != 32
        || !vault_id
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        || headers.size() as usize > HardwareHeader::DRIVE_LIMIT
    {
        return Err(invalid());
    }
    let vault = u128::from_str_radix(vault_id, 16)
        .map_err(|_| invalid())?
        .to_be_bytes();
    let mut candidates = Vec::new();
    for key in headers.keys() {
        let key = key.map_err(|_| invalid())?;
        let value = headers.get(&key);
        let bytes = value.dyn_ref::<js_sys::Uint8Array>().ok_or_else(invalid)?;
        if bytes.length() as usize > HEADER_LIMIT {
            return Err(invalid());
        }
        let bytes = bytes.to_vec();
        if key != blake3::hash(&bytes).to_hex().as_str() {
            return Err(invalid());
        }
        candidates.push((HardwareHeader::decode(&bytes)?, bytes));
    }
    Ok(HardwareHeader::select_drive(&vault, candidates)?)
}

#[wasm_bindgen]
pub fn has_backup(header: &[u8]) -> Result<bool, JsError> {
    Ok(HardwareHeader::decode(header)?.backup.is_some())
}

#[wasm_bindgen]
pub fn has_recovery(header: &[u8]) -> Result<bool, JsError> {
    Ok(HardwareHeader::decode(header)?.recovery.is_some())
}

#[wasm_bindgen]
pub struct PasskeyRequest {
    header: HardwareHeader,
    header_hash: [u8; 32],
    writer: bool,
    backup: bool,
    origin: String,
    challenge: [u8; 32],
    started: Instant,
    previous_counter: u32,
}

#[wasm_bindgen]
impl PasskeyRequest {
    /// Supply the paired header and the last accepted counter for this credential.
    pub fn begin(
        header: &[u8],
        backup: bool,
        origin: &str,
        previous_counter: f64,
    ) -> Result<PasskeyRequest, JsError> {
        // A u32 parameter would silently truncate an invalid JavaScript number.
        if f64::from(previous_counter as u32) != previous_counter {
            return Err(failed());
        }
        let previous_counter = previous_counter as u32;
        let rp = expected_rp(origin)?;
        let decoded = HardwareHeader::decode(header).map_err(|_| failed())?;
        let token = decoded.token(backup)?;
        if decoded.prf_mode()? != PrfMode::Passkey
            || token.slot.admin_id() != decoded.header.state.admin
            || token.public.len() != 65
            || token.public[0] != 4
        {
            return Err(failed());
        }
        token.slot.passkey(rp)?;
        Ok(Self {
            header: decoded,
            header_hash: *blake3::hash(header).as_bytes(),
            writer: false,
            backup,
            origin: origin.into(),
            challenge: random()?,
            started: Instant::now(),
            previous_counter,
        })
    }

    /// Request primary signing authority for a local development session.
    pub fn begin_writer(
        header: &[u8],
        origin: &str,
        previous_counter: f64,
    ) -> Result<PasskeyRequest, JsError> {
        Self::local_writer(header, origin, previous_counter, None)
    }

    /// Require native drill evidence before requesting the primary assertion.
    pub fn begin_verified_writer(
        header: &[u8],
        origin: &str,
        previous_counter: f64,
        receipt: &[u8],
        drill: BackupDrill,
    ) -> Result<PasskeyRequest, JsError> {
        drill.authorize(header)?;
        Self::local_writer(header, origin, previous_counter, Some(receipt))
    }

    fn local_writer(
        header: &[u8],
        origin: &str,
        previous_counter: f64,
        receipt: Option<&[u8]>,
    ) -> Result<PasskeyRequest, JsError> {
        if expected_rp(origin)? != "localhost" {
            return Err(failed());
        }
        let mut request = Self::begin(header, false, origin, previous_counter)?;
        match (request.header.backup.is_some(), receipt) {
            (false, None) => (),
            (true, Some(sig)) => verify_drill(&request.header.header.state.admin, header, sig)?,
            _ => return Err(failed()),
        }
        request.writer = true;
        Ok(request)
    }

    pub fn options(&self) -> Result<String, JsError> {
        let rp = expected_rp(&self.origin)?;
        let (id, salt) = self.header.token(self.backup)?.slot.passkey(rp)?;
        Ok(assertion_options(rp, id, salt, &self.challenge)?.to_string())
    }

    pub fn finish(self, reply: &str) -> Result<VaultSession, JsError> {
        if self.started.elapsed() >= Duration::from_secs(300) || reply.len() > 65536 {
            return Err(failed());
        }
        let rp = expected_rp(&self.origin)?;
        let token = self.header.token(self.backup)?;
        let (id, _) = token.slot.passkey(rp)?;
        let result = serde_json::from_str(reply).map_err(|_| failed())?;
        let (prf, counter) = verify_assertion(
            result,
            rp,
            &self.origin,
            id,
            &token.public,
            &self.challenge,
            self.previous_counter,
        )?;
        let vault = token
            .slot
            .open_passkey(&self.header.header, prf, self.writer)?;
        Ok(VaultSession {
            identity: Default::default(),
            vault,
            counter,
            backup: self.backup,
            header_hash: self.header_hash,
        })
    }
}

#[wasm_bindgen]
pub struct VaultSession {
    pub(crate) backup: bool,
    pub(crate) identity: std::rc::Rc<()>,
    pub(crate) vault: Vault,
    counter: u32,
    header_hash: [u8; 32],
}

impl VaultSession {
    fn local_key(origin: &str, secret: &mut [u8]) -> Result<Secret, JsError> {
        let parsed = <&[u8; 64]>::try_from(&*secret)
            .ok()
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .and_then(|text| crate::history::parse_id(text).ok())
            .map(|id| Secret::new(id.0));
        secret.zeroize();
        if expected_rp(origin)? != "localhost" {
            return Err(failed());
        }
        parsed.ok_or_else(failed)
    }

    fn read_only(bytes: &[u8], slot: Slot, header: Header, key: Secret) -> Result<Self, JsError> {
        let admin = slot.recover(header.state.admin, &key)?;
        Ok(Self {
            identity: Default::default(),
            vault: admin.open(&header, header.state)?,
            counter: 0,
            backup: false,
            header_hash: *blake3::hash(bytes).as_bytes(),
        })
    }

    pub(crate) fn writer(&mut self) -> io::Result<&SigningKey> {
        self.vault.writer()
    }
    pub(crate) fn header_hash(&self) -> [u8; 32] {
        self.header_hash
    }
    #[cfg(test)]
    pub(crate) fn for_test(vault: Vault) -> Self {
        Self {
            vault,
            counter: 0,
            backup: false,
            identity: Default::default(),
            header_hash: [0; 32],
        }
    }
}

#[wasm_bindgen]
impl VaultSession {
    /// Open a read-only local session from the native recovery key.
    pub fn recover(
        header: &[u8],
        origin: &str,
        secret: &mut [u8],
    ) -> Result<VaultSession, JsError> {
        let key = Self::local_key(origin, secret)?;
        let decoded = HardwareHeader::decode(header)?;
        Self::read_only(
            header,
            decoded.recovery.ok_or_else(failed)?,
            decoded.header,
            key,
        )
    }

    /// Open a read-only local session explicitly from a native header-v1 backup.
    pub fn recover_legacy(
        header: &[u8],
        origin: &str,
        secret: &mut [u8],
    ) -> Result<VaultSession, JsError> {
        let key = Self::local_key(origin, secret)?;
        if header.len() > HEADER_LIMIT {
            return Err(failed());
        }
        let (slot, decoded): (Slot, Header) =
            serde_json::from_slice(header).map_err(|_| failed())?;
        Self::read_only(header, slot, decoded, key)
    }

    pub fn counter(&self) -> u32 {
        self.counter
    }
    pub fn lock(&mut self) {
        self.vault.lock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{Admin, Token, VerifiedPrf};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
    use ring::{
        rand::SystemRandom,
        signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
    };
    use serde_json::{json, Value};
    use wasm_bindgen_test::wasm_bindgen_test as test;

    const RP: &str = "cryptofile-app.github.io";
    const ORIGIN: &str = "https://cryptofile-app.github.io";

    struct Fixture(PrfMode);
    impl VerifiedPrf for Fixture {
        fn mode(&self) -> PrfMode {
            self.0
        }
        fn evaluate(
            &mut self,
            _: &str,
            _: &[u8],
            _: &[u8; 32],
            _: &[u8; 32],
        ) -> io::Result<Secret> {
            Ok(Secret::new([42; 32]))
        }
    }
    fn header(public: &[u8], rp: &str, mode: PrfMode) -> Vec<u8> {
        signed_header(public, rp, mode, false).0
    }
    fn signed_header(
        public: &[u8],
        rp: &str,
        mode: PrfMode,
        backup: bool,
    ) -> (Vec<u8>, SigningKey) {
        let mut provider = Fixture(mode);
        let slot = Admin::provision_prf(rp, vec![9], &mut provider).unwrap();
        let (header, signer) = slot
            .unlock_prf(slot.admin_id(), rp, &mut provider)
            .unwrap()
            .initialize()
            .unwrap();
        let bytes = HardwareHeader {
            header,
            backup: backup.then(|| Token {
                slot: slot
                    .unlock_prf(slot.admin_id(), rp, &mut provider)
                    .unwrap()
                    .add_prf(rp, vec![10], &mut provider)
                    .unwrap(),
                public: public.to_vec(),
            }),
            primary: Token {
                slot,
                public: public.to_vec(),
            },
            recovery: None,
        }
        .encode(&signer)
        .unwrap();
        (bytes, signer)
    }

    fn drive_headers(headers: &[&[u8]]) -> js_sys::Map {
        let map = js_sys::Map::new();
        for &bytes in headers {
            let key = blake3::hash(bytes).to_hex();
            map.set(&key.as_str().into(), &js_sys::Uint8Array::from(bytes));
        }
        map
    }

    #[test]
    fn drive_selection_accepts_enrollment_and_rotation() -> Result<(), JsError> {
        let (backup, signer) = signed_header(&[4; 65], RP, PrfMode::Passkey, true);
        let mut h = HardwareHeader::decode(&backup)?;
        let state = h.header.state;
        let id = format!("{:032x}", u128::from_be_bytes(state.id));
        let unlock = || {
            h.primary
                .slot
                .unlock_prf(state.admin, RP, &mut Fixture(PrfMode::Passkey))
        };
        h.recovery = Some(unlock()?.add_recovery()?.0);
        let recovery = h.encode(&signer)?;
        h.header = unlock()?.rotated_header(&h.header, state)?;
        let rotated = h.encode(&signer)?;
        let mut original = HardwareHeader::decode(&backup)?;
        original.backup = None;
        let primary = original.encode(&signer)?;
        let select = |headers: &[&[u8]]| select_drive_header(&id, &drive_headers(headers));
        assert_eq!(select(&[&recovery, &primary, &backup])?, recovery);
        assert_eq!(select(&[&rotated, &recovery])?, rotated);
        original.primary.public[0] ^= 1;
        assert!(select(&[&original.encode(&signer)?, &backup]).is_err());
        let (other, other_signer) = signed_header(&[4; 65], RP, PrfMode::Passkey, false);
        let mut other = HardwareHeader::decode(&other)?;
        other.header.state.id = state.id;
        assert!(select(&[&rotated, &other.encode(&other_signer)?]).is_err());
        Ok(())
    }

    #[test]
    fn drive_selection_bounds_candidates() -> Result<(), JsError> {
        let (bytes, signer) = signed_header(&[4; 65], RP, PrfMode::Passkey, false);
        let mut h = HardwareHeader::decode(&bytes)?;
        let id = format!("{:032x}", u128::from_be_bytes(h.header.state.id));
        let map = js_sys::Map::new();
        for epoch in 1..=65 {
            h.header.state.epoch = epoch;
            let bytes = h.encode(&signer)?;
            map.set(
                &blake3::hash(&bytes).to_hex().as_str().into(),
                &js_sys::Uint8Array::from(bytes.as_slice()),
            );
            if epoch == 64 {
                assert_eq!(select_drive_header(&id, &map)?, bytes);
            }
        }
        assert!(select_drive_header(&id, &map).is_err());
        Ok(())
    }

    #[test]
    fn drive_selection_rejects_tampering_and_invalid_metadata() -> Result<(), JsError> {
        let mut bytes = header(&[4; 65], RP, PrfMode::Passkey);
        let state = HardwareHeader::decode(&bytes)?.header.state;
        let id = format!("{:032x}", u128::from_be_bytes(state.id));
        let map = drive_headers(&[&bytes]);
        for invalid in [
            "",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "00000000000000000000000000000000",
        ] {
            assert!(select_drive_header(invalid, &map).is_err());
        }
        map.set(
            &"0".repeat(64).into(),
            &js_sys::Uint8Array::from(bytes.as_slice()),
        );
        assert!(select_drive_header(&id, &map).is_err());
        bytes[0] ^= 1;
        assert!(select_drive_header(&id, &drive_headers(&[&bytes])).is_err());
        assert!(select_drive_header(&id, &drive_headers(&[])).is_err());
        assert!(select_drive_header(&id, &drive_headers(&[&vec![0; HEADER_LIMIT + 1]])).is_err());
        Ok(())
    }

    fn reply(key: &EcdsaKeyPair, request: &PasskeyRequest, prf: u8) -> String {
        let rng = SystemRandom::new();
        let rp = expected_rp(&request.origin).unwrap();
        let options: Value = serde_json::from_str(&request.options().unwrap()).unwrap();
        assert_eq!(options["rpId"], rp);
        let id = if request.backup { "Cg" } else { "CQ" };
        assert_eq!(options["allowCredentials"][0]["id"], id);
        let client =
            json!({"type":"webauthn.get","origin":request.origin,"challenge":options["challenge"]})
                .to_string();
        let mut auth = super::super::hash(rp.as_bytes()).as_ref().to_vec();
        auth.extend_from_slice(&[5, 0, 0, 0, 7]);
        let sig = key
            .sign(
                &rng,
                &[&auth[..], super::super::hash(client.as_bytes()).as_ref()].concat(),
            )
            .unwrap();
        json!({"type":"public-key", "rawId":id, "id":id,
                "response":{"clientDataJSON": B64.encode(&client), "authenticatorData": B64.encode(auth), "signature": B64.encode(sig.as_ref())},
                "clientExtensionResults":{"prf":{"results":{"first":B64.encode([prf;32])}}}}).to_string()
    }

    #[cfg(debug_assertions)]
    #[test]
    fn legacy_recovery_is_explicit_bounded_and_read_only() {
        let origin = "http://localhost:8765";
        let (slot, key) = Admin::provision_recovery().unwrap();
        let vault = slot
            .recover(slot.admin_id(), &key)
            .unwrap()
            .create_vault()
            .unwrap();
        let bytes = serde_json::to_vec(&(slot, vault)).unwrap();
        let hex = crate::history::hex(crate::ObjectId(*key));
        let recover = |header: &[u8], origin: &str, value: &[u8]| {
            let mut input = value.to_vec();
            let result = VaultSession::recover_legacy(header, origin, &mut input);
            assert!(input.iter().all(|byte| *byte == 0));
            result
        };
        let mut padded = bytes.clone();
        padded.resize(HEADER_LIMIT + 1, b' ');
        assert!(recover(&padded, origin, hex.as_bytes()).is_err());
        assert!(recover(&bytes[1..], origin, hex.as_bytes()).is_err());
        assert!(recover(&bytes, ORIGIN, hex.as_bytes()).is_err());
        assert!(recover(&bytes, origin, &[b'0'; 64]).is_err());
        assert!(recover(&bytes, origin, &[255; 64]).is_err());
        assert!(VaultSession::recover(&bytes, origin, &mut hex.as_bytes().to_vec()).is_err());
        let mut session = recover(&bytes, origin, hex.as_bytes()).unwrap();
        assert_eq!(session.header_hash(), *blake3::hash(&bytes).as_bytes());
        assert!(session.writer().is_err());
        assert!(session.vault.active_key().is_ok());
        session.lock();
        assert!(session.vault.active_key().is_err());
    }

    #[cfg(debug_assertions)]
    #[test]
    fn local_recovery_erases_input_and_never_grants_signing() {
        let origin = "http://localhost:8765";
        let original = header(&[4; 65], "localhost", PrfMode::Passkey);
        let mut decoded = HardwareHeader::decode(&original).unwrap();
        let unlock = || {
            decoded
                .primary
                .slot
                .unlock_prf(
                    decoded.header.state.admin,
                    "localhost",
                    &mut Fixture(PrfMode::Passkey),
                )
                .unwrap()
        };
        let (slot, secret) = unlock().add_recovery().unwrap();
        let (_, signer) = unlock().initialize().unwrap();
        decoded.recovery = Some(slot);
        let bytes = decoded.encode(&signer).unwrap();
        assert!(has_recovery(&bytes).unwrap());
        let hex = crate::history::hex(crate::ObjectId(*secret));
        assert!(
            VaultSession::recover_legacy(&bytes, origin, &mut hex.as_bytes().to_vec()).is_err()
        );
        let recover = |header: &[u8], origin: &str, value: &[u8]| {
            let mut input = value.to_vec();
            let result = VaultSession::recover(header, origin, &mut input);
            assert!(input.iter().all(|byte| *byte == 0));
            result
        };
        for bad in [
            &[b'0'; 63][..],
            &[b'0'; 65],
            &[b'x'; 64],
            &[255; 64],
            &[b'0'; 64],
        ] {
            assert!(recover(&bytes, origin, bad).is_err());
        }
        assert!(recover(&bytes, ORIGIN, hex.as_bytes()).is_err());
        assert!(recover(&original, origin, hex.as_bytes()).is_err());
        assert!(recover(&bytes[1..], origin, hex.as_bytes()).is_err());
        let mut session = recover(&bytes, origin, hex.as_bytes()).unwrap();
        assert_eq!(session.counter(), 0);
        assert!(!session.backup);
        assert_eq!(session.header_hash(), *blake3::hash(&bytes).as_bytes());
        assert!(session.writer().is_err());
        assert!(session.vault.active_key().is_ok());
        session.lock();
        assert!(session.vault.active_key().is_err());
    }

    #[cfg(debug_assertions)]
    #[test]
    fn only_explicit_local_primary_can_sign_until_lock() {
        let rng = SystemRandom::new();
        let alg = &ECDSA_P256_SHA256_ASN1_SIGNING;
        let doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(alg, doc.as_ref(), &rng).unwrap();
        let public = key.public_key().as_ref();
        let origin = "http://localhost:8765";
        let (paired, signer) = signed_header(public, "localhost", PrfMode::Passkey, true);
        assert!(PasskeyRequest::begin_writer(&paired, origin, 6.0).is_err());
        let backup = PasskeyRequest::begin(&paired, true, origin, 6.0).unwrap();
        let response = reply(&key, &backup, 42);
        let mut session = backup.finish(&response).unwrap();
        assert!(session.backup);
        assert!(session.writer().is_err());
        use ed25519_dalek::Signer;
        assert!(has_backup(&paired).unwrap());
        assert!(!has_recovery(&paired).unwrap());
        assert!(has_backup(&paired[1..]).is_err());
        assert!(has_recovery(&paired[1..]).is_err());
        let receipt = signer.sign(&crate::keys::drill_payload(&paired)).to_bytes();
        let begin = |h: &[u8], sig: &[u8]| PasskeyRequest::local_writer(h, origin, 6.0, Some(sig));
        assert!(begin(&paired, &receipt[..63]).is_err());
        assert!(begin(&paired, &[&receipt[..], &[0]].concat()).is_err());
        assert!(begin(&paired, &[0; 64]).is_err());
        let mut changed = HardwareHeader::decode(&paired).unwrap();
        changed.backup.as_mut().unwrap().public[1] ^= 1;
        assert!(begin(&changed.encode(&signer).unwrap(), &receipt).is_err());
        changed.backup = None;
        let single = changed.encode(&signer).unwrap();
        let single_receipt = signer.sign(&crate::keys::drill_payload(&single)).to_bytes();
        assert!(begin(&single, &single_receipt).is_err());
        let request = begin(&paired, &receipt).unwrap();
        let response = reply(&key, &request, 42);
        assert!(request.finish(&response).unwrap().writer().is_ok());
        let bytes = header(public, "localhost", PrfMode::Passkey);
        let read = PasskeyRequest::begin(&bytes, false, origin, 6.0).unwrap();
        let response = reply(&key, &read, 42);
        assert!(read.finish(&response).unwrap().writer().is_err());
        let request = PasskeyRequest::begin_writer(&bytes, origin, 6.0).unwrap();
        let response = reply(&key, &request, 42);
        let mut session = request.finish(&response).unwrap();
        assert_eq!(session.header_hash(), *blake3::hash(&bytes).as_bytes());
        assert_eq!(
            session.writer().unwrap().verifying_key().to_bytes(),
            HardwareHeader::decode(&bytes).unwrap().header.state.admin
        );
        session.lock();
        assert!(session.writer().is_err());
    }

    #[test]
    fn unlock_native_header_once() {
        let rng = SystemRandom::new();
        let alg = &ECDSA_P256_SHA256_ASN1_SIGNING;
        let doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(alg, doc.as_ref(), &rng).unwrap();
        let public = key.public_key().as_ref();
        let bytes = header(public, RP, PrfMode::Passkey);
        let begin =
            |previous| PasskeyRequest::begin(&bytes, false, ORIGIN, f64::from(previous)).unwrap();
        for count in [-1.0, 0.1, f64::NAN, 4294967296.0] {
            assert!(PasskeyRequest::begin(&bytes, false, ORIGIN, count).is_err());
        }
        let request = begin(6);
        let response = reply(&key, &request, 42);
        let mut session = request.finish(&response).unwrap();
        assert_eq!(session.counter(), 7);
        assert!(session.writer().is_err());
        assert!(PasskeyRequest::begin_writer(&bytes, ORIGIN, 6.0).is_err());
        assert!(session.vault.active_key().is_ok());
        session.lock();
        assert!(session.vault.active_key().is_err());
        assert!(begin(6).finish(&response).is_err());
        for (previous, prf) in [(7, 42), (8, 42), (6, 43)] {
            let request = begin(previous);
            let response = reply(&key, &request, prf);
            assert!(request.finish(&response).is_err());
        }
        assert!(PasskeyRequest::begin(&bytes, true, ORIGIN, 0.0).is_err());
        for invalid in [
            header(public, RP, PrfMode::WebAuthn),
            header(public, "other.example", PrfMode::Passkey),
            {
                let mut bad = bytes;
                bad[0] ^= 1;
                bad
            },
        ] {
            assert!(PasskeyRequest::begin(&invalid, false, ORIGIN, 0.0).is_err());
        }
    }

    #[test]
    fn exact_origins_only() {
        assert_eq!(
            expected_rp("http://localhost:8765").is_ok(),
            cfg!(debug_assertions)
        );
        for origin in [
            "http://localhost:0",
            "http://localhost:0123",
            "https://cryptofile-app.github.io/",
            "https://cryptofile-app.github.io.example",
            "http://cryptofile-app.github.io",
        ] {
            assert!(expected_rp(origin).is_err());
        }
    }
}
