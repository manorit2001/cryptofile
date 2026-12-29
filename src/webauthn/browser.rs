//! One-use browser assertions over a hardware header pinned during pairing.
use super::{assertion_options, verify_assertion};
use crate::keys::{random, HardwareHeader, PrfMode, Vault};
use wasm_bindgen::prelude::*;
use web_time::{Duration, Instant};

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

#[wasm_bindgen]
pub struct PasskeyRequest {
    header: HardwareHeader,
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
        let header = HardwareHeader::decode(header).map_err(|_| failed())?;
        let token = header.token(backup)?;
        if header.prf_mode()? != PrfMode::Passkey
            || token.slot.admin_id() != header.header.state.admin
            || token.public.len() != 65
            || token.public[0] != 4
        {
            return Err(failed());
        }
        token.slot.passkey(rp)?;
        Ok(Self {
            header,
            backup,
            origin: origin.into(),
            challenge: random()?,
            started: Instant::now(),
            previous_counter,
        })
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
        let vault = token.slot.open_passkey(&self.header.header, prf)?;
        Ok(VaultSession { vault, counter })
    }
}

#[wasm_bindgen]
pub struct VaultSession {
    pub(crate) vault: Vault,
    counter: u32,
}

#[cfg(test)]
impl VaultSession {
    pub(crate) fn for_test(vault: Vault) -> Self {
        Self { vault, counter: 0 }
    }
}

#[wasm_bindgen]
impl VaultSession {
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
    use crate::keys::{Admin, Secret, Token, VerifiedPrf};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
    use ring::{
        rand::SystemRandom,
        signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
    };
    use serde_json::{json, Value};
    use std::io;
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
        let mut provider = Fixture(mode);
        let slot = Admin::provision_prf(rp, vec![9], &mut provider).unwrap();
        let (header, signer) = slot
            .unlock_prf(slot.admin_id(), rp, &mut provider)
            .unwrap()
            .initialize()
            .unwrap();
        HardwareHeader {
            header,
            primary: Token {
                slot,
                public: public.to_vec(),
            },
            backup: None,
            recovery: None,
        }
        .encode(&signer)
        .unwrap()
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
        let reply = |request: &PasskeyRequest, prf| {
            let options: Value = serde_json::from_str(&request.options().unwrap()).unwrap();
            assert_eq!(options["rpId"], RP);
            assert_eq!(options["allowCredentials"][0]["id"], "CQ");
            let client =
                json!({"type":"webauthn.get","origin":ORIGIN,"challenge":options["challenge"]})
                    .to_string();
            let mut auth = super::super::hash(RP.as_bytes()).as_ref().to_vec();
            auth.extend_from_slice(&[5, 0, 0, 0, 7]);
            let sig = key
                .sign(
                    &rng,
                    &[&auth[..], super::super::hash(client.as_bytes()).as_ref()].concat(),
                )
                .unwrap();
            json!({"type":"public-key", "rawId":"CQ", "id":"CQ",
                "response":{"clientDataJSON": B64.encode(&client), "authenticatorData": B64.encode(auth), "signature": B64.encode(sig.as_ref())},
                "clientExtensionResults":{"prf":{"results":{"first":B64.encode([prf;32])}}}}).to_string()
        };
        for count in [-1.0, 0.1, f64::NAN, 4294967296.0] {
            assert!(PasskeyRequest::begin(&bytes, false, ORIGIN, count).is_err());
        }
        let request = begin(6);
        let response = reply(&request, 42);
        let mut session = request.finish(&response).unwrap();
        assert_eq!(session.counter(), 7);
        assert!(session.vault.active_key().is_ok());
        session.lock();
        assert!(session.vault.active_key().is_err());
        assert!(begin(6).finish(&response).is_err());
        for (previous, prf) in [(7, 42), (8, 42), (6, 43)] {
            let request = begin(previous);
            let response = reply(&request, prf);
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
