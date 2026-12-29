use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{json, Value};
use std::io;
use vault_core::webauthn;
#[cfg(any(windows, test))]
pub(super) use vault_core::webauthn::{auth_data, extensions, registration_key};
use vault_core::{
    keys::{PrfMode, Secret, VerifiedPrf},
    repository::Authenticator,
};
use zeroize::Zeroizing;

use vault_core::diagnostics::event;

fn reject() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}
pub(crate) struct Passkey<'a> {
    rp: &'a str,
    origin: &'a str,
    exchange: &'a mut dyn FnMut(&str, &str) -> io::Result<Zeroizing<String>>,
    public: Vec<u8>,
    pub(crate) setup: crate::prompt::SetupPrompts,
}
impl<'a> Passkey<'a> {
    pub(crate) fn new(
        rp: &'a str,
        origin: &'a str,
        exchange: &'a mut dyn FnMut(&str, &str) -> io::Result<Zeroizing<String>>,
    ) -> Self {
        Self {
            rp,
            origin,
            exchange,
            public: Vec::new(),
            setup: Default::default(),
        }
    }
    fn request(&mut self, method: &str, options: Value) -> io::Result<Value> {
        let stage = if method == "create" {
            "passkey.create"
        } else {
            "passkey.get"
        };
        event(stage, "requested", None);
        let raw = (self.exchange)(method, &options.to_string()).inspect_err(|e| {
            event(stage, "provider_failed", e.raw_os_error().map(i64::from));
        })?;
        if raw.len() > 65536 {
            event(stage, "oversized_reply", None);
            return Err(reject());
        }
        serde_json::from_str(&raw).map_err(|_| {
            event(stage, "invalid_reply", None);
            reject()
        })
    }
    fn check_rp(&self, rp: &str) -> io::Result<()> {
        if rp != self.rp
            || !(if rp == "localhost" {
                super::prompt::valid(rp, self.origin)
            } else {
                vault_core::client::valid_rp(rp)
            })
            || self.origin.is_empty()
        {
            return Err(reject());
        }
        Ok(())
    }
}
impl Authenticator for Passkey<'_> {
    fn register(&mut self, rp: &str, exclude: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
        self.register_for(rp, exclude, exclude.is_empty())
    }
    fn register_for(
        &mut self,
        rp: &str,
        exclude: &[u8],
        backup: bool,
    ) -> io::Result<(Vec<u8>, Vec<u8>)> {
        self.check_rp(rp)?;
        if exclude.len() > 1023 {
            return Err(reject());
        }
        let mut challenge = [0; 32];
        self.setup.before_registration(backup)?;
        let mut user = [0; 32];
        let rng = SystemRandom::new();
        rng.fill(&mut challenge).map_err(|_| reject())?;
        rng.fill(&mut user).map_err(|_| reject())?;
        let name = if backup {
            "Cryptofile backup"
        } else {
            "Cryptofile primary"
        };
        let exclusions = if exclude.is_empty() {
            vec![]
        } else {
            vec![json!({"type":"public-key", "id":URL_SAFE_NO_PAD.encode(exclude)})]
        };
        let result = self.request("create", json!({"rp":{"id":rp,"name":"Cryptofile"},"user":{"id":URL_SAFE_NO_PAD.encode(user),"name":name,"displayName":name},"challenge":URL_SAFE_NO_PAD.encode(challenge),"pubKeyCredParams":[{"type":"public-key","alg":-7}],"authenticatorSelection":{"residentKey":"required","userVerification":"required"},"excludeCredentials":exclusions,"attestation":"none","extensions":{"prf":{}}}))?;
        event(
            "passkey.create",
            match result["clientExtensionResults"]["prf"]["enabled"].as_bool() {
                Some(true) => "prf_enabled",
                Some(false) => "prf_disabled",
                None => "prf_unreported",
            },
            None,
        );
        let (id, public) = webauthn::registration(&result, rp, self.origin, &challenge, exclude)?;
        self.setup.registered(backup, exclude);
        Ok((id, public))
    }
    fn select(&mut self, public: &[u8]) -> io::Result<()> {
        if public.len() != 65 || public[0] != 4 {
            return Err(reject());
        }
        self.public = public.to_vec();
        Ok(())
    }
}
impl VerifiedPrf for Passkey<'_> {
    fn mode(&self) -> PrfMode {
        PrfMode::Passkey
    }
    fn evaluate(
        &mut self,
        rp: &str,
        id: &[u8],
        salt: &[u8; 32],
        challenge: &[u8; 32],
    ) -> io::Result<Secret> {
        self.check_rp(rp)?;
        self.setup.before_assertion()?;
        if self.public.len() != 65 {
            return Err(reject());
        }
        let options = webauthn::assertion_options(rp, id, salt, challenge)?;
        let result = self.request("get", options)?;
        let (secret, _) =
            webauthn::verify_assertion(result, rp, self.origin, id, &self.public, challenge, 0)?;
        Ok(secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciborium::value::Value as Cbor;
    use ring::digest::{digest, SHA256};
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    #[test]
    fn localhost_restricted_to_linux_debug_and_port_origin() {
        let mut exchange = |_: &str, _: &str| Err(reject());
        for (origin, valid) in [
            (
                "http://localhost:1234",
                cfg!(all(target_os = "linux", debug_assertions)),
            ),
            ("http://localhost:0", false),
            ("http://localhost:1234/path", false),
            ("https://localhost:1234", false),
            ("http://localhost", false),
        ] {
            let passkey = Passkey::new("localhost", origin, &mut exchange);
            assert_eq!(passkey.check_rp("localhost").is_ok(), valid);
        }
    }

    #[test]
    fn synthetic_registration() {
        let rng = SystemRandom::new();
        let alg = &ECDSA_P256_SHA256_ASN1_SIGNING;
        let doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(alg, doc.as_ref(), &rng).unwrap();
        let public = key.public_key().as_ref();
        let mut auth = vec![0; 55];
        auth[..32].copy_from_slice(digest(&SHA256, b"vault.example").as_ref());
        auth[32] = 0x45;
        auth[54] = 1;
        auth.push(9);
        auth.extend_from_slice(&[0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32]);
        auth.extend_from_slice(&public[1..33]);
        auth.extend_from_slice(&[0x22, 0x58, 32]);
        auth.extend_from_slice(&public[33..]);
        let object = Cbor::Map(vec![
            (Cbor::Text("fmt".into()), Cbor::Text("none".into())),
            (Cbor::Text("attStmt".into()), Cbor::Map(vec![])),
            (Cbor::Text("authData".into()), Cbor::Bytes(auth)),
        ]);
        let mut att = Vec::new();
        ciborium::ser::into_writer(&object, &mut att).unwrap();
        let mut exchange = |method: &str, options: &str| {
            assert_eq!(method, "create");
            let options: Value = serde_json::from_str(options).unwrap();
            assert_eq!(options["authenticatorSelection"]["residentKey"], "required");
            let client = json!({"type":"webauthn.create", "origin":"https://vault.example", "challenge":options["challenge"]}).to_string();
            Ok(Zeroizing::new(json!({"type":"public-key", "id":URL_SAFE_NO_PAD.encode([9]), "rawId":URL_SAFE_NO_PAD.encode([9]), "response":{"clientDataJSON":URL_SAFE_NO_PAD.encode(client), "attestationObject":URL_SAFE_NO_PAD.encode(&att)}}).to_string()))
        };
        let mut passkey = Passkey::new("vault.example", "https://vault.example", &mut exchange);
        assert_eq!(
            passkey.register("vault.example", &[]).unwrap(),
            (vec![9], public.to_vec())
        );
        assert!(passkey.register("vault.example", &[9]).is_err());
    }

    #[test]
    fn signed_assertion_and_tampering() {
        let rng = SystemRandom::new();
        let alg = &ECDSA_P256_SHA256_ASN1_SIGNING;
        let doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(alg, doc.as_ref(), &rng).unwrap();
        let salt = ring::rand::generate::<[u8; 32]>(&rng).unwrap().expose();
        let challenge = ring::rand::generate::<[u8; 32]>(&rng).unwrap().expose();
        let mut wrong_challenge = challenge;
        wrong_challenge[0] ^= 1;
        let client = json!({"type":"webauthn.get","origin":"https://vault.example","challenge":URL_SAFE_NO_PAD.encode(challenge)}).to_string();
        let mut auth = vec![0; 37];
        auth[..32].copy_from_slice(digest(&SHA256, b"vault.example").as_ref());
        auth[32] = 0x1d;
        let sig = key
            .sign(
                &rng,
                &[auth.as_slice(), digest(&SHA256, client.as_bytes()).as_ref()].concat(),
            )
            .unwrap();
        let response = json!({"type":"public-key","id":URL_SAFE_NO_PAD.encode([9]),"rawId":URL_SAFE_NO_PAD.encode([9]),"response":{"clientDataJSON":URL_SAFE_NO_PAD.encode(client),"authenticatorData":URL_SAFE_NO_PAD.encode(&auth),"signature":URL_SAFE_NO_PAD.encode(sig.as_ref())},"clientExtensionResults":{"prf":{"results":{"first":URL_SAFE_NO_PAD.encode([42; 32])}}}});
        let current = std::cell::RefCell::new(response.clone());
        let mut exchange = |method: &str, options: &str| {
            assert_eq!(method, "get");
            let options: Value = serde_json::from_str(options).unwrap();
            assert_eq!(
                options["allowCredentials"][0]["id"],
                URL_SAFE_NO_PAD.encode([9])
            );
            assert_eq!(
                options["extensions"]["prf"]["eval"]["first"],
                URL_SAFE_NO_PAD.encode(salt)
            );
            Ok(Zeroizing::new(current.borrow().to_string()))
        };
        let mut passkey = Passkey::new("vault.example", "https://vault.example", &mut exchange);
        passkey.select(key.public_key().as_ref()).unwrap();
        assert_eq!(
            *passkey
                .evaluate("vault.example", &[9], &salt, &challenge)
                .unwrap(),
            [42; 32]
        );
        assert!(passkey
            .evaluate("vault.example", &[9], &salt, &wrong_challenge)
            .is_err());
        drop(passkey);
        current.borrow_mut()["response"]["authenticatorData"] =
            json!(URL_SAFE_NO_PAD.encode([0; 37]));
        let mut passkey = Passkey::new("vault.example", "https://vault.example", &mut exchange);
        passkey.select(key.public_key().as_ref()).unwrap();
        assert!(passkey
            .evaluate("vault.example", &[9], &salt, &challenge)
            .is_err());
    }
}
