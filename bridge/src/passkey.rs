use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ciborium::value::Value as Cbor;
use ring::{
    digest::{digest, SHA256},
    rand::{SecureRandom, SystemRandom},
    signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1},
};
use serde_json::{json, Value};
use std::{io, io::Cursor};
use vault_core::{
    keys::{PrfMode, Secret, VerifiedPrf},
    repository::Authenticator,
};
use zeroize::Zeroizing;

use vault_core::diagnostics::event;

fn reject() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}
fn hash(bytes: &[u8]) -> ring::digest::Digest {
    digest(&SHA256, bytes)
}
fn decode(value: &Value, max: usize) -> io::Result<Vec<u8>> {
    let s = value.as_str().ok_or_else(reject)?;
    decode_str(s, max)
}
fn decode_str(s: &str, max: usize) -> io::Result<Vec<u8>> {
    if s.len() > (max * 4).div_ceil(3) {
        return Err(reject());
    }
    let bytes = URL_SAFE_NO_PAD.decode(s).map_err(|_| reject())?;
    if bytes.len() > max || URL_SAFE_NO_PAD.encode(&bytes) != s {
        return Err(reject());
    }
    Ok(bytes)
}
fn cbor(input: &mut Cursor<&[u8]>) -> io::Result<Cbor> {
    ciborium::de::from_reader_with_recursion_limit(input, 16).map_err(|_| reject())
}
fn map_get<'a>(v: &'a Cbor, key: &Cbor) -> io::Result<&'a Cbor> {
    let Cbor::Map(m) = v else {
        return Err(reject());
    };
    let mut found = m.iter().filter(|(k, _)| k == key);
    let value = &found.next().ok_or_else(reject)?.1;
    if found.next().is_some() {
        return Err(reject());
    }
    Ok(value)
}
fn integer(n: i64) -> Cbor {
    Cbor::Integer(n.into())
}
fn cose(v: &Cbor) -> io::Result<Vec<u8>> {
    for (k, n) in [(1, 2), (3, -7), (-1, 1)] {
        if map_get(v, &integer(k))? != &integer(n) {
            return Err(reject());
        }
    }
    let mut out = vec![4];
    for k in [-2, -3] {
        let Cbor::Bytes(b) = map_get(v, &integer(k))? else {
            return Err(reject());
        };
        if b.len() != 32 {
            return Err(reject());
        }
        out.extend_from_slice(b);
    }
    Ok(out)
}
pub(super) fn auth_data<'a>(bytes: &'a [u8], rp: &str, create: bool) -> io::Result<&'a [u8]> {
    if bytes.len() < 37 || bytes.len() > 8192 || bytes[..32] != *hash(rp.as_bytes()).as_ref() {
        return Err(reject());
    }
    let flags = bytes[32];
    if flags & 5 != 5 || (flags & 0x10 != 0 && flags & 8 == 0) || (flags & 0x40 != 0) != create {
        return Err(reject());
    }
    Ok(bytes)
}
pub(super) fn registration_key(
    data: &[u8],
    offset: usize,
    require_hmac: bool,
) -> io::Result<Vec<u8>> {
    let mut cursor = Cursor::new(data.get(offset..).ok_or_else(reject)?);
    let public = cose(&cbor(&mut cursor)?)?;
    let offset = offset + cursor.position() as usize;
    if require_hmac {
        let extension = extension_map(data, offset)?.ok_or_else(reject)?;
        if map_get(&extension, &Cbor::Text("hmac-secret".into()))? != &Cbor::Bool(true) {
            return Err(reject());
        }
    } else {
        extensions(data, offset)?;
    }
    Ok(public)
}
pub(super) fn extensions(data: &[u8], offset: usize) -> io::Result<()> {
    extension_map(data, offset).map(|_| ())
}
fn extension_map(data: &[u8], offset: usize) -> io::Result<Option<Cbor>> {
    if data[32] & 0x80 == 0 {
        if offset != data.len() {
            return Err(reject());
        }
    } else {
        let mut cursor = Cursor::new(data.get(offset..).ok_or_else(reject)?);
        let extension = cbor(&mut cursor)?;
        if !matches!(extension, Cbor::Map(_)) || cursor.position() as usize != data.len() - offset {
            return Err(reject());
        }
        return Ok(Some(extension));
    }
    Ok(None)
}
fn client(
    response: &Value,
    origin: &str,
    challenge: &[u8; 32],
    create: bool,
) -> io::Result<Vec<u8>> {
    let raw = decode(&response["response"]["clientDataJSON"], 8192)?;
    let data: Value = serde_json::from_slice(&raw).map_err(|_| reject())?;
    if data["type"]
        != if create {
            "webauthn.create"
        } else {
            "webauthn.get"
        }
        || data["origin"] != origin
        || decode(&data["challenge"], 32)? != challenge
        || !(data.get("crossOrigin").is_none() || data["crossOrigin"] == false)
        || data.get("topOrigin").is_some()
    {
        return Err(reject());
    }
    Ok(raw)
}
fn credential(response: &Value) -> io::Result<Vec<u8>> {
    if response["type"] != "public-key" {
        return Err(reject());
    }
    let id = decode(&response["rawId"], 1023)?;
    if id.is_empty() || decode(&response["id"], 1023)? != id {
        return Err(reject());
    }
    Ok(id)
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
        let id = credential(&result)?;
        if id == exclude {
            return Err(reject());
        }
        client(&result, self.origin, &challenge, true)?;
        let att = decode(&result["response"]["attestationObject"], 16384)?;
        let mut cursor = Cursor::new(att.as_slice());
        let object = cbor(&mut cursor)?;
        if cursor.position() as usize != att.len()
            || map_get(&object, &Cbor::Text("fmt".into()))? != &Cbor::Text("none".into())
        {
            return Err(reject());
        }
        if !matches!(map_get(&object, &Cbor::Text("attStmt".into()))?, Cbor::Map(m) if m.is_empty())
        {
            return Err(reject());
        }
        let Cbor::Bytes(data) = map_get(&object, &Cbor::Text("authData".into()))? else {
            return Err(reject());
        };
        let data = auth_data(data, rp, true)?;
        if data.len() < 55
            || u16::from_be_bytes([data[53], data[54]]) as usize != id.len()
            || data.get(55..55 + id.len()) != Some(id.as_slice())
        {
            return Err(reject());
        }
        let public = registration_key(data, 55 + id.len(), false)?;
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
        if id.is_empty() || id.len() > 1023 || self.public.len() != 65 {
            return Err(reject());
        }
        let mut result = self.request("get", json!({"rpId":rp,"challenge":URL_SAFE_NO_PAD.encode(challenge),"allowCredentials":[{"type":"public-key","id":URL_SAFE_NO_PAD.encode(id)}],"userVerification":"required","extensions":{"prf":{"eval":{"first":URL_SAFE_NO_PAD.encode(salt)}}}}))?;
        if credential(&result)? != id {
            event("passkey.get", "credential_mismatch", None);
            return Err(reject());
        }
        let client = client(&result, self.origin, challenge, false)?;
        let auth = decode(&result["response"]["authenticatorData"], 8192)?;
        let auth = auth_data(&auth, rp, false)?;
        extensions(auth, 37)?;
        let signature = decode(&result["response"]["signature"], 80)?;
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &self.public)
            .verify(&[auth, hash(&client).as_ref()].concat(), &signature)
            .map_err(|_| {
                event("passkey.get", "invalid_signature", None);
                reject()
            })?;
        let first = result["clientExtensionResults"]["prf"]["results"]
            .as_object_mut()
            .and_then(|v| v.remove("first"))
            .ok_or_else(|| {
                event("passkey.get", "prf_missing", None);
                reject()
            })?;
        let Value::String(encoded) = first else {
            return Err(reject());
        };
        let encoded = Zeroizing::new(encoded);
        let prf = Zeroizing::new(decode_str(&encoded, 32)?);
        Ok(Secret::new(
            prf.as_slice().try_into().map_err(|_| reject())?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
        auth[..32].copy_from_slice(hash(b"vault.example").as_ref());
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
        auth[..32].copy_from_slice(hash(b"vault.example").as_ref());
        auth[32] = 0x1d;
        let sig = key
            .sign(
                &rng,
                &[auth.as_slice(), hash(client.as_bytes()).as_ref()].concat(),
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
