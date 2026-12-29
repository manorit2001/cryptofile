//! WebAuthn JSON verification shared by native and browser passkey providers.
#[cfg(not(target_arch = "wasm32"))]
use crate::diagnostics::event;
use crate::keys::Secret;
#[cfg(target_arch = "wasm32")]
pub mod browser;
#[cfg(target_arch = "wasm32")]
fn event(_: &str, _: &str, _: Option<i64>) {}

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ciborium::value::Value as Cbor;
use ring::{
    digest::{digest, SHA256},
    signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1},
};
use serde_json::{json, Value};
use std::{io, io::Cursor};
use zeroize::Zeroizing;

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
pub fn auth_data<'a>(bytes: &'a [u8], rp: &str, create: bool) -> io::Result<&'a [u8]> {
    if bytes.len() < 37 || bytes.len() > 8192 || bytes[..32] != *hash(rp.as_bytes()).as_ref() {
        return Err(reject());
    }
    let flags = bytes[32];
    if flags & 5 != 5 || (flags & 0x10 != 0 && flags & 8 == 0) || (flags & 0x40 != 0) != create {
        return Err(reject());
    }
    Ok(bytes)
}
pub fn registration_key(data: &[u8], offset: usize, require_hmac: bool) -> io::Result<Vec<u8>> {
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
pub fn extensions(data: &[u8], offset: usize) -> io::Result<()> {
    extension_map(data, offset).map(|_| ())
}
fn extension_map(data: &[u8], offset: usize) -> io::Result<Option<Cbor>> {
    if data.get(32).ok_or_else(reject)? & 0x80 == 0 {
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

/// Parse a native registration response with none attestation.
#[cfg(not(target_arch = "wasm32"))]
pub fn registration(
    result: &Value,
    rp: &str,
    origin: &str,
    challenge: &[u8; 32],
    exclude: &[u8],
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let id = credential(result)?;
    if id == exclude {
        return Err(reject());
    }
    client(result, origin, challenge, true)?;
    let att = decode(&result["response"]["attestationObject"], 16384)?;
    let mut cursor = Cursor::new(att.as_slice());
    let object = cbor(&mut cursor)?;
    if cursor.position() as usize != att.len()
        || map_get(&object, &Cbor::Text("fmt".into()))? != &Cbor::Text("none".into())
    {
        return Err(reject());
    }
    if !matches!(map_get(&object, &Cbor::Text("attStmt".into()))?, Cbor::Map(m) if m.is_empty()) {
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
    Ok((id, public))
}

/// Request a verified assertion and PRF output for one pinned credential.
pub fn assertion_options(
    rp: &str,
    id: &[u8],
    salt: &[u8; 32],
    challenge: &[u8; 32],
) -> io::Result<Value> {
    if rp.is_empty() || id.is_empty() || id.len() > 1023 {
        return Err(reject());
    }
    Ok(
        json!({"rpId":rp,"challenge":URL_SAFE_NO_PAD.encode(challenge),"allowCredentials":[{"type":"public-key","id":URL_SAFE_NO_PAD.encode(id)}],"userVerification":"required","extensions":{"prf":{"eval":{"first":URL_SAFE_NO_PAD.encode(salt)}}}}),
    )
}

/// Verify against trusted caller inputs and a fresh challenge. Persist the returned
/// counter per credential; zero on both sides denotes an unsupported counter.
pub fn verify_assertion(
    mut result: Value,
    rp: &str,
    origin: &str,
    id: &[u8],
    public: &[u8],
    challenge: &[u8; 32],
    previous_counter: u32,
) -> io::Result<(Secret, u32)> {
    if rp.is_empty() || origin.is_empty() || public.len() != 65 || public[0] != 4 {
        return Err(reject());
    }
    if credential(&result)? != id {
        event("passkey.get", "credential_mismatch", None);
        return Err(reject());
    }
    let client = client(&result, origin, challenge, false)?;
    let auth = decode(&result["response"]["authenticatorData"], 8192)?;
    let auth = auth_data(&auth, rp, false)?;
    extensions(auth, 37)?;
    let signature = decode(&result["response"]["signature"], 80)?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, public)
        .verify(&[auth, hash(&client).as_ref()].concat(), &signature)
        .map_err(|_| {
            event("passkey.get", "invalid_signature", None);
            reject()
        })?;
    let counter = u32::from_be_bytes(auth[33..37].try_into().map_err(|_| reject())?);
    if previous_counter != 0 && counter <= previous_counter {
        return Err(reject());
    }
    let first = result
        .pointer_mut("/clientExtensionResults/prf/results")
        .and_then(Value::as_object_mut)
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
    Ok((
        Secret::new(prf.as_slice().try_into().map_err(|_| reject())?),
        counter,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::{
        rand::SystemRandom,
        signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
    };

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn signed_assertion_binds_identity_flags_and_counter() {
        let rng = SystemRandom::new();
        let alg = &ECDSA_P256_SHA256_ASN1_SIGNING;
        let doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(alg, doc.as_ref(), &rng).unwrap();
        let public = key.public_key().as_ref();
        let rp = "vault.example";
        let origin = "https://vault.example";
        let challenge = [3; 32];
        let options = assertion_options(rp, &[9], &[2; 32], &challenge).unwrap();
        assert_eq!(options["userVerification"], "required");
        let client =
            json!({"type":"webauthn.get", "origin":origin, "challenge":options["challenge"]})
                .to_string();
        let signed = |flags, count: u32| {
            let mut auth = hash(rp.as_bytes()).as_ref().to_vec();
            auth.push(flags);
            auth.extend_from_slice(&count.to_be_bytes());
            let signature = key
                .sign(
                    &rng,
                    &[&auth[..], hash(client.as_bytes()).as_ref()].concat(),
                )
                .unwrap();
            json!({"type":"public-key", "rawId":"CQ", "id":"CQ",
                "response":{"clientDataJSON": URL_SAFE_NO_PAD.encode(&client),
                    "authenticatorData": URL_SAFE_NO_PAD.encode(auth),
                    "signature": URL_SAFE_NO_PAD.encode(signature.as_ref())},
                "clientExtensionResults":{"prf":{"results":{"first":URL_SAFE_NO_PAD.encode([42;32])}}}})
        };
        let verify = |value, previous| {
            verify_assertion(value, rp, origin, &[9], public, &challenge, previous)
        };
        let good = signed(5, 7);
        let (secret, counter) = verify(good.clone(), 6).unwrap();
        assert_eq!((*secret, counter), ([42; 32], 7));
        assert!(verify(signed(5, 0), 0).is_ok());
        assert!(verify(signed(5, 0), 7).is_err());
        assert!(verify(good.clone(), 7).is_err());
        assert!(verify(good.clone(), 8).is_err());
        for flags in [1, 4, 0x15, 0x45] {
            assert!(verify(signed(flags, 7), 0).is_err());
        }
        for (rp, origin, id, challenge) in [
            ("other.example", origin, 9, 3),
            (rp, "https://other.example", 9, 3),
            (rp, origin, 8, 3),
            (rp, origin, 9, 4),
        ] {
            assert!(
                verify_assertion(good.clone(), rp, origin, &[id], public, &[challenge; 32], 0)
                    .is_err()
            );
        }
        let mut wrong_key = public.to_vec();
        wrong_key[1] ^= 1;
        assert!(
            verify_assertion(good.clone(), rp, origin, &[9], &wrong_key, &challenge, 0).is_err()
        );
        for prf in [json!(false), json!({}), json!({"results":{"first":"CQ"}})] {
            let mut reply = good.clone();
            reply["clientExtensionResults"]["prf"] = prf;
            assert!(verify(reply, 0).is_err());
        }
    }
}
