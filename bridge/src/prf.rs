use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ring::{
    digest::{digest, SHA256},
    signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1},
};
use std::io;
use vault_core::keys::{PrfMode, Secret, CTAP2_RP_ID};
#[cfg(any(windows, test))]
use vault_core::{keys::VerifiedPrf, repository::Authenticator};
use zeroize::Zeroize;

fn reject() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}
fn hash(bytes: &[u8]) -> ring::digest::Digest {
    digest(&SHA256, bytes)
}
fn client_data(rp: &str, challenge: &[u8; 32], create: bool) -> io::Result<Vec<u8>> {
    if !vault_core::client::valid_rp(rp) {
        return Err(reject());
    }
    Ok(serde_json::to_vec(
        &serde_json::json!({"type":if create {"webauthn.create"}else{"webauthn.get"},"origin":format!("https://{rp}"),"challenge":URL_SAFE_NO_PAD.encode(challenge),"crossOrigin":false}),
    )?)
}
#[repr(C)]
struct Response {
    auth_len: u32,
    id_len: u32,
    sig_len: u32,
    auth: [u8; 4096],
    id: [u8; 1023],
    sig: [u8; 80],
    prf: [u8; 32],
}
impl Drop for Response {
    fn drop(&mut self) {
        self.prf.zeroize()
    }
}
impl Response {
    fn empty() -> Self {
        Self {
            auth_len: 0,
            id_len: 0,
            sig_len: 0,
            auth: [0; 4096],
            id: [0; 1023],
            sig: [0; 80],
            prf: [0; 32],
        }
    }
    fn checked(&self, rp: &str, create: bool) -> io::Result<(&[u8], &[u8])> {
        let data = self.auth.get(..self.auth_len as usize).ok_or_else(reject)?;
        let id = self.id.get(..self.id_len as usize).ok_or_else(reject)?;
        // UP + UV, device-bound (no BE/BS), AT only during creation.
        if id.is_empty()
            || data.len() < 37
            || data[..32] != *hash(rp.as_bytes()).as_ref()
            || data[32] & 0x5d != if create { 0x45 } else { 5 }
        {
            return Err(reject());
        }
        Ok((data, id))
    }
    fn registration(&self, rp: &str) -> io::Result<(Vec<u8>, Vec<u8>)> {
        let (data, id) = self.checked(rp, true)?;
        if data.len() < 55 + id.len()
            || u16::from_be_bytes([data[53], data[54]]) as usize != id.len()
            || &data[55..55 + id.len()] != id
        {
            return Err(reject());
        }
        // Accept only canonical CTAP2 COSE EC2, ES256, P-256, two 32-byte coordinates.
        let cose = &data[55 + id.len()..];
        if cose.len() < 77
            || cose[..10] != [0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32]
            || cose[42..45] != [0x22, 0x58, 32]
            || (cose.len() > 77) != (data[32] & 128 != 0)
        {
            return Err(reject());
        }
        Ok((
            id.to_vec(),
            [&[4u8][..], &cose[10..42], &cose[45..77]].concat(),
        ))
    }
    fn assertion(
        &self,
        rp: &str,
        id: &[u8],
        public: &[u8],
        challenge: &[u8; 32],
    ) -> io::Result<Secret> {
        let (auth, actual) = self.checked(rp, false)?;
        if id != actual || (auth.len() > 37) != (auth[32] & 128 != 0) {
            return Err(reject());
        }
        let json = client_data(rp, challenge, false)?;
        let signed = [auth, hash(&json).as_ref()].concat();
        let signature = self.sig.get(..self.sig_len as usize).ok_or_else(reject)?;
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, public)
            .verify(&signed, signature)
            .map_err(|_| reject())?;
        Ok(Secret::new(self.prf))
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
mod windows {
    use super::*;
    use ring::rand::{SecureRandom, SystemRandom};
    extern "C" {
        #[cfg(windows)]
        fn vault_webauthn_available() -> i32;
        fn vault_webauthn(
            rp: *const u16,
            json: *mut u8,
            json_len: u32,
            id: *mut u8,
            id_len: u32,
            salt: *mut u8,
            user: *mut u8,
            reconnect: i32,
            raw_salt: i32,
            out: *mut Response,
        ) -> u32;
    }
    #[derive(Default)]
    pub struct Usb {
        mode: PrfMode,
        public: Vec<u8>,
        enrollment: Enrollment,
    }
    impl Usb {
        pub fn ctap2() -> Self {
            Self {
                mode: PrfMode::Ctap2HmacSecret,
                ..Self::default()
            }
        }
        #[cfg(windows)]
        pub fn available() -> bool {
            // SAFETY: reads the system WebAuthn API version without a credential request.
            unsafe { vault_webauthn_available() != 0 }
        }
        fn raw_salt(&self, rp: &str) -> io::Result<bool> {
            match self.mode {
                PrfMode::WebAuthn => Ok(false),
                PrfMode::Ctap2HmacSecret if rp == CTAP2_RP_ID => Ok(true),
                _ => Err(reject()),
            }
        }
    }
    #[test]
    fn salt_transform_depends_on_vault_mode_even_for_identical_rps() {
        let direct = Usb::ctap2();
        assert!(direct.raw_salt(CTAP2_RP_ID).unwrap());
        assert!(direct.raw_salt("other.example").is_err());
        assert!(!Usb::default().raw_salt(CTAP2_RP_ID).unwrap());
    }
    #[derive(Default, PartialEq)]
    enum Enrollment {
        #[default]
        Idle,
        FirstAssertion,
        Reconnect,
    }
    impl Enrollment {
        fn verified(&mut self) {
            *self = match self {
                Self::FirstAssertion => Self::Reconnect,
                _ => Self::Idle,
            };
        }
    }
    #[test]
    fn reconnect_only_on_second_enrollment_assertion() {
        let mut state = Enrollment::default();
        state.verified();
        assert!(state == Enrollment::Idle);
        for _ in 0..2 {
            state = Enrollment::FirstAssertion;
            state.verified();
            assert!(state == Enrollment::Reconnect);
            state.verified();
            assert!(state == Enrollment::Idle);
        }
    }
    fn call(
        rp: &str,
        id: &[u8],
        challenge: &[u8; 32],
        salt: Option<&[u8; 32]>,
        reconnect: bool,
        raw_salt: bool,
    ) -> io::Result<Response> {
        let mut json = client_data(rp, challenge, salt.is_none())?;
        let site: Vec<_> = rp.encode_utf16().chain([0]).collect();
        let mut user = [0; 32];
        let mut value = salt.copied().unwrap_or_default();
        let mut id = id.to_vec();
        let mut out = Response::empty();
        let account = if salt.is_none() {
            SystemRandom::new().fill(&mut user).map_err(|_| reject())?;
            user.as_mut_ptr()
        } else {
            std::ptr::null_mut()
        };
        // SAFETY: the SDK wrapper copies bounded results synchronously into repr(C) storage.
        match unsafe {
            vault_webauthn(
                site.as_ptr(),
                json.as_mut_ptr(),
                json.len() as u32,
                id.as_mut_ptr(),
                id.len() as u32,
                value.as_mut_ptr(),
                account,
                reconnect.into(),
                raw_salt.into(),
                &mut out,
            )
        } {
            0 => Ok(out),
            50 => Err(io::ErrorKind::Unsupported.into()),
            1223 => Err(io::ErrorKind::Interrupted.into()),
            _ => Err(reject()),
        }
    }
    impl Authenticator for Usb {
        fn register(&mut self, rp: &str, exclude: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
            let mut nonce = [0; 32];
            SystemRandom::new().fill(&mut nonce).map_err(|_| reject())?;
            let registration =
                call(rp, exclude, &nonce, None, false, self.raw_salt(rp)?)?.registration(rp)?;
            self.enrollment = Enrollment::FirstAssertion;
            Ok(registration)
        }
        fn select(&mut self, public: &[u8]) -> io::Result<()> {
            if public.len() != 65 || public[0] != 4 {
                return Err(reject());
            }
            self.public = public.to_vec();
            Ok(())
        }
    }
    impl VerifiedPrf for Usb {
        fn mode(&self) -> PrfMode {
            self.mode
        }
        fn evaluate(
            &mut self,
            rp: &str,
            id: &[u8],
            salt: &[u8; 32],
            challenge: &[u8; 32],
        ) -> io::Result<Secret> {
            let reconnect = self.enrollment == Enrollment::Reconnect;
            let response = call(rp, id, challenge, Some(salt), reconnect, self.raw_salt(rp)?)?;
            let result = response.assertion(rp, id, &self.public, challenge)?;
            self.enrollment.verified();
            Ok(result)
        }
    }
}
#[cfg(windows)]
pub use windows::Usb;

#[cfg(test)]
mod tests {
    use super::*;
    use ring::{
        rand::SystemRandom,
        signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
    };
    #[test]
    fn raw_mode_signed_assertion_binds_extension_data() {
        let rng = SystemRandom::new();
        let alg = &ECDSA_P256_SHA256_ASN1_SIGNING;
        let doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(alg, doc.as_ref(), &rng).unwrap();
        let rp = CTAP2_RP_ID;
        let nonce = [9; 32];
        let mut r = Response::empty();
        r.id_len = 1;
        r.id[0] = 7;
        r.auth[..32].copy_from_slice(hash(rp.as_bytes()).as_ref());
        r.auth[32] = 0x85;
        // CBOR map: {"hmac-secret": <32 synthetic encrypted bytes>}.
        let extension = [b"\xa1\x6bhmac-secret\x58\x20".as_slice(), &[42; 32]].concat();
        r.auth[37..37 + extension.len()].copy_from_slice(&extension);
        r.auth_len = (37 + extension.len()) as u32;
        let json = client_data(rp, &nonce, false).unwrap();
        let signed = [&r.auth[..r.auth_len as usize], hash(&json).as_ref()].concat();
        let sig = key.sign(&rng, &signed).unwrap();
        r.sig_len = sig.as_ref().len() as u32;
        r.sig[..sig.as_ref().len()].copy_from_slice(sig.as_ref());
        let public = key.public_key().as_ref();

        assert!(r.assertion(rp, &[7], public, &nonce).is_ok());
        assert!(r.assertion(rp, &[8], public, &nonce).is_err());
        assert!(r.assertion(rp, &[7], public, &[8; 32]).is_err());
        assert!(r.assertion("other.example", &[7], public, &nonce).is_err());
        r.auth[37 + extension.len() - 1] ^= 1;
        assert!(r.assertion(rp, &[7], public, &nonce).is_err());
        r.auth[37 + extension.len() - 1] ^= 1;
        r.auth[32] &= !0x80;
        assert!(r.assertion(rp, &[7], public, &nonce).is_err());
        r.auth[32] |= 0x80;
        r.auth_len = 37;
        assert!(r.assertion(rp, &[7], public, &nonce).is_err());
    }
    #[test]
    fn signed_assertion_binds_context() {
        let rng = SystemRandom::new();
        let alg = &ECDSA_P256_SHA256_ASN1_SIGNING;
        let doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(alg, doc.as_ref(), &rng).unwrap();
        let public = key.public_key().as_ref();
        let rp = "vault.example";
        let nonce = [9; 32];
        let mut r = Response::empty();
        r.auth[..32].copy_from_slice(hash(rp.as_bytes()).as_ref());
        r.auth[32] = 0x45;
        r.id_len = 1;
        r.id[0] = 7;
        r.auth[54] = 1;
        r.auth[55] = 7;
        r.auth[56..133].copy_from_slice(
            &[
                &[0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32][..],
                &public[1..33],
                &[0x22, 0x58, 32],
                &public[33..],
            ]
            .concat(),
        );
        r.auth_len = 133;
        assert!(r
            .registration(rp)
            .is_ok_and(|(id, p)| id == [7] && p == public));
        r.auth[32] |= 128;
        assert!(r.registration(rp).is_err());
        r.auth[133] = 0xa0;
        r.auth_len += 1;
        assert!(r.registration(rp).is_ok());
        r.auth[55] ^= 1;
        assert!(r.registration(rp).is_err());
        r.auth[55] ^= 1;
        r.auth[60] = 0;
        assert!(r.registration(rp).is_err());
        r.auth_len = 37;
        r.auth[32] = 5;
        let sign = |r: &mut Response, json: &[u8]| {
            let sig = key
                .sign(&rng, &[&r.auth[..37], hash(json).as_ref()].concat())
                .unwrap();
            r.sig_len = sig.as_ref().len() as u32;
            r.sig[..sig.as_ref().len()].copy_from_slice(sig.as_ref());
        };
        let json = client_data(rp, &nonce, false).unwrap();
        sign(&mut r, &json);
        assert!(r.assertion(rp, &[7], public, &nonce).is_ok());
        assert!(r.assertion(rp, &[8], public, &nonce).is_err());
        assert!(r.assertion(rp, &[7], public, &[8; 32]).is_err());
        assert!(r.assertion("other.example", &[7], public, &nonce).is_err());
        r.sig[0] ^= 1;
        assert!(r.assertion(rp, &[7], public, &nonce).is_err());
        sign(
            &mut r,
            &client_data("other.example", &nonce, false).unwrap(),
        );
        assert!(r.assertion(rp, &[7], public, &nonce).is_err());
        for flags in [1, 4, 13, 21, 69, 133] {
            r.auth[32] = flags;
            sign(&mut r, &json);
            assert!(r.assertion(rp, &[7], public, &nonce).is_err());
        }
        for bad in ["", "test", "a.example/path", "a.example:443", "127.0.0.1"] {
            assert!(client_data(bad, &nonce, false).is_err())
        }
    }
}
