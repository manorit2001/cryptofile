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
    require_hmac_extension: u32,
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
            require_hmac_extension: 0,
            auth: [0; 4096],
            id: [0; 1023],
            sig: [0; 80],
            prf: [0; 32],
        }
    }
    fn checked(&self, rp: &str, create: bool, mode: PrfMode) -> io::Result<(&[u8], &[u8])> {
        let data = self.auth.get(..self.auth_len as usize).ok_or_else(reject)?;
        let id = self.id.get(..self.id_len as usize).ok_or_else(reject)?;
        super::passkey::auth_data(data, rp, create)?;
        // Only passkey vaults allow backup-eligible credentials.
        if id.is_empty() || (mode != PrfMode::Passkey && data[32] & 0x18 != 0) {
            return Err(reject());
        }
        Ok((data, id))
    }
    fn registration(&self, rp: &str, mode: PrfMode) -> io::Result<(Vec<u8>, Vec<u8>)> {
        let (data, id) = self.checked(rp, true, mode)?;
        if data.len() < 55 + id.len()
            || u16::from_be_bytes([data[53], data[54]]) as usize != id.len()
            || &data[55..55 + id.len()] != id
        {
            return Err(reject());
        }
        let require_hmac = self.require_hmac_extension != 0;
        if mode == PrfMode::Passkey || require_hmac {
            let public = super::passkey::registration_key(data, 55 + id.len(), require_hmac);
            if require_hmac {
                vault_core::diagnostics::event(
                    "webauthn.windows.registration",
                    if public.is_ok() {
                        "hmac_confirmed"
                    } else {
                        "hmac_unconfirmed"
                    },
                    None,
                );
            }
            let public = public?;
            if mode == PrfMode::Passkey {
                return Ok((id.to_vec(), public));
            }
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
        mode: PrfMode,
    ) -> io::Result<Secret> {
        let (auth, actual) = self.checked(rp, false, mode)?;
        if id != actual || (auth.len() > 37) != (auth[32] & 128 != 0) {
            return Err(reject());
        }
        if mode == PrfMode::Passkey {
            super::passkey::extensions(auth, 37)?;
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
    fn native_diagnostic(
        stage: u32,
        outcome: u32,
        code: i64,
    ) -> Option<(&'static str, &'static str, Option<i64>)> {
        let stage = match stage {
            1 => "webauthn.windows.availability",
            2 => "webauthn.windows.registration",
            3 => "webauthn.windows.assertion",
            4 => "webauthn.windows.owner",
            _ => return None,
        };
        // Keep in sync with WebAuthnEvent in windows.cpp. Never accept native text.
        let (outcome, numeric) = match outcome {
            1 => ("api_version", true),
            2 => ("missing_entry_points", false),
            3 => ("unsupported_api_version", false),
            4 => ("supported", false),
            5 => ("begin", false),
            6 => ("options_version", true),
            7 => ("requested_attachment", true),
            8 => ("requested_user_verification", true),
            9 => ("requested_prf", true),
            10 => ("requested_hmac_secret", true),
            11 => ("requested_resident_key", true),
            12 => ("requested_flags", true),
            13 => ("raw_salt", true),
            14 => ("hresult", true),
            15 => ("response_returned", true),
            16 => ("response_version", true),
            17 => ("prf_enabled", true),
            18 => ("used_transport", true),
            19 => ("unsupported_response_version", false),
            20 => ("missing_prf", false),
            21 => ("rejected_transport", false),
            22 => ("invalid_response", false),
            23 => ("missing_response", false),
            24 => ("success", false),
            25 => ("mapped_status", true),
            26 => ("switch_key_cancelled", false),
            27 => ("rejected_owner", false),
            28 => ("requested_salt", true),
            29 => ("invalid_signature", false),
            30 => ("invalid_prf", false),
            31 => ("authenticator_flags", true),
            _ => return None,
        };
        Some((stage, outcome, numeric.then_some(code)))
    }
    #[cfg(windows)]
    #[no_mangle]
    extern "C" fn vault_webauthn_diagnostic(stage: u32, outcome: u32, code: i64) {
        if let Some((stage, outcome, code)) = native_diagnostic(stage, outcome, code) {
            vault_core::diagnostics::event(stage, outcome, code);
        }
    }
    fn mode_event(mode: PrfMode) {
        vault_core::diagnostics::event(
            "webauthn.windows.mode",
            match mode {
                PrfMode::WebAuthn => "legacy_webauthn",
                PrfMode::Passkey => "passkey",
                PrfMode::Ctap2HmacSecret => "ctap2_raw",
            },
            None,
        );
    }
    fn verified<T>(stage: &'static str, result: io::Result<T>) -> io::Result<T> {
        vault_core::diagnostics::event(
            stage,
            if result.is_ok() {
                "verified"
            } else {
                "rejected"
            },
            None,
        );
        result
    }
    #[test]
    fn native_diagnostics_accept_only_known_static_metadata() {
        assert!(native_diagnostic(0, 1, 9).is_none());
        assert!(native_diagnostic(1, 0, 9).is_none());
        assert!(native_diagnostic(1, 32, 9).is_none());
        for stage in 1..=4 {
            for outcome in 1..=31 {
                assert!(native_diagnostic(stage, outcome, 0).is_some());
            }
        }
        assert_eq!(
            native_diagnostic(2, 14, -2146893783),
            Some((
                "webauthn.windows.registration",
                "hresult",
                Some(-2146893783)
            ))
        );
        assert_eq!(
            native_diagnostic(3, 20, 123),
            Some(("webauthn.windows.assertion", "missing_prf", None))
        );
    }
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
            backup: i32,
            passkey: i32,
            raw_salt: i32,
            out: *mut Response,
        ) -> u32;
    }
    #[derive(Default)]
    pub struct WindowsAuth {
        mode: PrfMode,
        public: Vec<u8>,
        prompts: Option<(crate::prompt::Provider, u64)>,
        registered_backup: Option<bool>,
    }
    impl WindowsAuth {
        pub(crate) fn setup_prompts(
            &mut self,
            provider: &crate::prompt::Provider,
            generation: u64,
        ) {
            self.prompts = Some((provider.clone(), generation));
        }
        fn confirm(&self, step: &str) -> io::Result<()> {
            if let Some((provider, generation)) = &self.prompts {
                let reply = provider.exchange("setup", step, *generation)?;
                if reply.as_str() != "continue" || crate::vault_generation() != *generation {
                    return Err(io::ErrorKind::Interrupted.into());
                }
            }
            Ok(())
        }
        fn confirm_assertion(&self) -> io::Result<()> {
            match self.registered_backup {
                None => Ok(()),
                Some(true) => self.confirm("verify-backup"),
                Some(false) => self.confirm("verify-primary"),
            }
        }
        pub fn passkey() -> Self {
            Self {
                mode: PrfMode::Passkey,
                ..Self::default()
            }
        }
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
                PrfMode::WebAuthn | PrfMode::Passkey => Ok(false),
                PrfMode::Ctap2HmacSecret if rp == CTAP2_RP_ID => Ok(true),
                _ => Err(reject()),
            }
        }
    }
    #[test]
    fn setup_assertion_requires_current_explicit_confirmation() {
        use crate::prompt::{vault_passkey_reply, Provider};
        use std::ffi::{c_char, CString};

        extern "C" fn notify(id: u64, message: *mut c_char) {
            // SAFETY: exchange transfers ownership to the listener.
            let message = unsafe { CString::from_raw(message) };
            // The listener runs while exchange still holds the pending slot.
            std::thread::spawn(move || {
                let reply = match message.as_bytes() {
                    b"setup\nverify-backup" => c"continue".as_ptr(),
                    b"setup\nverify-primary" => {
                        // A late reply to the previous prompt must not override cancellation.
                        unsafe { vault_passkey_reply(id - 1, c"continue".as_ptr()) };
                        std::ptr::null()
                    }
                    _ => c"cancel".as_ptr(),
                };
                // SAFETY: responses are null or static C strings.
                unsafe { vault_passkey_reply(id, reply) };
            });
        }
        extern "C" fn stale(id: u64, message: *mut c_char) {
            // Model a lock advancing the generation while its cancellation waits on the slot.
            crate::GENERATION.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            notify(id, message);
        }

        let _guard = crate::prompt::TEST_PROMPT
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let mut auth = WindowsAuth::ctap2();
        let provider = Provider::mock(notify);
        auth.setup_prompts(&provider, 0);
        auth.confirm_assertion().unwrap(); // Ordinary unlock never consults the setup listener.
        auth.setup_prompts(&provider, crate::vault_generation());
        auth.registered_backup = Some(true);
        auth.confirm_assertion().unwrap();
        let interrupted = |result: io::Result<()>| {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted)
        };
        interrupted(auth.confirm("register-primary"));
        auth.registered_backup = Some(false);
        interrupted(auth.confirm_assertion());
        auth.registered_backup = Some(true);
        auth.setup_prompts(&Provider::mock(stale), crate::vault_generation());
        interrupted(auth.confirm_assertion());
    }
    #[test]
    fn salt_transform_depends_on_vault_mode_even_for_identical_rps() {
        let direct = WindowsAuth::ctap2();
        assert!(direct.raw_salt(CTAP2_RP_ID).unwrap());
        assert!(direct.raw_salt("other.example").is_err());
        assert!(!WindowsAuth::passkey().raw_salt("vault.example").unwrap());
        assert!(!WindowsAuth::default().raw_salt(CTAP2_RP_ID).unwrap());
    }
    fn call(
        rp: &str,
        id: &[u8],
        challenge: &[u8; 32],
        salt: Option<&[u8; 32]>,
        backup: bool,
        passkey: bool,
        raw_salt: bool,
    ) -> io::Result<Response> {
        let stage = if salt.is_none() {
            "webauthn.windows.registration.prepare"
        } else {
            "webauthn.windows.assertion.prepare"
        };
        let mut json = verified(stage, client_data(rp, challenge, salt.is_none()))?;
        let site: Vec<_> = rp.encode_utf16().chain([0]).collect();
        let mut user = [0; 32];
        let mut value = salt.copied().unwrap_or_default();
        let mut id = id.to_vec();
        let mut out = Response::empty();
        let account = if salt.is_none() {
            verified(
                "webauthn.windows.registration.user_random",
                SystemRandom::new().fill(&mut user).map_err(|_| reject()),
            )?;
            user.as_mut_ptr()
        } else {
            std::ptr::null_mut()
        };
        // SAFETY: the SDK wrapper copies bounded results synchronously into repr(C) storage.
        let status = unsafe {
            vault_webauthn(
                site.as_ptr(),
                json.as_mut_ptr(),
                json.len() as u32,
                id.as_mut_ptr(),
                id.len() as u32,
                value.as_mut_ptr(),
                account,
                backup.into(),
                passkey.into(),
                raw_salt.into(),
                &mut out,
            )
        };
        vault_core::diagnostics::event(
            "webauthn.windows.native_return",
            if status == 0 { "success" } else { "failure" },
            Some(i64::from(status)),
        );
        match status {
            0 => Ok(out),
            50 => Err(io::ErrorKind::Unsupported.into()),
            1223 => Err(io::ErrorKind::Interrupted.into()),
            _ => Err(reject()),
        }
    }
    impl Authenticator for WindowsAuth {
        fn register(&mut self, rp: &str, exclude: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
            self.register_for(rp, exclude, exclude.is_empty())
        }
        fn register_for(
            &mut self,
            rp: &str,
            exclude: &[u8],
            backup: bool,
        ) -> io::Result<(Vec<u8>, Vec<u8>)> {
            if self.registered_backup == Some(true) {
                self.confirm("register-primary")?;
            }
            mode_event(self.mode);
            let mut nonce = [0; 32];
            verified(
                "webauthn.windows.registration.challenge_random",
                SystemRandom::new().fill(&mut nonce).map_err(|_| reject()),
            )?;
            let raw_salt = verified("webauthn.windows.salt_mode", self.raw_salt(rp))?;
            let response = call(
                rp,
                exclude,
                &nonce,
                None,
                backup,
                self.mode == PrfMode::Passkey,
                raw_salt,
            )?;
            let registration = verified(
                "webauthn.windows.registration.validate",
                response.registration(rp, self.mode),
            )?;
            // Only initial vault setup starts registration without an excluded credential.
            if exclude.is_empty() || self.registered_backup.is_some() {
                self.registered_backup = Some(backup);
            }
            Ok(registration)
        }
        fn select(&mut self, public: &[u8]) -> io::Result<()> {
            if public.len() != 65 || public[0] != 4 {
                vault_core::diagnostics::event(
                    "webauthn.windows.select",
                    "invalid_public_key",
                    None,
                );
                return Err(reject());
            }
            vault_core::diagnostics::event("webauthn.windows.select", "accepted", None);
            self.public = public.to_vec();
            Ok(())
        }
    }
    impl VerifiedPrf for WindowsAuth {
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
            self.confirm_assertion()?;
            mode_event(self.mode);
            let raw_salt = verified("webauthn.windows.salt_mode", self.raw_salt(rp))?;
            let response = call(
                rp,
                id,
                challenge,
                Some(salt),
                false,
                self.mode == PrfMode::Passkey,
                raw_salt,
            )?;
            verified(
                "webauthn.windows.assertion.validate",
                response.assertion(rp, id, &self.public, challenge, self.mode),
            )
        }
    }
}
#[cfg(windows)]
pub use windows::WindowsAuth;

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

        assert!(r
            .assertion(rp, &[7], public, &nonce, PrfMode::Ctap2HmacSecret)
            .is_ok());
        assert!(r
            .assertion(rp, &[8], public, &nonce, PrfMode::Ctap2HmacSecret)
            .is_err());
        assert!(r
            .assertion(rp, &[7], public, &[8; 32], PrfMode::Ctap2HmacSecret)
            .is_err());
        assert!(r
            .assertion(
                "other.example",
                &[7],
                public,
                &nonce,
                PrfMode::Ctap2HmacSecret
            )
            .is_err());
        r.auth[37 + extension.len() - 1] ^= 1;
        assert!(r
            .assertion(rp, &[7], public, &nonce, PrfMode::Ctap2HmacSecret)
            .is_err());
        r.auth[37 + extension.len() - 1] ^= 1;
        r.auth[32] &= !0x80;
        assert!(r
            .assertion(rp, &[7], public, &nonce, PrfMode::Ctap2HmacSecret)
            .is_err());
        r.auth[32] |= 0x80;
        r.auth_len = 37;
        assert!(r
            .assertion(rp, &[7], public, &nonce, PrfMode::Ctap2HmacSecret)
            .is_err());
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
            .registration(rp, PrfMode::WebAuthn)
            .is_ok_and(|(id, p)| id == [7] && p == public));
        r.auth[32] = 0x5d;
        assert!(r.registration(rp, PrfMode::Passkey).is_ok());
        assert!(r.registration(rp, PrfMode::WebAuthn).is_err());
        r.auth[32] = 0x45;
        r.auth[32] |= 128;
        assert!(r.registration(rp, PrfMode::WebAuthn).is_err());
        r.require_hmac_extension = 1;
        for extension in [
            &b"\xa1\x6bhmac-secret\xf5"[..],
            b"\xa1\x6bhmac-secret\xf4",
            b"\xa0",
            b"\xa1\x6bhmac-secret\xf5\x00",
            b"\xa2\x6bhmac-secret\xf5\x6bhmac-secret\xf5",
            b"\xa1\x6bhmac-secret",
        ] {
            r.auth[133..133 + extension.len()].copy_from_slice(extension);
            r.auth_len = 133 + extension.len() as u32;
            for mode in [PrfMode::Passkey, PrfMode::Ctap2HmacSecret] {
                assert_eq!(
                    r.registration(rp, mode).is_ok(),
                    extension == b"\xa1\x6bhmac-secret\xf5"
                );
            }
        }
        r.require_hmac_extension = 0;
        r.auth_len = 133;
        r.auth[133] = 0xa0;
        r.auth_len += 1;
        assert!(r.registration(rp, PrfMode::WebAuthn).is_ok());
        r.auth[55] ^= 1;
        assert!(r.registration(rp, PrfMode::WebAuthn).is_err());
        r.auth[55] ^= 1;
        r.auth[60] = 0;
        assert!(r.registration(rp, PrfMode::WebAuthn).is_err());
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
        assert!(r
            .assertion(rp, &[7], public, &nonce, PrfMode::WebAuthn)
            .is_ok());
        assert!(r
            .assertion(rp, &[8], public, &nonce, PrfMode::WebAuthn)
            .is_err());
        assert!(r
            .assertion(rp, &[7], public, &[8; 32], PrfMode::WebAuthn)
            .is_err());
        assert!(r
            .assertion("other.example", &[7], public, &nonce, PrfMode::WebAuthn)
            .is_err());
        r.sig[0] ^= 1;
        assert!(r
            .assertion(rp, &[7], public, &nonce, PrfMode::WebAuthn)
            .is_err());
        sign(
            &mut r,
            &client_data("other.example", &nonce, false).unwrap(),
        );
        assert!(r
            .assertion(rp, &[7], public, &nonce, PrfMode::WebAuthn)
            .is_err());
        for flags in [13, 29] {
            r.auth[32] = flags;
            sign(&mut r, &json);
            assert!(r
                .assertion(rp, &[7], public, &nonce, PrfMode::Passkey)
                .is_ok());
            assert!(r
                .assertion(rp, &[7], public, &nonce, PrfMode::Ctap2HmacSecret)
                .is_err());
        }
        for flags in [1, 4, 13, 21, 69, 133] {
            r.auth[32] = flags;
            sign(&mut r, &json);
            assert!(r
                .assertion(rp, &[7], public, &nonce, PrfMode::WebAuthn)
                .is_err());
        }
        for bad in ["", "test", "a.example/path", "a.example:443", "127.0.0.1"] {
            assert!(client_data(bad, &nonce, false).is_err())
        }
    }
}
