//! Direct USB or NFC CTAP2. The host selects a device and obtains its PIN for each key.
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    ffi::{c_char, c_int, c_void, CString},
    io, ptr,
    sync::Once,
};
use vault_core::{
    keys::{PrfMode, Secret, VerifiedPrf, CTAP2_RP_ID},
    repository::Authenticator,
};
use zeroize::Zeroizing;

type Handle = *mut c_void;
const ES256: i32 = -7;
const HMAC_SECRET: i32 = 1;
const TRUE: i32 = 2; // FIDO_OPT_TRUE, distinct from FIDO_OPT_OMIT and FALSE.
#[cfg_attr(
    target_os = "linux",
    link(name = "libfido2.so.1", kind = "dylib", modifiers = "+verbatim")
)]
#[cfg_attr(
    not(any(target_os = "linux", target_os = "android", target_os = "ios")),
    link(name = "fido2")
)]
extern "C" {
    fn fido_init(flags: c_int);
    fn fido_dev_new() -> Handle;
    fn fido_dev_free(p: *mut Handle);
    fn fido_dev_open(d: Handle, path: *const c_char) -> c_int;
    fn fido_dev_close(d: Handle) -> c_int;
    fn fido_dev_is_fido2(d: Handle) -> bool;
    fn fido_dev_set_timeout(d: Handle, ms: c_int) -> c_int;
    fn fido_dev_make_cred(d: Handle, c: Handle, pin: *const c_char) -> c_int;
    fn fido_dev_get_assert(d: Handle, a: Handle, pin: *const c_char) -> c_int;
    fn fido_cred_new() -> Handle;
    fn fido_cred_free(p: *mut Handle);
    fn fido_cred_set_type(c: Handle, alg: c_int) -> c_int;
    fn fido_cred_set_rp(c: Handle, rp: *const c_char, name: *const c_char) -> c_int;
    fn fido_cred_set_user(
        c: Handle,
        id: *const u8,
        n: usize,
        name: *const c_char,
        display: *const c_char,
        icon: *const c_char,
    ) -> c_int;
    fn fido_cred_set_clientdata_hash(c: Handle, b: *const u8, n: usize) -> c_int;
    fn fido_cred_set_extensions(c: Handle, ext: c_int) -> c_int;
    fn fido_cred_exclude(c: Handle, b: *const u8, n: usize) -> c_int;
    fn fido_cred_flags(c: Handle) -> u8;
    fn fido_cred_x5c_len(c: Handle) -> usize;
    fn fido_cred_verify(c: Handle) -> c_int;
    fn fido_cred_verify_self(c: Handle) -> c_int;
    fn fido_cred_id_ptr(c: Handle) -> *const u8;
    fn fido_cred_id_len(c: Handle) -> usize;
    fn fido_cred_pubkey_ptr(c: Handle) -> *const u8;
    fn fido_cred_pubkey_len(c: Handle) -> usize;
    fn fido_assert_new() -> Handle;
    fn fido_assert_free(p: *mut Handle);
    fn fido_assert_set_rp(a: Handle, rp: *const c_char) -> c_int;
    fn fido_assert_set_clientdata_hash(a: Handle, b: *const u8, n: usize) -> c_int;
    fn fido_assert_set_up(a: Handle, v: c_int) -> c_int;
    fn fido_assert_allow_cred(a: Handle, b: *const u8, n: usize) -> c_int;
    fn fido_assert_set_extensions(a: Handle, v: c_int) -> c_int;
    fn fido_assert_set_hmac_salt(a: Handle, b: *const u8, n: usize) -> c_int;
    fn fido_assert_count(a: Handle) -> usize;
    fn fido_assert_flags(a: Handle, i: usize) -> u8;
    fn fido_assert_id_ptr(a: Handle, i: usize) -> *const u8;
    fn fido_assert_id_len(a: Handle, i: usize) -> usize;
    fn fido_assert_verify(a: Handle, i: usize, alg: c_int, pk: Handle) -> c_int;
    fn fido_assert_hmac_secret_ptr(a: Handle, i: usize) -> *const u8;
    fn fido_assert_hmac_secret_len(a: Handle, i: usize) -> usize;
    fn es256_pk_new() -> Handle;
    fn es256_pk_free(p: *mut Handle);
    fn es256_pk_from_ptr(pk: Handle, b: *const u8, n: usize) -> c_int;
}
fn reject() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}
fn ok(code: c_int) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(reject())
    }
}
fn initialize() {
    static INIT: Once = Once::new();
    INIT.call_once(|| unsafe { fido_init(0) });
}
struct Owned(Handle, unsafe extern "C" fn(*mut Handle));
impl Owned {
    fn new(
        make: unsafe extern "C" fn() -> Handle,
        free: unsafe extern "C" fn(*mut Handle),
    ) -> io::Result<Self> {
        initialize();
        // SAFETY: libfido2 initialization precedes every allocation. Constructors and
        // matching destructors are paired at each call site; handles never escape.

        let p = unsafe { make() };
        if p.is_null() {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        Ok(Self(p, free))
    }
}
impl Drop for Owned {
    fn drop(&mut self) {
        unsafe { (self.1)(&mut self.0) }
    }
}
struct Device {
    dev: Owned,
    pin: Zeroizing<[u8; 64]>,
}
impl Drop for Device {
    fn drop(&mut self) {
        unsafe {
            fido_dev_close(self.dev.0);
        }
    }
}
/// Return the libfido2 device path and a PIN without a trailing NUL. Called
/// again for the primary key after the backup has been verified.
pub type SelectDevice<'a> = dyn FnMut(&str) -> io::Result<(CString, Zeroizing<Vec<u8>>)> + 'a;
pub struct Direct<'a> {
    select: &'a mut SelectDevice<'a>,
    pub(crate) setup: crate::prompt::SetupPrompts,
    device: Option<Device>,
    public: Option<[u8; 64]>,
}
impl<'a> Direct<'a> {
    pub fn new(select: &'a mut SelectDevice<'a>) -> Self {
        Self {
            select,
            setup: Default::default(),
            device: None,
            public: None,
        }
    }
    fn device(&mut self, prompt: &str) -> io::Result<&Device> {
        if self.device.is_none() {
            let (path, pin) = (self.select)(prompt)?;
            if !(4..=63).contains(&pin.len())
                || pin.contains(&0)
                || std::str::from_utf8(&pin).is_err()
            {
                return Err(reject());
            }
            let mut terminated = Zeroizing::new([0u8; 64]);
            terminated[..pin.len()].copy_from_slice(&pin);
            let dev = Owned::new(fido_dev_new, fido_dev_free)?;
            // SAFETY: path remains live during open; only successfully opened handles are closed.
            unsafe {
                #[cfg(any(target_os = "android", target_os = "ios"))]
                crate::nfc::configure(dev.0)?;
                ok(fido_dev_set_timeout(dev.0, 30000))?;
                ok(fido_dev_open(dev.0, path.as_ptr()))?;
            }
            let device = Device {
                dev,
                pin: terminated,
            };
            if !unsafe { fido_dev_is_fido2(device.dev.0) } {
                return Err(reject());
            }
            self.device = Some(device);
        }
        self.device.as_ref().ok_or_else(reject)
    }
}
fn scope(rp: &str) -> io::Result<CString> {
    if rp != CTAP2_RP_ID {
        return Err(reject());
    }
    CString::new(rp).map_err(|_| reject())
}
impl Authenticator for Direct<'_> {
    fn select(&mut self, public: &[u8]) -> io::Result<()> {
        self.public = None;
        self.public = Some(public.try_into().map_err(|_| reject())?);
        Ok(())
    }
    fn register(&mut self, rp: &str, exclude: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
        self.register_for(rp, exclude, exclude.is_empty())
    }
    fn register_for(
        &mut self,
        rp: &str,
        exclude: &[u8],
        backup: bool,
    ) -> io::Result<(Vec<u8>, Vec<u8>)> {
        let rp = scope(rp)?;
        self.setup.before_registration(backup)?;
        self.public = None;
        self.device = None;
        let d = self.device(if backup {
            "Cryptofile: use only the backup key and enter its PIN"
        } else {
            "Cryptofile: use only the primary key and enter its PIN"
        })?;
        let c = Owned::new(fido_cred_new, fido_cred_free)?;
        let mut random = [0; 64];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| reject())?;
        // SAFETY: setters copy inputs. Result buffers are read before freeing c.
        let registered = unsafe {
            ok(fido_cred_set_type(c.0, ES256))?;
            ok(fido_cred_set_rp(c.0, rp.as_ptr(), c"Cryptofile".as_ptr()))?;
            ok(fido_cred_set_user(
                c.0,
                random.as_ptr(),
                32,
                c"vault".as_ptr(),
                c"Cryptofile".as_ptr(),
                ptr::null(),
            ))?;
            ok(fido_cred_set_clientdata_hash(
                c.0,
                random[32..].as_ptr(),
                32,
            ))?;
            ok(fido_cred_set_extensions(c.0, HMAC_SECRET))?;
            if !exclude.is_empty() {
                ok(fido_cred_exclude(c.0, exclude.as_ptr(), exclude.len()))?;
            }
            let status = fido_dev_make_cred(d.dev.0, c.0, d.pin.as_ptr().cast());
            vault_core::diagnostics::event(
                "ctap2.create",
                if status == 0 { "ok" } else { "failed" },
                Some(i64::from(status)),
            );
            ok(status)?;
            if fido_cred_flags(c.0) & 5 != 5 {
                return Err(reject());
            }
            ok(if fido_cred_x5c_len(c.0) == 0 {
                fido_cred_verify_self(c.0)
            } else {
                fido_cred_verify(c.0)
            })?;
            let n = fido_cred_id_len(c.0);
            let id = fido_cred_id_ptr(c.0);
            let pk = fido_cred_pubkey_ptr(c.0);
            if !(1..=1023).contains(&n)
                || id.is_null()
                || pk.is_null()
                || fido_cred_pubkey_len(c.0) != 64
            {
                return Err(reject());
            }
            (
                std::slice::from_raw_parts(id, n).to_vec(),
                std::slice::from_raw_parts(pk, 64).to_vec(),
            )
        };
        self.setup.registered(backup, exclude);
        Ok(registered)
    }
}
fn request(rp: &str, id: &[u8], salt: &[u8; 32], challenge: &[u8; 32]) -> io::Result<Owned> {
    let rp = scope(rp)?;
    if !(1..=1023).contains(&id.len()) {
        return Err(reject());
    }
    let a = Owned::new(fido_assert_new, fido_assert_free)?;
    // SAFETY: libfido2 copies each input into the assertion object.
    unsafe {
        ok(fido_assert_set_rp(a.0, rp.as_ptr()))?;
        ok(fido_assert_set_clientdata_hash(a.0, challenge.as_ptr(), 32))?;
        ok(fido_assert_set_up(a.0, TRUE))?;
        ok(fido_assert_allow_cred(a.0, id.as_ptr(), id.len()))?;
        ok(fido_assert_set_extensions(a.0, HMAC_SECRET))?;
        ok(fido_assert_set_hmac_salt(a.0, salt.as_ptr(), 32))?;
    }
    Ok(a)
}
fn verified(a: &Owned, public: &[u8; 64]) -> io::Result<Secret> {
    let pk = Owned::new(es256_pk_new, es256_pk_free)?;
    // SAFETY: index zero is used only for a single result. Copy the decrypted
    // extension before freeing the assertion; never use signature bytes as a key.
    unsafe {
        if fido_assert_count(a.0) != 1 || fido_assert_flags(a.0, 0) & 0x85 != 0x85 {
            return Err(reject());
        }
        ok(es256_pk_from_ptr(pk.0, public.as_ptr(), 64))?;
        ok(fido_assert_verify(a.0, 0, ES256, pk.0))?;
        let p = fido_assert_hmac_secret_ptr(a.0, 0);
        if p.is_null() || fido_assert_hmac_secret_len(a.0, 0) != 32 {
            return Err(reject());
        }
        let mut out = Zeroizing::new([0; 32]);
        ptr::copy_nonoverlapping(p, out.as_mut_ptr(), 32);
        Ok(out)
    }
}
impl VerifiedPrf for Direct<'_> {
    fn mode(&self) -> PrfMode {
        PrfMode::Ctap2HmacSecret
    }
    fn evaluate(
        &mut self,
        rp: &str,
        id: &[u8],
        salt: &[u8; 32],
        challenge: &[u8; 32],
    ) -> io::Result<Secret> {
        let public = self.public.ok_or_else(reject)?;
        let a = request(rp, id, salt, challenge)?;
        self.setup.before_assertion()?;
        let d = self.device("Cryptofile: use only the selected key and enter its PIN")?;
        // SAFETY: the device and its NUL-terminated PIN live through the call.
        unsafe {
            let status = fido_dev_get_assert(d.dev.0, a.0, d.pin.as_ptr().cast());
            vault_core::diagnostics::event(
                "ctap2.get",
                if status == 0 { "ok" } else { "failed" },
                Some(i64::from(status)),
            );
            ok(status)?;
            if fido_assert_count(a.0) != 1 {
                return Err(reject());
            }
            let n = fido_assert_id_len(a.0, 0);
            let p = fido_assert_id_ptr(a.0, 0);
            // CTAP permits omission for a singleton allow-list. The pinned public key
            // still has to verify the signature for this exact credential.
            if n != 0 && (n != id.len() || p.is_null() || std::slice::from_raw_parts(p, n) != id) {
                return Err(reject());
            }
        }
        verified(&a, &public)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use ring::{
        digest::{digest, SHA256},
        signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
    };
    extern "C" {
        fn fido_assert_set_count(a: Handle, n: usize) -> c_int;
        fn fido_assert_set_authdata_raw(a: Handle, i: usize, b: *const u8, n: usize) -> c_int;
        fn fido_assert_set_sig(a: Handle, i: usize, b: *const u8, n: usize) -> c_int;
        fn fido_assert_set_hmac_secret(a: Handle, i: usize, b: *const u8, n: usize) -> c_int;
    }
    #[test]
    fn host_routes_enrollment_and_stops_on_cancel() -> io::Result<()> {
        use vault_core::client::{dispatch_with_settings, HardwareHost};
        let dir = std::env::temp_dir().join(format!("cryptofile-cancel-{}", std::process::id()));
        let root = dir.join("vault");
        assert!(!dir.try_exists()?);
        let mut called = 0;
        let mut select = |prompt: &str| {
            assert!(prompt.contains("backup"));
            called += 1;
            Err(io::ErrorKind::Interrupted.into())
        };
        let mut direct = Direct::new(&mut select);
        let mut send = |input: &[u8]| {
            dispatch_with_settings(
                &root,
                input,
                HardwareHost {
                    direct: Some(&mut direct),
                    webauthn: None,
                    custody: None,
                    drive_custody: None,
                },
                &dir,
                || Ok(()),
                false,
            )
        };
        let capabilities = send(br#"{"op":"get-config"}"#)?;
        assert_eq!(capabilities["enrollment_available"], true);
        assert_eq!(capabilities["drive_available"], false);
        assert_eq!(
            send(br#"{"op":"init","hardware":"with-recovery"}"#)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
        assert!(!dir.try_exists()?);
        assert_eq!(called, 1);
        Ok(())
    }
    #[test]
    fn rejects_wrong_scope_before_selecting_a_device() {
        let mut select = |_: &str| panic!("unexpected device access");
        let mut direct = Direct::new(&mut select);
        assert!(direct.register("wrong.example", &[]).is_err());
        assert!(direct.select(&[0; 63]).is_err());
        let rng = SystemRandom::new();
        let salt = ring::rand::generate::<[u8; 32]>(&rng).unwrap().expose();
        let challenge = ring::rand::generate::<[u8; 32]>(&rng).unwrap().expose();
        assert!(direct
            .evaluate(CTAP2_RP_ID, &[1], &salt, &challenge)
            .is_err());
    }
    #[test]
    fn signed_hmac_assertion() -> io::Result<()> {
        let rng = SystemRandom::new();
        let alg = &ECDSA_P256_SHA256_ASN1_SIGNING;
        let bytes = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(alg, bytes.as_ref(), &rng).unwrap();
        let public: &[u8; 64] = key.public_key().as_ref()[1..].try_into().unwrap();
        let salt = ring::rand::generate::<[u8; 32]>(&rng).unwrap().expose();
        let challenge = ring::rand::generate::<[u8; 32]>(&rng).unwrap().expose();
        let mut wrong_challenge = challenge;
        wrong_challenge[0] ^= 1;
        let run = |rp: &str,
                   flags: u8,
                   signed_challenge: &[u8; 32],
                   corrupt: bool,
                   len: usize|
         -> io::Result<Secret> {
            let a = request(CTAP2_RP_ID, &[1], &salt, &challenge)?;
            let mut data = digest(&SHA256, rp.as_bytes()).as_ref().to_vec();
            data.extend([flags, 0, 0, 0, 1]);
            data.extend(b"\xa1\x6bhmac-secret\x58\x20");
            data.extend([4; 32]);
            let sig = key
                .sign(&rng, &[&data[..], signed_challenge].concat())
                .unwrap();
            if corrupt {
                data[36] ^= 1;
            }
            // Populate the same native result object as get_assert, without USB I/O.
            unsafe {
                ok(fido_assert_set_count(a.0, 1))?;
                ok(fido_assert_set_authdata_raw(
                    a.0,
                    0,
                    data.as_ptr(),
                    data.len(),
                ))?;
                ok(fido_assert_set_sig(
                    a.0,
                    0,
                    sig.as_ref().as_ptr(),
                    sig.as_ref().len(),
                ))?;
                if len > 0 {
                    ok(fido_assert_set_hmac_secret(a.0, 0, [9u8; 64].as_ptr(), len))?;
                }
            }
            verified(&a, public)
        };
        assert_eq!(*run(CTAP2_RP_ID, 0x85, &challenge, false, 32)?, [9; 32]);
        for (rp, flags, signed_challenge, bad, len) in [
            ("other.example", 0x85, &challenge, false, 32),
            (CTAP2_RP_ID, 0x81, &challenge, false, 32),
            (CTAP2_RP_ID, 0x84, &challenge, false, 32),
            (CTAP2_RP_ID, 0x85, &wrong_challenge, false, 32),
            (CTAP2_RP_ID, 0x85, &challenge, true, 32),
            (CTAP2_RP_ID, 0x85, &challenge, false, 0),
            (CTAP2_RP_ID, 0x85, &challenge, false, 64),
        ] {
            assert!(
                run(rp, flags, signed_challenge, bad, len).is_err(),
                "{rp} {flags} {bad} {len}"
            )
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub(crate) mod desktop {
    use super::*;
    use std::ffi::CStr;
    extern "C" {
        fn fido_dev_info_new(n: usize) -> Handle;
        fn fido_dev_info_free(list: *mut Handle, n: usize);
        fn fido_dev_info_manifest(list: Handle, n: usize, count: *mut usize) -> c_int;
        fn fido_dev_info_ptr(list: Handle, i: usize) -> Handle;
        fn fido_dev_info_path(info: Handle) -> *const c_char;
    }
    fn single_usb() -> io::Result<CString> {
        // Initialize before enumeration, even if no assertion has been allocated.
        initialize();
        // SAFETY: the manifest is owned until the selected path has been copied.
        unsafe {
            let mut list = fido_dev_info_new(16);
            if list.is_null() {
                return Err(reject());
            }
            let mut count = 0;
            let result = (|| {
                ok(fido_dev_info_manifest(list, 16, &mut count))?;
                if count >= 16 {
                    return Err(reject());
                }
                let mut selected = None;
                for i in 0..count {
                    let info = fido_dev_info_ptr(list, i);
                    if info.is_null() {
                        return Err(reject());
                    }
                    let p = fido_dev_info_path(info);
                    if p.is_null() {
                        return Err(reject());
                    }
                    let path = CStr::from_ptr(p);
                    // Exclude platform authenticators, especially libfido2's Windows Hello path.
                    let bytes = path.to_bytes();
                    if !(bytes.starts_with(b"/dev/hidraw")
                        || bytes
                            .get(..8)
                            .is_some_and(|s| s.eq_ignore_ascii_case(br"\\?\hid#")))
                    {
                        continue;
                    }
                    if selected.replace(path.to_owned()).is_some() {
                        return Err(reject());
                    }
                }
                selected.ok_or_else(reject)
            })();
            fido_dev_info_free(&mut list, 16);
            result
        }
    }
    #[cfg(target_os = "linux")]
    pub fn available() -> bool {
        use std::io::IsTerminal;
        std::io::stdin().is_terminal()
            && std::path::Path::new("/usr/bin/systemd-ask-password").is_file()
    }
    #[cfg(target_os = "linux")]
    fn pin(prompt: &str) -> io::Result<Zeroizing<Vec<u8>>> {
        use std::process::{Command, Stdio};
        if !available() {
            return Err(reject());
        }
        let output = Command::new("/usr/bin/systemd-ask-password")
            .args(["--timeout=60", "--echo=no", prompt])
            .stdin(Stdio::inherit())
            .stderr(Stdio::inherit())
            .output()?;
        let mut bytes = Zeroizing::new(output.stdout);
        if !output.status.success() || bytes.pop() != Some(b'\n') {
            return Err(reject());
        }
        Ok(bytes)
    }
    pub fn select(
        prompt: &str,
        check: &impl Fn() -> io::Result<()>,
    ) -> io::Result<(CString, Zeroizing<Vec<u8>>)> {
        check()?;
        let pin = pin(prompt)?;
        check()?;
        Ok((single_usb()?, pin))
    }
}
