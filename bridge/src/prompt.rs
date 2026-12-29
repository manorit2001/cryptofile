//! A request runs on the FFI worker. Only the main isolate can show platform UI.
use std::{
    ffi::{c_char, CStr, CString},
    io,
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc, Mutex,
    },
    time::Duration,
};
use zeroize::Zeroizing;
type Notify = extern "C" fn(u64, *mut c_char);
type Reply = Zeroizing<String>;
static NEXT: AtomicU64 = AtomicU64::new(1);
#[cfg(test)]
pub(crate) static TEST_PROMPT: Mutex<()> = Mutex::new(());
static PENDING: Mutex<Option<(u64, mpsc::Sender<Reply>)>> = Mutex::new(None);
#[derive(Clone)]
pub(super) struct Provider {
    pub rp: String,
    pub origin: String,
    notify: Notify,
}
pub(super) fn valid(rp: &str, origin: &str) -> bool {
    #[cfg(all(target_os = "linux", feature = "ctap2"))]
    if rp == crate::ctap2::PASSKEY_RP {
        return origin == "ctap2";
    }
    if cfg!(all(debug_assertions, target_os = "linux")) && rp == "localhost" {
        return origin
            .strip_prefix("http://localhost:")
            .and_then(|s| s.parse::<u16>().ok())
            .is_some_and(|port| port > 0 && origin == format!("http://localhost:{port}"));
    }
    if !vault_core::client::valid_rp(rp) || rp == vault_core::keys::CTAP2_RP_ID {
        return false;
    }
    if cfg!(target_os = "android") {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        return origin
            .strip_prefix("android:apk-key-hash:")
            .is_some_and(|hash| URL_SAFE_NO_PAD.decode(hash).is_ok_and(|v| v.len() == 32));
    }
    cfg!(any(windows, target_os = "ios", target_os = "macos")) && origin == format!("https://{rp}")
}
pub(super) fn cancel() {
    if let Ok(mut slot) = PENDING.lock() {
        slot.take();
    }
}
impl Provider {
    #[cfg(test)]
    pub(super) fn mock(notify: Notify) -> Self {
        Self {
            rp: String::new(),
            origin: String::new(),
            notify,
        }
    }
    pub fn exchange(&self, method: &str, options: &str, generation: u64) -> io::Result<Reply> {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        let message = CString::new(format!("{method}\n{options}"))?;
        {
            let mut slot = PENDING.lock().map_err(|_| io::ErrorKind::Interrupted)?;
            if slot.is_some() || generation != super::vault_generation() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            *slot = Some((id, tx));
            (self.notify)(id, message.into_raw());
        }
        let response = rx.recv_timeout(Duration::from_secs(120));
        let mut slot = PENDING.lock().map_err(|_| io::ErrorKind::Interrupted)?;
        if matches!(*slot,Some((n,_)) if n==id) {
            slot.take();
        }
        response.map_err(|_| io::ErrorKind::Interrupted.into())
    }
}
#[derive(Default)]
pub(crate) struct SetupPrompts {
    listener: Option<(Provider, u64)>,
    registered_backup: Option<bool>,
}
impl SetupPrompts {
    #[cfg(all(not(windows), any(test, not(target_os = "linux"), feature = "ctap2")))]
    pub fn new(provider: Option<&Provider>, generation: u64) -> Self {
        Self {
            listener: provider.cloned().map(|provider| (provider, generation)),
            registered_backup: None,
        }
    }
    fn confirm(&self, step: &str) -> io::Result<()> {
        if let Some((provider, generation)) = &self.listener {
            let reply = provider.exchange("setup", step, *generation)?;
            if reply.as_str() != "continue" || super::vault_generation() != *generation {
                return Err(io::ErrorKind::Interrupted.into());
            }
        }
        Ok(())
    }
    pub fn before_registration(&self, backup: bool) -> io::Result<()> {
        if self.registered_backup == Some(true) && !backup {
            self.confirm("register-primary")?;
        }
        Ok(())
    }
    pub fn registered(&mut self, backup: bool, exclude: &[u8]) {
        // Adding a backup later starts with an existing credential, unlike setup.
        if exclude.is_empty() || self.registered_backup.is_some() {
            self.registered_backup = Some(backup);
        }
    }
    pub fn before_assertion(&self) -> io::Result<()> {
        match self.registered_backup {
            Some(true) => self.confirm("verify-backup"),
            Some(false) => self.confirm("verify-primary"),
            None => Ok(()),
        }
    }
}
/// # Safety
/// Response must be null (cancel) or a live NUL-terminated UTF-8 string.
#[no_mangle]
pub unsafe extern "C" fn vault_passkey_reply(id: u64, response: *const c_char) {
    let Ok(mut slot) = PENDING.lock() else { return };
    if !matches!(*slot,Some((n,_)) if n==id) {
        return;
    }
    let Some((_, tx)) = slot.take() else { return };
    if !response.is_null() {
        // SAFETY: the caller retains this string for the duration of the call.
        let text = unsafe { CStr::from_ptr(response) };
        if text.to_bytes().len() <= 65536 {
            if let Ok(s) = text.to_str() {
                let _ = tx.send(Zeroizing::new(s.to_owned()));
            }
        }
    }
}
/// # Safety
/// Strings must stay live throughout this call. The listener takes ownership of
/// each prompt via vault_free and must outlive this call.
#[no_mangle]
pub unsafe extern "C" fn vault_passkey_request(
    root: *const c_char,
    input: *const c_char,
    generation: u64,
    rp: *const c_char,
    origin: *const c_char,
    notify: Notify,
) -> *mut c_char {
    if rp.is_null() || origin.is_null() {
        return std::ptr::null_mut();
    }
    // SAFETY: strings are borrowed only during the synchronous request.
    let (Ok(rp), Ok(origin)) = (
        unsafe { CStr::from_ptr(rp) }.to_str(),
        unsafe { CStr::from_ptr(origin) }.to_str(),
    ) else {
        return std::ptr::null_mut();
    };
    // Direct-key builds can send setup confirmations without a passkey RP.
    if !(valid(rp, origin) || (rp.is_empty() && origin.is_empty())) {
        return std::ptr::null_mut();
    }
    super::request(
        root,
        input,
        generation,
        Some(Provider {
            rp: rp.into(),
            origin: origin.into(),
            notify,
        }),
    )
}
#[cfg(test)]
mod tests {
    #[cfg(not(windows))]
    #[test]
    fn setup_requires_current_confirmation_and_skips_later_enrollment() {
        use super::*;

        extern "C" fn notify(id: u64, message: *mut c_char) {
            // SAFETY: exchange transfers ownership of the prompt to its listener.
            let message = unsafe { CString::from_raw(message) };
            std::thread::spawn(move || {
                let reply = match message.as_bytes() {
                    b"setup\nverify-backup" | b"setup\nregister-primary" => c"continue".as_ptr(),
                    b"setup\nverify-primary" => {
                        // SAFETY: the reply points to static data and belongs to an older prompt.
                        unsafe { vault_passkey_reply(id - 1, c"continue".as_ptr()) };
                        std::ptr::null()
                    }
                    _ => c"cancel".as_ptr(),
                };
                // SAFETY: the reply is null or points to a static C string.
                unsafe { vault_passkey_reply(id, reply) };
            });
        }

        let _guard = TEST_PROMPT.lock().unwrap_or_else(|err| err.into_inner());
        let provider = Provider::mock(notify);
        let mut setup = SetupPrompts::new(Some(&provider), 0);
        setup.before_assertion().unwrap();
        setup.before_registration(true).unwrap();
        setup.registered(true, b"existing primary");
        setup.before_assertion().unwrap(); // Later backup enrollment never asks for setup confirmation.
        setup.registered(true, &[]);
        assert_eq!(
            setup.before_assertion().unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );

        let mut setup = SetupPrompts::new(Some(&provider), super::super::vault_generation());
        setup.registered(true, &[]);
        setup.before_assertion().unwrap();
        setup.before_assertion().unwrap();
        setup.before_registration(false).unwrap();
        setup.registered(false, b"backup");
        assert_eq!(
            setup.before_assertion().unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
    }

    #[test]
    fn reject_untrusted_origins() {
        #[cfg(all(target_os = "linux", feature = "ctap2"))]
        {
            assert!(super::valid(crate::ctap2::PASSKEY_RP, "ctap2"));
            assert!(!super::valid("vault.example", "ctap2"));
            assert!(!super::valid(
                crate::ctap2::PASSKEY_RP,
                "https://cryptofile-app.github.io"
            ));
        }
        assert!(!super::valid("localhost", "http://localhost:8080.attacker"));
        assert!(!super::valid("vault.example", "https://other.example"));
        assert!(!super::valid(
            "com.manorit.cryptofile",
            "https://com.manorit.cryptofile"
        ));
    }
}
