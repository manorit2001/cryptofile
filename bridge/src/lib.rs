//! Synchronous Dart FFI boundary. Keep all vault operations in the safe Rust core.
#![deny(unsafe_op_in_unsafe_fn)]
use std::{
    ffi::{c_char, CStr, CString},
    panic::catch_unwind,
    path::Path,
    ptr,
};
#[cfg(all(feature = "ctap2", not(windows)))]
pub mod ctap2;
#[cfg(windows)]
mod custody;
#[cfg(any(
    test,
    all(feature = "ctap2", any(target_os = "android", target_os = "ios"))
))]
mod nfc;
#[cfg(any(windows, test))]
mod power;
#[cfg(any(windows, test))]
mod prf;
use std::sync::atomic::{AtomicU64, Ordering};
static GENERATION: AtomicU64 = AtomicU64::new(1);
#[no_mangle]
pub extern "C" fn vault_generation() -> u64 {
    GENERATION.load(Ordering::SeqCst)
}
#[no_mangle]
pub extern "C" fn vault_lock() {
    GENERATION.fetch_add(1, Ordering::SeqCst);
    #[cfg(all(feature = "ctap2", any(target_os = "android", target_os = "ios")))]
    nfc::cancel();
    vault_core::client::lock_session();
}
fn client(root: &Path, input: &[u8], generation: u64) -> std::io::Result<serde_json::Value> {
    let check = || {
        if generation == vault_generation() {
            Ok(())
        } else {
            Err(std::io::ErrorKind::Interrupted.into())
        }
    };
    check()?;
    #[cfg(any(windows, all(target_os = "linux", feature = "ctap2")))]
    {
        #[cfg(windows)]
        let base = std::path::PathBuf::from(
            std::env::var_os("LOCALAPPDATA").ok_or(std::io::ErrorKind::NotFound)?,
        )
        .join("Cryptofile/checkpoints-v2");
        #[cfg(target_os = "linux")]
        let base = std::env::home_dir()
            .filter(|p| p.is_absolute())
            .ok_or(std::io::ErrorKind::NotFound)?
            .join(".local/state/cryptofile/checkpoints-v2");
        let mut host = vault_core::client::HardwareHost {
            direct: None,
            webauthn: None,
            custody: None,
        };
        #[cfg(windows)]
        let mut usb = prf::Usb::default();
        #[cfg(windows)]
        let mut raw = prf::Usb::ctap2();
        #[cfg(windows)]
        {
            if prf::Usb::available() {
                host.webauthn = Some(&mut usb);
                host.direct = Some(&mut raw);
            }
            host.custody = Some(&custody::Windows);
        }
        #[cfg(target_os = "linux")]
        let mut select = |prompt: &str| ctap2::desktop::select(prompt, &check);
        #[cfg(target_os = "linux")]
        let mut direct = ctap2::Direct::new(&mut select);
        #[cfg(target_os = "linux")]
        if ctap2::desktop::available() {
            host.direct = Some(&mut direct);
        }
        #[cfg(windows)]
        let ac = power::on_ac_power();
        #[cfg(not(windows))]
        let ac = false;
        vault_core::client::dispatch_with_settings(root, input, host, &base, check, ac)
    }
    #[cfg(all(feature = "ctap2", any(target_os = "android", target_os = "ios")))]
    {
        let mut session = None;
        let mut select = |prompt: &str| {
            if session.is_none() {
                session = Some(nfc::Session::acquire()?);
            }
            check()?;
            let key = nfc::open(prompt)?;
            check()?;
            Ok(key)
        };
        let mut direct = ctap2::Direct::new(&mut select);
        let base = root.parent().unwrap_or(root).join("checkpoints-v2");
        vault_core::client::dispatch_with_settings(
            root,
            input,
            vault_core::client::HardwareHost {
                direct: if nfc::available() {
                    Some(&mut direct)
                } else {
                    None
                },
                webauthn: None,
                custody: None,
            },
            &base,
            check,
            false,
        )
    }
    #[cfg(not(any(
        windows,
        all(
            any(target_os = "linux", target_os = "android", target_os = "ios"),
            feature = "ctap2"
        )
    )))]
    vault_core::client::dispatch_guarded(root, input, None, None, check)
}
use zeroize::Zeroize;

/// Current user configuration only. No hardware probe or assertion is performed.
#[no_mangle]
pub extern "C" fn vault_prf_configured() -> bool {
    #[cfg(windows)]
    {
        vault_core::client::configured(&custody::Windows)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// # Safety
/// Both arguments must be valid, immutable NUL-terminated UTF-8 buffers for this call.
/// Pass a non-null result to vault_free exactly once after copying it.
#[no_mangle]
pub unsafe extern "C" fn vault_request(root: *const c_char, input: *const c_char) -> *mut c_char {
    // SAFETY: identical buffer requirements to vault_request.
    unsafe { vault_request_at(root, input, vault_generation()) }
}
/// # Safety
/// Same pointer and allocation contract as vault_request.
#[no_mangle]
pub unsafe extern "C" fn vault_request_at(
    root: *const c_char,
    input: *const c_char,
    generation: u64,
) -> *mut c_char {
    if root.is_null() || input.is_null() {
        return ptr::null_mut();
    }
    catch_unwind(|| {
        // SAFETY: Dart retains both strings until this synchronous call returns.
        let (root, input) = unsafe { (CStr::from_ptr(root), CStr::from_ptr(input)) };
        let value = match client(Path::new(root.to_str().ok()?), input.to_bytes(), generation) {
            Ok(value) => value,
            Err(e) => {
                return Some(
                    CString::new(format!(
                        r#"{{"error":"{:?}","os":{}}}"#,
                        e.kind(),
                        e.raw_os_error().unwrap_or(0)
                    ))
                    .ok()?
                    .into_raw(),
                )
            }
        };
        Some(CString::new(value.to_string()).ok()?.into_raw())
    })
    .ok()
    .flatten()
    .unwrap_or(ptr::null_mut())
}

/// # Safety
/// The argument must be null or an unmodified, live result of vault_request.
#[no_mangle]
pub unsafe extern "C" fn vault_free(response: *mut c_char) {
    if !response.is_null() {
        // SAFETY: ownership returns to Rust once, using the original allocator.
        unsafe { CString::from_raw(response) }
            .into_bytes_with_nul()
            .zeroize();
    }
}
