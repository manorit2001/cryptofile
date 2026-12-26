//! Synchronous Dart FFI boundary. Keep all vault operations in the safe Rust core.
#![deny(unsafe_op_in_unsafe_fn)]
use std::{
    ffi::{c_char, CStr, CString},
    panic::catch_unwind,
    path::Path,
    ptr,
};
#[cfg(windows)]
mod custody;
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
    #[cfg(windows)]
    {
        let base = std::path::PathBuf::from(
            std::env::var_os("LOCALAPPDATA").ok_or(std::io::ErrorKind::NotFound)?,
        )
        .join("Cryptofile/checkpoints-v2");
        let mut usb = prf::Usb::default();
        let hardware = option_env!("CRYPTOFILE_RP_ID")
            .filter(|rp| !rp.is_empty())
            .map(|rp| {
                (
                    rp,
                    &mut usb as &mut dyn vault_core::repository::Authenticator,
                )
            });
        vault_core::client::dispatch_host_with_power(
            root,
            input,
            hardware,
            Some(&base),
            Some(&custody::Windows),
            check,
            power::on_ac_power(),
        )
    }
    #[cfg(not(windows))]
    vault_core::client::dispatch_guarded(root, input, None, None, check)
}
use zeroize::Zeroize;

/// Build configuration only. No hardware probe or assertion is performed.
#[no_mangle]
pub extern "C" fn vault_prf_configured() -> bool {
    cfg!(windows) && option_env!("CRYPTOFILE_RP_ID").is_some_and(|s| !s.is_empty())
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
