//! Synchronous Dart FFI boundary. Keep all vault operations in the safe Rust core.
#![deny(unsafe_op_in_unsafe_fn)]
use std::{
    ffi::{c_char, CStr, CString},
    panic::catch_unwind,
    path::Path,
    ptr,
};
use vault_core::client::client;
use zeroize::Zeroize;

/// # Safety
/// Both arguments must be valid, immutable NUL-terminated UTF-8 buffers for this call.
/// Pass a non-null result to vault_free exactly once after copying it.
#[no_mangle]
pub unsafe extern "C" fn vault_request(root: *const c_char, input: *const c_char) -> *mut c_char {
    if root.is_null() || input.is_null() {
        return ptr::null_mut();
    }
    catch_unwind(|| {
        // SAFETY: Dart retains both strings until this synchronous call returns.
        let (root, input) = unsafe { (CStr::from_ptr(root), CStr::from_ptr(input)) };
        let value = match client(Path::new(root.to_str().ok()?), input.to_bytes()) {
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
