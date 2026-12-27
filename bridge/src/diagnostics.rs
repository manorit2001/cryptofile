//! Only compiled-in event names can cross from Dart into the native log.
use std::ffi::{c_char, CStr, CString};
use std::panic::catch_unwind;
use vault_core::diagnostics;

fn flutter_event(input: &[u8]) -> Option<&'static str> {
    include_str!("flutter_events.txt")
        .lines()
        .find(|name| !name.is_empty() && name.as_bytes() == input)
}

/// # Safety
/// `name` must be null or a valid NUL-terminated string for this call.
#[no_mangle]
pub unsafe extern "C" fn vault_diagnostics_event(name: *const c_char) {
    if !name.is_null() {
        let _ = catch_unwind(|| {
            // SAFETY: the caller retains the buffer until this call returns.
            if let Some(event) = flutter_event(unsafe { CStr::from_ptr(name) }.to_bytes()) {
                diagnostics::event("flutter", event, None);
            }
        });
    }
}

/// # Safety
/// On mobile `directory` must be null or the app support path as a NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn vault_diagnostics_configure(_directory: *const c_char) {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    if !_directory.is_null() {
        let _ = catch_unwind(|| {
            // SAFETY: Flutter owns this string for the duration of the call.
            if let Ok(path) = unsafe { CStr::from_ptr(_directory) }.to_str() {
                if let Ok(base) = std::path::Path::new(path).canonicalize() {
                    diagnostics::configure(&base.join("diagnostics"));
                }
            }
        });
    }
}

/// Return an owned report. Release non-null results with `vault_free`.
#[no_mangle]
pub extern "C" fn vault_diagnostics_read() -> *mut c_char {
    catch_unwind(|| CString::new(diagnostics::read()).ok())
        .ok()
        .flatten()
        .map_or(std::ptr::null_mut(), CString::into_raw)
}

#[no_mangle]
pub extern "C" fn vault_diagnostics_clear() {
    let _ = catch_unwind(diagnostics::clear);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_known_flutter_events_can_reach_the_log() {
        let events = include_str!("flutter_events.txt");
        assert!(!events.trim().is_empty());
        for event in events.lines() {
            assert_eq!(flutter_event(event.as_bytes()), Some(event));
            assert!(event
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)));
        }
        for value in [
            "",
            "secret",
            "unknown\napp.start",
            "vault.open /private/path",
            "token=abc",
        ] {
            assert!(flutter_event(value.as_bytes()).is_none());
        }
    }
}
