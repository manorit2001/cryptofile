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
mod diagnostics;
#[cfg(all(drive_journey, not(target_os = "linux")))]
mod fixture_drive;
#[cfg(target_os = "linux")]
mod linux_drive;
#[cfg(target_os = "macos")]
mod macos_drive;
#[cfg(any(test, target_os = "android", target_os = "ios"))]
mod mobile;
#[cfg(any(
    test,
    all(feature = "ctap2", any(target_os = "android", target_os = "ios"))
))]
mod nfc;
mod passkey;
#[cfg(any(windows, target_os = "linux", target_os = "macos", test))]
mod power;
#[cfg(any(windows, test))]
mod prf;
mod prompt;
use std::sync::atomic::{AtomicU64, Ordering};
static GENERATION: AtomicU64 = AtomicU64::new(1);
#[no_mangle]
pub extern "C" fn vault_generation() -> u64 {
    GENERATION.load(Ordering::SeqCst)
}
#[no_mangle]
pub extern "C" fn vault_lock() {
    GENERATION.fetch_add(1, Ordering::SeqCst);
    prompt::cancel();
    #[cfg(all(feature = "ctap2", any(target_os = "android", target_os = "ios")))]
    nfc::cancel();
    vault_core::client::lock_session();
}
#[cfg_attr(drive_journey, allow(unreachable_code, unused_variables))]
fn client(
    root: &Path,
    input: &[u8],
    generation: u64,
    provider: Option<prompt::Provider>,
) -> std::io::Result<serde_json::Value> {
    let check = || {
        if generation == vault_generation() {
            Ok(())
        } else {
            Err(std::io::ErrorKind::Interrupted.into())
        }
    };
    check()?;
    #[cfg(drive_journey)]
    {
        #[cfg(not(debug_assertions))]
        compile_error!("Drive journey requires a debug build");
        return vault_core::client::drive_journey::dispatch(
            root,
            input,
            #[cfg(not(target_os = "linux"))]
            fixture_drive::base,
            #[cfg(not(target_os = "linux"))]
            &fixture_drive::Tokens,
            #[cfg(target_os = "linux")]
            &linux_drive::LinuxDrive,
            check,
        );
    }
    #[cfg(not(any(
        windows,
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "android"
    )))]
    if provider.is_none() {
        return vault_core::client::dispatch_guarded(root, input, None, None, check);
    }
    #[cfg(windows)]
    let base = std::path::PathBuf::from(
        std::env::var_os("LOCALAPPDATA").ok_or(std::io::ErrorKind::NotFound)?,
    )
    .join("Cryptofile/checkpoints-v2");
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let base = std::env::home_dir()
        .filter(|p| p.is_absolute())
        .ok_or(std::io::ErrorKind::NotFound)?
        .join(".local/state/cryptofile/checkpoints-v2");
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let base = mobile::checkpoints()?;
    #[cfg(not(any(
        windows,
        target_os = "linux",
        target_os = "macos",
        target_os = "android",
        target_os = "ios"
    )))]
    let base = root.parent().unwrap_or(root).join("checkpoints-v2");
    #[allow(unused_mut)]
    let mut host = vault_core::client::HardwareHost {
        direct: None,
        webauthn: None,
        custody: None,
        drive_custody: None,
    };
    #[cfg(target_os = "linux")]
    {
        host.drive_custody = Some(&linux_drive::LinuxDrive);
    }
    #[cfg(target_os = "macos")]
    {
        host.drive_custody = Some(&macos_drive::MacDrive);
    }
    #[cfg(windows)]
    let mut usb = prf::WindowsAuth::default();
    #[cfg(windows)]
    let mut raw = prf::WindowsAuth::ctap2();
    #[cfg(windows)]
    if let Some(provider) = &provider {
        raw.setup_prompts(provider, generation);
    }
    #[cfg(windows)]
    {
        if prf::WindowsAuth::available() {
            host.webauthn = Some(&mut usb);
            host.direct = Some(&mut raw);
        }
        host.custody = Some(&custody::Windows);
    }
    #[cfg(all(target_os = "linux", feature = "ctap2"))]
    let mut select = |prompt: &str| ctap2::desktop::select(prompt, &check);
    #[cfg(all(target_os = "linux", feature = "ctap2"))]
    let mut direct = ctap2::Direct::new(&mut select);
    #[cfg(all(target_os = "linux", feature = "ctap2"))]
    if ctap2::desktop::available() {
        direct.setup = prompt::SetupPrompts::new(provider.as_ref(), generation);
        host.direct = Some(&mut direct);
    }
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    let ac = power::on_ac_power();
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    let ac = false;
    #[cfg(all(feature = "ctap2", any(target_os = "android", target_os = "ios")))]
    let mut session = None;
    #[cfg(all(feature = "ctap2", any(target_os = "android", target_os = "ios")))]
    let mut select = |prompt: &str| {
        if session.is_none() {
            session = Some(nfc::Session::acquire()?);
        }
        check()?;
        let key = nfc::open(prompt)?;
        check()?;
        Ok(key)
    };
    #[cfg(all(feature = "ctap2", any(target_os = "android", target_os = "ios")))]
    let mut direct = ctap2::Direct::new(&mut select);
    #[cfg(all(feature = "ctap2", any(target_os = "android", target_os = "ios")))]
    if nfc::available() {
        direct.setup = prompt::SetupPrompts::new(provider.as_ref(), generation);
        host.direct = Some(&mut direct);
    }
    #[cfg(all(target_os = "linux", feature = "ctap2"))]
    if let Some(provider) = provider.as_ref().filter(|p| p.rp == ctap2::PASSKEY_RP) {
        let mut select = |prompt: &str| ctap2::desktop::select(prompt, &check);
        let mut key = ctap2::Direct::passkey(&mut select);
        key.setup = prompt::SetupPrompts::new(Some(provider), generation);
        let passkeys = host.direct.is_some().then_some((
            ctap2::PASSKEY_RP,
            &mut key as &mut dyn vault_core::repository::Authenticator,
        ));
        return vault_core::client::dispatch_with_passkeys(
            root, input, host, &base, check, ac, passkeys,
        );
    }
    #[cfg(windows)]
    if let Some(provider) = provider.as_ref().filter(|provider| !provider.rp.is_empty()) {
        let mut picker = prf::WindowsAuth::passkey();
        picker.setup_prompts(provider, generation);
        let passkeys = host.direct.is_some().then_some((
            provider.rp.as_str(),
            &mut picker as &mut dyn vault_core::repository::Authenticator,
        ));
        return vault_core::client::dispatch_with_passkeys(
            root, input, host, &base, check, ac, passkeys,
        );
    }
    if let Some(provider) = provider.as_ref().filter(|provider| !provider.rp.is_empty()) {
        let mut exchange = |method: &str, options: &str| {
            check()?;
            let reply = provider.exchange(method, options, generation)?;
            check()?;
            Ok(reply)
        };
        let mut adapter = passkey::Passkey::new(&provider.rp, &provider.origin, &mut exchange);
        // The Linux browser already waits for a click on every WebAuthn operation.
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            adapter.setup = prompt::SetupPrompts::new(Some(provider), generation);
        }
        vault_core::client::dispatch_with_passkeys(
            root,
            input,
            host,
            &base,
            check,
            ac,
            Some((&provider.rp, &mut adapter)),
        )
    } else {
        vault_core::client::dispatch_with_settings(root, input, host, &base, check, ac)
    }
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
    request(root, input, generation, None)
}

fn request(
    root: *const c_char,
    input: *const c_char,
    generation: u64,
    provider: Option<prompt::Provider>,
) -> *mut c_char {
    let request = vault_core::diagnostics::Request::new("ffi");
    if root.is_null() || input.is_null() {
        request.finish(&Err::<(), _>(std::io::ErrorKind::InvalidInput.into()));
        return ptr::null_mut();
    }
    catch_unwind(|| {
        // SAFETY: Dart retains both strings until this synchronous call returns.
        let (root, input) = unsafe { (CStr::from_ptr(root), CStr::from_ptr(input)) };
        let result = client(
            Path::new(root.to_str().ok()?),
            input.to_bytes(),
            generation,
            provider,
        );
        request.finish(&result);
        let value = match result {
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

// Android can kill the test process without running LLVM's exit handler.
#[cfg(all(
    android_coverage,
    debug_assertions,
    target_os = "android",
    target_arch = "x86_64"
))]
#[no_mangle]
pub extern "C" fn vault_flush_coverage() -> i32 {
    unsafe extern "C" {
        fn __llvm_profile_set_filename(path: *const c_char);
        fn __llvm_profile_dump() -> i32;
    }
    // The runtime retains this static string. Never accept a caller-provided path.
    unsafe {
        __llvm_profile_set_filename(
            c"/data/data/org.cryptofile.cryptofile/cache/native.profraw".as_ptr(),
        );
        __llvm_profile_dump()
    }
}
