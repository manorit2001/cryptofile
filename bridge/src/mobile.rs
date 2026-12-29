use std::{
    ffi::{c_char, CStr},
    io,
    path::{Path, PathBuf},
    sync::OnceLock,
};

static CHECKPOINTS: OnceLock<PathBuf> = OnceLock::new();

/// # Safety
/// Flutter supplies its application support directory as a live NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn vault_configure_mobile(directory: *const c_char) -> bool {
    std::panic::catch_unwind(|| {
        if directory.is_null() {
            return false;
        }
        // SAFETY: the caller keeps the string alive for this call.
        let Ok(path) = unsafe { CStr::from_ptr(directory) }.to_str() else {
            return false;
        };
        let support = Path::new(path);
        if !support.is_absolute() || !support.is_dir() {
            return false;
        }
        let Ok(support) = support.canonicalize() else {
            return false;
        };
        let base = support.join("checkpoints-v2");
        CHECKPOINTS.get_or_init(|| base.clone()) == &base
    })
    .unwrap_or(false)
}

pub(super) fn checkpoints() -> io::Result<PathBuf> {
    let base = CHECKPOINTS.get().ok_or(io::ErrorKind::NotConnected)?;
    match base.symlink_metadata() {
        Ok(meta) if !meta.is_dir() => Err(io::ErrorKind::InvalidInput.into()),
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(base.clone()),
    }
}

#[cfg(test)]
#[test]
fn mobile_checkpoints_require_fixed_app_support() {
    use std::ffi::CString;
    let configure = |path: &Path| {
        let path = CString::new(path.to_str().unwrap()).unwrap();
        unsafe { vault_configure_mobile(path.as_ptr()) }
    };
    assert!(!configure(Path::new(".")));
    assert!(checkpoints().is_err());
    let support = std::env::temp_dir().join(format!("vault-mobile-{}", std::process::id()));
    std::fs::create_dir(&support).unwrap();
    let support = support.canonicalize().unwrap();
    assert!(configure(&support));
    assert!(configure(&support));
    assert!(!configure(support.parent().unwrap()));
    let expected = support.join("checkpoints-v2");
    assert_eq!(checkpoints().unwrap(), expected);
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&support, &expected).unwrap();
        assert!(checkpoints().is_err());
        std::fs::remove_file(&expected).unwrap();
    }
    std::fs::remove_dir(support).unwrap();
}
