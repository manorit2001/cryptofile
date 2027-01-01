//! Only the isolated journey bridge can use these process-local token slots.
use std::{collections::BTreeMap, io, path::PathBuf, sync::Mutex};
use zeroize::Zeroizing;

pub(super) fn base() -> io::Result<PathBuf> {
    // Android Rust's default temp directory can be outside the app sandbox.
    #[cfg(target_os = "android")]
    return Ok(super::mobile::checkpoints()?
        .parent()
        .and_then(|files| files.parent())
        .ok_or(io::ErrorKind::PermissionDenied)?
        .join("cache"));
    #[cfg(not(target_os = "android"))]
    Ok(std::env::temp_dir())
}

pub(super) struct Tokens;
static SLOTS: Mutex<BTreeMap<String, Zeroizing<Vec<u8>>>> = Mutex::new(BTreeMap::new());

impl vault_core::client::Custody for Tokens {
    fn load(&self, name: &str) -> io::Result<Zeroizing<Vec<u8>>> {
        SLOTS
            .lock()
            .unwrap()
            .get(name)
            .cloned()
            .ok_or(io::ErrorKind::NotFound.into())
    }
    fn save(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        SLOTS
            .lock()
            .unwrap()
            .insert(name.to_owned(), Zeroizing::new(bytes.to_vec()));
        Ok(())
    }
    fn remove(&self, name: &str) -> io::Result<()> {
        SLOTS.lock().unwrap().remove(name);
        Ok(())
    }
}
