//! Current-user DPAPI storage. Only encrypted bytes reach the filesystem.
use std::{
    ffi::c_void,
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    ptr,
    sync::atomic::{AtomicU64, Ordering},
};
use zeroize::{Zeroize, Zeroizing};

const MAX_SECRET: usize = 1024 * 1024;
const MAX_BLOB: usize = MAX_SECRET + 65536;
const CRYPTPROTECT_UI_FORBIDDEN: u32 = 1;

#[repr(C)]
struct Blob {
    len: u32,
    data: *mut u8,
}

#[link(name = "crypt32")]
extern "system" {
    fn CryptProtectData(
        input: *const Blob,
        description: *const u16,
        entropy: *const Blob,
        reserved: *mut c_void,
        prompt: *mut c_void,
        flags: u32,
        output: *mut Blob,
    ) -> i32;
    fn CryptUnprotectData(
        input: *const Blob,
        description: *mut *mut u16,
        entropy: *const Blob,
        reserved: *mut c_void,
        prompt: *mut c_void,
        flags: u32,
        output: *mut Blob,
    ) -> i32;
}
#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
}

fn dpapi(name: &str, bytes: &[u8], protect: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    let input = Blob {
        len: bytes
            .len()
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidInput)?,
        data: bytes.as_ptr().cast_mut(),
    };
    let entropy = Blob {
        len: name.len() as u32,
        data: name.as_ptr().cast_mut(),
    };
    let mut output = Blob {
        len: 0,
        data: ptr::null_mut(),
    };
    // DPAPI reads both borrowed buffers synchronously and allocates the result with LocalAlloc.
    let ok = unsafe {
        if protect {
            CryptProtectData(
                &input,
                ptr::null(),
                &entropy,
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                ptr::null_mut(),
                &entropy,
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if output.data.is_null() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // On success DPAPI grants exclusive access to exactly len bytes until LocalFree.
    unsafe {
        let buffer = std::slice::from_raw_parts_mut(output.data, output.len as usize);
        let result = Zeroizing::new(buffer.to_vec());
        buffer.zeroize();
        LocalFree(output.data.cast());
        Ok(result)
    }
}

fn filename(name: &str) -> io::Result<String> {
    if !(1..=120).contains(&name.len())
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // Hex preserves case distinctions even on case-insensitive volumes.
    let encoded: String = name.bytes().map(|b| format!("{b:02x}")).collect();
    Ok(format!("key-{encoded}.dpapi"))
}

fn path(name: &str) -> io::Result<PathBuf> {
    let file = filename(name)?;
    let base = PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or(io::ErrorKind::NotFound)?);
    if !base.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(base.join("Cryptofile/custody-v1").join(file))
}

fn publish(path: &Path, encrypted: &[u8], replace: bool) -> io::Result<()> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    fs::create_dir_all(dir)?;
    let (temp, mut file) = loop {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let temp = dir.join(format!("{}.{}.tmp", std::process::id(), id));
        match File::create_new(&temp) {
            Ok(file) => break (temp, file),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };
    let result = (|| {
        file.write_all(encrypted)?;
        file.sync_all()?;
        drop(file);
        if replace {
            return fs::rename(&temp, path);
        }
        // Creating a hard link atomically fails if another writer already published this name.
        fs::hard_link(&temp, path)
    })();
    let _ = fs::remove_file(temp);
    result
}

pub(crate) fn save(name: &str, bytes: &[u8]) -> io::Result<()> {
    write_protected(name, bytes, false)
}
fn write_protected(name: &str, bytes: &[u8], replace: bool) -> io::Result<()> {
    let path = path(name)?;
    if bytes.len() > MAX_SECRET {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // A version byte keeps DPAPI input nonempty even for an empty token.
    let mut payload = Zeroizing::new(Vec::with_capacity(bytes.len() + 1));
    payload.push(1);
    payload.extend_from_slice(bytes);
    let encrypted = dpapi(name, &payload, true)?;
    if encrypted.len() > MAX_BLOB {
        return Err(io::ErrorKind::InvalidData.into());
    }
    publish(&path, &encrypted, replace)
}

pub(crate) fn load(name: &str) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut encrypted = Vec::new();
    File::open(path(name)?)?
        .take(MAX_BLOB as u64 + 1)
        .read_to_end(&mut encrypted)?;
    if encrypted.is_empty() || encrypted.len() > MAX_BLOB {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let payload = dpapi(name, &encrypted, false)?;
    if payload.first() != Some(&1) || payload.len() > MAX_SECRET + 1 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Zeroizing::new(payload[1..].to_vec()))
}

pub(crate) fn remove(name: &str) -> io::Result<()> {
    fs::remove_file(path(name)?)
}

pub struct Windows;
impl vault_core::client::Custody for Windows {
    fn replace_settings(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        write_protected(name, bytes, true)
    }
    fn load(&self, name: &str) -> io::Result<Zeroizing<Vec<u8>>> {
        load(name)
    }
    fn save(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        save(name, bytes)
    }
    fn remove(&self, name: &str) -> io::Result<()> {
        remove(name)
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_single_distinct_components() {
        for name in ["", "../x", "a\\b", "x:y", "a.", "é", &"a".repeat(121)] {
            assert!(filename(name).is_err());
        }
        assert_ne!(filename("A-0_").unwrap(), filename("a-0_").unwrap());
    }

    #[test]
    fn binary_round_trip_and_no_overwrite() -> io::Result<()> {
        for bytes in [&[0xa5; 32][..], &[0, 255, 0, 1], &[]] {
            let name = format!("test-{}-{}", std::process::id(), bytes.len());
            save(&name, bytes)?;
            assert_eq!(
                save(&name, b"other").unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );
            assert_eq!(load(&name)?.as_slice(), bytes);
            write_protected(&name, b"updated", true)?;
            assert_eq!(load(&name)?.as_slice(), b"updated");
            remove(&name)?;
            assert_eq!(load(&name).unwrap_err().kind(), io::ErrorKind::NotFound);
        }
        Ok(())
    }
}
