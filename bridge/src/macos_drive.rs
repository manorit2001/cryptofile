//! Drive refresh tokens in the current user's default macOS Keychain.
use std::{ffi::c_void, io, ptr};
use vault_core::client::Custody;
use zeroize::Zeroizing;

type Ref = *const c_void;
const SERVICE: &str = "org.cryptofile.drive.refresh-token.v1";
const MAX_SECRET: usize = 8192;

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFRelease(value: Ref);
    fn CFStringCreateWithBytes(
        alloc: Ref,
        bytes: *const u8,
        len: isize,
        encoding: u32,
        external: bool,
    ) -> Ref;
    fn CFDataCreate(alloc: Ref, bytes: *const u8, len: isize) -> Ref;
    fn CFDataGetLength(data: Ref) -> isize;
    fn CFDataGetBytePtr(data: Ref) -> *const u8;
    fn CFGetTypeID(value: Ref) -> usize;
    fn CFDataGetTypeID() -> usize;
    fn CFDictionaryCreateMutable(alloc: Ref, capacity: isize, keys: Ref, values: Ref) -> Ref;
    fn CFDictionarySetValue(dict: Ref, key: Ref, value: Ref);
    fn CFArrayCreate(alloc: Ref, values: *const Ref, count: isize, callbacks: Ref) -> Ref;
    static kCFTypeDictionaryKeyCallBacks: c_void;
    static kCFTypeDictionaryValueCallBacks: c_void;
    static kCFTypeArrayCallBacks: c_void;
    static kCFBooleanTrue: Ref;
}
#[link(name = "Security", kind = "framework")]
extern "C" {
    fn SecKeychainCopyDefault(keychain: *mut Ref) -> i32;
    fn SecKeychainGetStatus(keychain: Ref, status: *mut u32) -> i32;
    fn SecItemCopyMatching(query: Ref, result: *mut Ref) -> i32;
    fn SecItemAdd(attributes: Ref, result: *mut Ref) -> i32;
    fn SecItemDelete(query: Ref) -> i32;
    static kSecClass: Ref;
    static kSecClassGenericPassword: Ref;
    static kSecAttrService: Ref;
    static kSecAttrAccount: Ref;
    static kSecValueData: Ref;
    static kSecReturnData: Ref;
    static kSecUseKeychain: Ref;
    static kSecMatchSearchList: Ref;
    static kSecUseAuthenticationUI: Ref;
    static kSecUseAuthenticationUIFail: Ref;
}

// Owns a Core Foundation object returned by a Create/Copy function.
struct Owned(Ref);
impl Owned {
    fn new(value: Ref) -> io::Result<Self> {
        if value.is_null() {
            Err(io::ErrorKind::Other.into())
        } else {
            Ok(Self(value))
        }
    }
}
impl Drop for Owned {
    fn drop(&mut self) {
        unsafe { CFRelease(self.0) }
    }
}

fn status(code: i32) -> io::Result<()> {
    match code {
        0 => Ok(()),
        -25300 => Err(io::ErrorKind::NotFound.into()), // errSecItemNotFound
        -25299 => Err(io::ErrorKind::AlreadyExists.into()), // errSecDuplicateItem
        -25293 | -25308 | -25291 => Err(io::ErrorKind::PermissionDenied.into()),
        _ => Err(io::Error::other(format!("Keychain error {code}"))),
    }
}

fn keychain() -> io::Result<Owned> {
    let mut keychain = ptr::null();
    status(unsafe { SecKeychainCopyDefault(&mut keychain) })?;
    let keychain = Owned::new(keychain)?;
    let mut flags = 0;
    status(unsafe { SecKeychainGetStatus(keychain.0, &mut flags) })?;
    if flags & 1 == 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(keychain)
}

pub(crate) fn available() -> bool {
    keychain().is_ok()
}

fn string(value: &str) -> io::Result<Owned> {
    Owned::new(unsafe {
        CFStringCreateWithBytes(
            ptr::null(),
            value.as_ptr(),
            value.len() as isize,
            0x08000100,
            false,
        )
    })
}
fn valid_slot(name: &str) -> bool {
    name.strip_prefix("google-").is_some_and(|digest| {
        digest.len() == 64
            && digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn query(name: &str, keychain: &Owned, add: bool) -> io::Result<Owned> {
    if !valid_slot(name) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let service = string(SERVICE)?;
    let account = string(name)?;
    let dict = Owned::new(unsafe {
        CFDictionaryCreateMutable(
            ptr::null(),
            0,
            &kCFTypeDictionaryKeyCallBacks,
            &kCFTypeDictionaryValueCallBacks,
        )
    })?;
    unsafe {
        CFDictionarySetValue(dict.0, kSecClass, kSecClassGenericPassword);
        CFDictionarySetValue(dict.0, kSecAttrService, service.0);
        CFDictionarySetValue(dict.0, kSecAttrAccount, account.0);
        CFDictionarySetValue(dict.0, kSecUseAuthenticationUI, kSecUseAuthenticationUIFail);
        if add {
            CFDictionarySetValue(dict.0, kSecUseKeychain, keychain.0);
        } else {
            let search = Owned::new(CFArrayCreate(
                ptr::null(),
                &keychain.0,
                1,
                &kCFTypeArrayCallBacks,
            ))?;
            CFDictionarySetValue(dict.0, kSecMatchSearchList, search.0);
        }
    }
    Ok(dict)
}

pub(crate) struct MacDrive;
impl Custody for MacDrive {
    fn drive_available(&self) -> bool {
        available()
    }

    fn load(&self, name: &str) -> io::Result<Zeroizing<Vec<u8>>> {
        let keychain = keychain()?;
        let dict = query(name, &keychain, false)?;
        unsafe {
            CFDictionarySetValue(dict.0, kSecReturnData, kCFBooleanTrue);
        }
        let mut result = ptr::null();
        status(unsafe { SecItemCopyMatching(dict.0, &mut result) })?;
        let result = Owned::new(result)?;
        unsafe {
            if CFGetTypeID(result.0) != CFDataGetTypeID() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let len = CFDataGetLength(result.0);
            if len <= 0 || len as usize > MAX_SECRET {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let bytes = CFDataGetBytePtr(result.0);
            if bytes.is_null() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            Ok(Zeroizing::new(
                std::slice::from_raw_parts(bytes, len as usize).to_vec(),
            ))
        }
    }
    fn save(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        if bytes.is_empty() || bytes.len() > MAX_SECRET {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let keychain = keychain()?;
        let dict = query(name, &keychain, true)?;
        let data =
            Owned::new(unsafe { CFDataCreate(ptr::null(), bytes.as_ptr(), bytes.len() as isize) })?;
        unsafe {
            CFDictionarySetValue(dict.0, kSecValueData, data.0);
        }
        status(unsafe { SecItemAdd(dict.0, ptr::null_mut()) })
    }
    fn remove(&self, name: &str) -> io::Result<()> {
        let keychain = keychain()?;
        let dict = query(name, &keychain, false)?;
        status(unsafe { SecItemDelete(dict.0) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_drive_slots_and_errors() {
        assert!(valid_slot(&format!("google-{}", "a1".repeat(32))));
        for name in [
            "",
            "google-abc",
            "device-secret",
            &format!("google-{}", "A".repeat(64)),
        ] {
            assert!(!valid_slot(name));
        }
        assert_eq!(status(-25300).unwrap_err().kind(), io::ErrorKind::NotFound);
        assert_eq!(
            status(-25299).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(
            status(-25308).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
    #[test]
    #[ignore = "requires a disposable default Keychain"]
    fn disposable_keychain_entry() {
        assert!(available());
        let id = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let name = format!("google-{:064x}", id ^ u128::from(std::process::id()));
        let store = MacDrive;
        assert_eq!(
            store.load(&name).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        store.save(&name, b"disposable-test-token").unwrap();
        let result = || {
            assert_eq!(&*store.load(&name).unwrap(), b"disposable-test-token");
            assert_eq!(
                store.save(&name, b"different").unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );
        };
        let caught = std::panic::catch_unwind(result);
        store.remove(&name).unwrap();
        assert!(caught.is_ok());
        assert_eq!(
            store.load(&name).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }
}
