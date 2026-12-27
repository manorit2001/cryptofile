//! Drive refresh tokens in the unlocked default Secret Service collection.
//!
//! libsecret may show an OS confirmation for an explicitly requested save or
//! delete if the collection changes state after the lock check. We never ask it
//! to unlock a collection, and searches do not use the unlock flag.
use std::{
    ffi::{c_char, c_int, c_void, CStr, CString},
    io, ptr,
};
use zeroize::Zeroizing;

type P = *mut c_void;
type Error = *mut c_void;
const MAX_SECRET: usize = 1024 * 1024;
const SEARCH_ALL: c_int = 1 << 1;
const REPLACE: c_int = 1 << 1;

#[link(name = "dl")]
extern "C" {
    fn dlopen(name: *const c_char, flags: c_int) -> P;
    fn dlsym(handle: P, name: *const c_char) -> P;
    fn dlclose(handle: P) -> c_int;
}

#[repr(C)]
struct List {
    data: P,
    next: *mut List,
    prev: *mut List,
}

struct Api {
    handle: P,
    service: unsafe extern "C" fn(c_int, P, *mut Error) -> P,
    collection: unsafe extern "C" fn(P, *const c_char, c_int, P, *mut Error) -> P,
    locked: unsafe extern "C" fn(P) -> c_int,
    item_locked: unsafe extern "C" fn(P) -> c_int,
    search: unsafe extern "C" fn(P, P, P, c_int, P, *mut Error) -> *mut List,
    create: unsafe extern "C" fn(P, P, P, *const c_char, P, c_int, P, *mut Error) -> P,
    delete: unsafe extern "C" fn(P, P, *mut Error) -> c_int,
    load: unsafe extern "C" fn(P, P, *mut Error) -> c_int,
    get_secret: unsafe extern "C" fn(P) -> P,
    value_new: unsafe extern "C" fn(*const c_char, isize, *const c_char) -> P,
    value_get: unsafe extern "C" fn(P, *mut usize) -> *const u8,
    value_unref: unsafe extern "C" fn(P),
    hash_new: unsafe extern "C" fn(P, P) -> P,
    hash_insert: unsafe extern "C" fn(P, P, P) -> c_int,
    hash_unref: unsafe extern "C" fn(P),
    str_hash: P,
    str_equal: P,
    unref: unsafe extern "C" fn(P),
    list_free: unsafe extern "C" fn(*mut List),
    error_free: unsafe extern "C" fn(Error),
}
impl Api {
    fn open() -> io::Result<Self> {
        unsafe {
            // GObject retains registered types, so libsecret must not be unloaded.
            let handle = dlopen(c"libsecret-1.so.0".as_ptr(), 2 | 0x1000);
            if handle.is_null() {
                return Err(io::ErrorKind::Unsupported.into());
            }
            macro_rules! symbol_ptr {
                ($name:literal) => {{
                    let p = dlsym(handle, concat!($name, "\0").as_ptr().cast());
                    if p.is_null() {
                        dlclose(handle);
                        return Err(io::ErrorKind::Unsupported.into());
                    }
                    p
                }};
            }
            macro_rules! sym {
                ($name:literal) => {{
                    // Each destination signature is declared once in Api.
                    #[allow(clippy::missing_transmute_annotations)]
                    let function = std::mem::transmute(symbol_ptr!($name));
                    function
                }};
            }
            Ok(Self {
                handle,
                service: sym!("secret_service_get_sync"),
                collection: sym!("secret_collection_for_alias_sync"),
                locked: sym!("secret_collection_get_locked"),
                item_locked: sym!("secret_item_get_locked"),
                search: sym!("secret_collection_search_sync"),
                create: sym!("secret_item_create_sync"),
                delete: sym!("secret_item_delete_sync"),
                load: sym!("secret_item_load_secret_sync"),
                get_secret: sym!("secret_item_get_secret"),
                value_new: sym!("secret_value_new"),
                value_get: sym!("secret_value_get"),
                value_unref: sym!("secret_value_unref"),
                hash_new: sym!("g_hash_table_new"),
                hash_insert: sym!("g_hash_table_insert"),
                hash_unref: sym!("g_hash_table_unref"),
                str_hash: symbol_ptr!("g_str_hash"),
                str_equal: symbol_ptr!("g_str_equal"),
                unref: sym!("g_object_unref"),
                list_free: sym!("g_list_free"),
                error_free: sym!("g_error_free"),
            })
        }
    }
    unsafe fn check(&self, error: Error) -> io::Result<()> {
        if error.is_null() {
            Ok(())
        } else {
            unsafe { (self.error_free)(error) };
            Err(io::Error::other("Secret Service operation failed"))
        }
    }
}
impl Drop for Api {
    fn drop(&mut self) {
        unsafe {
            dlclose(self.handle);
        }
    }
}

struct Object<'a> {
    api: &'a Api,
    ptr: P,
}
impl Drop for Object<'_> {
    fn drop(&mut self) {
        unsafe { (self.api.unref)(self.ptr) }
    }
}
struct Table<'a> {
    api: &'a Api,
    ptr: P,
}
impl Drop for Table<'_> {
    fn drop(&mut self) {
        unsafe { (self.api.hash_unref)(self.ptr) }
    }
}
struct Items<'a> {
    api: &'a Api,
    ptr: *mut List,
}
impl Drop for Items<'_> {
    fn drop(&mut self) {
        unsafe {
            let mut p = self.ptr;
            while !p.is_null() {
                (self.api.unref)((*p).data);
                p = (*p).next;
            }
            (self.api.list_free)(self.ptr);
        }
    }
}
struct Value<'a> {
    api: &'a Api,
    ptr: P,
}
impl Drop for Value<'_> {
    fn drop(&mut self) {
        unsafe { (self.api.value_unref)(self.ptr) }
    }
}

fn valid_name(name: &str) -> bool {
    name.len() == 71
        && name.starts_with("google-")
        && name.as_bytes()[7..]
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

struct Store<'a> {
    api: &'a Api,
    collection: Object<'a>,
}
impl<'a> Store<'a> {
    fn open(api: &'a Api) -> io::Result<Self> {
        unsafe {
            let mut error = ptr::null_mut();
            let service = (api.service)(0, ptr::null_mut(), &mut error);
            api.check(error)?;
            if service.is_null() {
                return Err(io::ErrorKind::NotConnected.into());
            }
            let service = Object { api, ptr: service };
            let collection = (api.collection)(
                service.ptr,
                c"default".as_ptr(),
                0,
                ptr::null_mut(),
                &mut error,
            );
            api.check(error)?;
            if collection.is_null() {
                return Err(io::ErrorKind::NotFound.into());
            }
            let store = Self {
                api,
                collection: Object {
                    api,
                    ptr: collection,
                },
            };
            store.check_locked()?;
            Ok(store)
        }
    }
    fn check_locked(&self) -> io::Result<()> {
        if unsafe { (self.api.locked)(self.collection.ptr) } != 0 {
            Err(io::ErrorKind::PermissionDenied.into())
        } else {
            Ok(())
        }
    }
    fn attributes(&self, name: &CStr) -> Table<'a> {
        unsafe {
            let table = Table {
                api: self.api,
                ptr: (self.api.hash_new)(self.api.str_hash, self.api.str_equal),
            };
            (self.api.hash_insert)(
                table.ptr,
                c"application".as_ptr().cast_mut().cast(),
                c"cryptofile-drive-v1".as_ptr().cast_mut().cast(),
            );
            (self.api.hash_insert)(
                table.ptr,
                c"slot".as_ptr().cast_mut().cast(),
                name.as_ptr().cast_mut().cast(),
            );
            table
        }
    }
    fn search(&self, attrs: &Table<'_>) -> io::Result<Items<'a>> {
        unsafe {
            self.check_locked()?;
            let mut error = ptr::null_mut();
            let list = (self.api.search)(
                self.collection.ptr,
                ptr::null_mut(),
                attrs.ptr,
                SEARCH_ALL,
                ptr::null_mut(),
                &mut error,
            );
            let items = Items {
                api: self.api,
                ptr: list,
            };
            self.api.check(error)?;
            self.check_locked()?;
            let mut p = list;
            let mut count = 0;
            while !p.is_null() {
                count += 1;
                if count > 1 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "duplicate Drive credentials",
                    ));
                }
                if (self.api.item_locked)((*p).data) != 0 {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                p = (*p).next;
            }
            Ok(items)
        }
    }
}

pub(crate) fn available() -> bool {
    Api::open()
        .and_then(|api| Store::open(&api).map(|_| ()))
        .is_ok()
}
pub(crate) struct LinuxDrive;
impl vault_core::client::Custody for LinuxDrive {
    fn drive_available(&self) -> bool {
        available()
    }
    fn load(&self, name: &str) -> io::Result<Zeroizing<Vec<u8>>> {
        if !valid_name(name) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let api = Api::open()?;
        let store = Store::open(&api)?;
        let name = CString::new(name).map_err(|_| io::ErrorKind::InvalidInput)?;
        let attrs = store.attributes(&name);
        let items = store.search(&attrs)?;
        if items.ptr.is_null() {
            return Err(io::ErrorKind::NotFound.into());
        }
        unsafe {
            let item = (*items.ptr).data;
            store.check_locked()?;
            if (api.item_locked)(item) != 0 {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let mut error = ptr::null_mut();
            let ok = (api.load)(item, ptr::null_mut(), &mut error);
            api.check(error)?;
            if ok == 0 {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let value = (api.get_secret)(item);
            if value.is_null() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let value = Value {
                api: &api,
                ptr: value,
            };
            let mut len = 0;
            let data = (api.value_get)(value.ptr, &mut len);
            if data.is_null() || len > MAX_SECRET {
                return Err(io::ErrorKind::InvalidData.into());
            }
            Ok(Zeroizing::new(
                std::slice::from_raw_parts(data, len).to_vec(),
            ))
        }
    }
    fn save(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        if !valid_name(name) || bytes.len() > MAX_SECRET {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let api = Api::open()?;
        let store = Store::open(&api)?;
        let name = CString::new(name).map_err(|_| io::ErrorKind::InvalidInput)?;
        let attrs = store.attributes(&name);
        let _items = store.search(&attrs)?;
        store.check_locked()?;
        unsafe {
            let value = (api.value_new)(
                bytes.as_ptr().cast(),
                bytes.len() as isize,
                c"application/octet-stream".as_ptr(),
            );
            if value.is_null() {
                return Err(io::ErrorKind::OutOfMemory.into());
            }
            let value = Value {
                api: &api,
                ptr: value,
            };
            let mut error = ptr::null_mut();
            let item = (api.create)(
                store.collection.ptr,
                ptr::null_mut(),
                attrs.ptr,
                c"Cryptofile Drive refresh token".as_ptr(),
                value.ptr,
                REPLACE,
                ptr::null_mut(),
                &mut error,
            );
            api.check(error)?;
            if item.is_null() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            (api.unref)(item);
            Ok(())
        }
    }
    fn remove(&self, name: &str) -> io::Result<()> {
        if !valid_name(name) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let api = Api::open()?;
        let store = Store::open(&api)?;
        let name = CString::new(name).map_err(|_| io::ErrorKind::InvalidInput)?;
        let attrs = store.attributes(&name);
        let items = store.search(&attrs)?;
        if items.ptr.is_null() {
            return Err(io::ErrorKind::NotFound.into());
        }
        store.check_locked()?;
        unsafe {
            let item = (*items.ptr).data;
            if (api.item_locked)(item) != 0 {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let mut error = ptr::null_mut();
            let ok = (api.delete)(item, ptr::null_mut(), &mut error);
            api.check(error)?;
            if ok == 0 {
                Err(io::ErrorKind::PermissionDenied.into())
            } else {
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_core::client::Custody;
    #[test]
    fn rejects_non_drive_slots_before_accessing_service() {
        for name in ["", "google-x", "google-ABC", "other", "../secret"] {
            assert_eq!(
                LinuxDrive.load(name).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
            assert_eq!(
                LinuxDrive.save(name, b"token").unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
            assert_eq!(
                LinuxDrive.remove(name).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        assert!(valid_name(&format!("google-{}", "a0".repeat(32))));
    }
    #[test]
    fn rejects_oversized_secrets_before_accessing_service() {
        let name = format!("google-{}", "a".repeat(64));
        assert_eq!(
            LinuxDrive
                .save(&name, &vec![0; MAX_SECRET + 1])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    #[test]
    fn isolated_service_roundtrip_and_locked() -> io::Result<()> {
        if std::env::var_os("CRYPTOFILE_TEST_SECRET_SERVICE").is_none() {
            return Ok(());
        }
        let name = format!("google-{}", "b".repeat(64));
        assert!(available());
        assert_eq!(
            LinuxDrive.load(&name).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        LinuxDrive.save(&name, b"first\0token")?;
        assert_eq!(&*LinuxDrive.load(&name)?, b"first\0token");
        LinuxDrive.save(&name, b"replacement")?;
        assert_eq!(&*LinuxDrive.load(&name)?, b"replacement");
        LinuxDrive.remove(&name)?;
        assert_eq!(
            LinuxDrive.load(&name).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        LinuxDrive.save(&name, b"locked")?;
        let api = Api::open()?;
        let store = Store::open(&api)?;
        unsafe {
            let lock_ptr = dlsym(api.handle, c"secret_service_lock_sync".as_ptr());
            assert!(!lock_ptr.is_null());
            let lock: unsafe extern "C" fn(P, *mut List, P, *mut *mut List, *mut Error) -> c_int =
                std::mem::transmute(lock_ptr);
            let mut error = ptr::null_mut();
            let service = (api.service)(0, ptr::null_mut(), &mut error);
            api.check(error)?;
            assert!(!service.is_null());
            let service = Object {
                api: &api,
                ptr: service,
            };
            let mut list = List {
                data: store.collection.ptr,
                next: ptr::null_mut(),
                prev: ptr::null_mut(),
            };
            assert_eq!(
                lock(
                    service.ptr,
                    &mut list,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut error
                ),
                1
            );
            api.check(error)?;
        }
        assert!(!available());
        assert!(LinuxDrive.load(&name).is_err());
        assert!(LinuxDrive.save(&name, b"no").is_err());
        assert!(LinuxDrive.remove(&name).is_err());
        Ok(())
    }
    #[test]
    fn isolated_missing_service_fails_closed() {
        if std::env::var_os("CRYPTOFILE_TEST_NO_SECRET_SERVICE").is_none() {
            return;
        }
        let name = format!("google-{}", "c".repeat(64));
        assert!(!available());
        assert!(LinuxDrive.load(&name).is_err());
        assert!(LinuxDrive.save(&name, b"token").is_err());
        assert!(LinuxDrive.remove(&name).is_err());
    }
}
