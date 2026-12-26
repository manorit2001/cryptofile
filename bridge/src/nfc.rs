//! libfido2 handles ISO 7816 chaining, applet selection and CTAP2. Platform
//! readers exchange a whole APDU synchronously, while libfido2 splits write/read.
use zeroize::Zeroizing;

#[derive(Default)]
struct Reply(Option<Zeroizing<Vec<u8>>>);
impl Reply {
    fn exchange(&mut self, command: &[u8], send: impl FnOnce(&[u8], &mut [u8]) -> i32) -> i32 {
        if self.0.take().is_some() || !(4..=261).contains(&command.len()) {
            return -1;
        }
        let mut bytes = Zeroizing::new(vec![0; 258]);
        let n = send(command, &mut bytes);
        if !(2..=258).contains(&n) {
            return -1;
        }
        bytes.truncate(n as usize);
        // CTAP errors are carried in CBOR. Only successful or chained ISO
        // responses may reach libfido2, which strips the final status word.
        if !matches!(bytes.as_slice(), [.., 0x90, 0] | [.., 0x61, _]) {
            return -1;
        }
        self.0 = Some(bytes);
        command.len() as i32
    }
    fn read(&mut self, out: &mut [u8]) -> i32 {
        let Some(bytes) = self.0.take() else {
            return -1;
        };
        let Some(dest) = out.get_mut(..bytes.len()) else {
            return -1;
        };
        dest.copy_from_slice(&bytes);
        bytes.len() as i32
    }
}
#[cfg(all(feature = "ctap2", any(target_os = "android", target_os = "ios")))]
pub use platform::*;
#[cfg(all(feature = "ctap2", any(target_os = "android", target_os = "ios")))]
mod platform {
    use super::*;
    use std::{
        ffi::{c_char, c_void, CString},
        io,
        sync::{Mutex, MutexGuard},
    };
    type Handle = *mut c_void;
    #[repr(C)]
    struct Io {
        open: extern "C" fn(*const c_char) -> Handle,
        close: unsafe extern "C" fn(Handle),
        read: unsafe extern "C" fn(Handle, *mut u8, usize, i32) -> i32,
        write: unsafe extern "C" fn(Handle, *const u8, usize) -> i32,
    }
    #[repr(C)]
    struct Transport {
        rx: unsafe extern "C" fn(Handle, u8, *mut u8, usize, i32) -> i32,
        tx: unsafe extern "C" fn(Handle, u8, *const u8, usize) -> i32,
    }
    extern "C" {
        fn fido_dev_set_io_functions(dev: Handle, io: *const Io) -> i32;
        fn fido_dev_set_transport_functions(dev: Handle, tr: *const Transport) -> i32;
        fn fido_nfc_tx(dev: Handle, cmd: u8, data: *const u8, len: usize) -> i32;
        fn fido_nfc_rx(dev: Handle, cmd: u8, data: *mut u8, len: usize, ms: i32) -> i32;
        fn vault_nfc_available() -> i32;
        fn vault_nfc_open(prompt: *const c_char, out: *mut u8) -> i32;
        fn vault_nfc_exchange(input: *const u8, len: i32, out: *mut u8, capacity: i32) -> i32;
        fn vault_nfc_close();
    }
    #[cfg(target_os = "android")]
    #[no_mangle]
    pub unsafe extern "C" fn JNI_OnLoad(vm: Handle, _reserved: Handle) -> i32 {
        extern "C" {
            fn vault_nfc_init(vm: Handle) -> i32;
        }
        unsafe { vault_nfc_init(vm) }
    }
    pub fn available() -> bool {
        unsafe { vault_nfc_available() == 1 }
    }
    pub fn cancel() {
        unsafe { vault_nfc_close() }
    }
    pub struct Session {
        _guard: MutexGuard<'static, ()>,
    }
    impl Session {
        pub fn acquire() -> io::Result<Self> {
            static ACTIVE: Mutex<()> = Mutex::new(());
            Ok(Self {
                _guard: ACTIVE.try_lock().map_err(|_| io::ErrorKind::WouldBlock)?,
            })
        }
    }
    impl Drop for Session {
        fn drop(&mut self) {
            cancel()
        }
    }
    pub fn open(prompt: &str) -> io::Result<(CString, Zeroizing<Vec<u8>>)> {
        let prompt = CString::new(prompt)?;
        let mut pin = Zeroizing::new(vec![0; 64]);
        let n = unsafe { vault_nfc_open(prompt.as_ptr(), pin.as_mut_ptr()) };
        if !(4..=63).contains(&n) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        pin.truncate(n as usize);
        Ok((c"mobile".into(), pin))
    }
    extern "C" fn start(_: *const c_char) -> Handle {
        Box::into_raw(Box::<Reply>::default()).cast()
    }
    // libfido2 owns one reply buffer from successful open until close. It calls
    // these callbacks synchronously on the one thread operating the device.
    unsafe extern "C" fn close(handle: Handle) {
        unsafe { drop(Box::from_raw(handle.cast::<Reply>())) };
        cancel();
    }
    unsafe extern "C" fn write(handle: Handle, input: *const u8, n: usize) -> i32 {
        if input.is_null() || n > 261 {
            return -1;
        }
        unsafe {
            (&mut *handle.cast::<Reply>()).exchange(
                std::slice::from_raw_parts(input, n),
                |cmd, out| {
                    vault_nfc_exchange(
                        cmd.as_ptr(),
                        cmd.len() as i32,
                        out.as_mut_ptr(),
                        out.len() as i32,
                    )
                },
            )
        }
    }
    unsafe extern "C" fn read(handle: Handle, out: *mut u8, n: usize, _ms: i32) -> i32 {
        if out.is_null() {
            return -1;
        }
        unsafe { (&mut *handle.cast::<Reply>()).read(std::slice::from_raw_parts_mut(out, n)) }
    }
    pub unsafe fn configure(dev: Handle) -> io::Result<()> {
        let io = Io {
            open: start,
            close,
            read,
            write,
        };
        let transport = Transport {
            rx: fido_nfc_rx,
            tx: fido_nfc_tx,
        };
        // Both setters copy their callback tables into the unopened device.
        if unsafe {
            fido_dev_set_io_functions(dev, &io) != 0
                || fido_dev_set_transport_functions(dev, &transport) != 0
        } {
            return Err(io::ErrorKind::Unsupported.into());
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn apdu_status_is_preserved_once_and_errors_discard_stale_data() {
        let mut reply = Reply::default();
        let cmd = [0x80, 0x10, 0, 0, 1, 4, 0];
        let send = |input: &[u8], out: &mut [u8]| {
            assert_eq!(input, cmd);
            out[..3].copy_from_slice(&[1, 0x61, 2]);
            3
        };
        let mut out = [0; 3];
        assert_eq!(reply.exchange(&cmd, send), 7);
        assert_eq!(reply.read(&mut out), 3);
        assert_eq!(out, [1, 0x61, 2]);
        assert_eq!(reply.read(&mut out), -1);
        for status in [[0x6a, 0x82], [0x69, 0x85], [0x90, 1]] {
            assert_eq!(
                reply.exchange(&cmd, |_, out| {
                    out[..2].copy_from_slice(&status);
                    2
                }),
                -1
            );
        }
        assert_eq!(
            reply.exchange(&cmd, |_, out| {
                out[..2].copy_from_slice(&[0x90, 0]);
                2
            }),
            7
        );
        assert_eq!(reply.read(&mut out), 2);
        assert_eq!(&out[..2], &[0x90, 0]);
        for n in [-1, 0, 1, 259] {
            assert_eq!(reply.exchange(&cmd, |_, _| n), -1);
        }
        assert_eq!(reply.exchange(&cmd, send), 7);
        assert_eq!(reply.read(&mut out[..2]), -1);
        assert_eq!(reply.read(&mut out), -1);
        assert_eq!(reply.exchange(&cmd, send), 7);
        assert_eq!(reply.exchange(&cmd, send), -1);
        assert_eq!(reply.read(&mut out), -1);
    }
}
