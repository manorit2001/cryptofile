use std::ffi::{c_char, c_void};

#[link(name = "IOKit", kind = "framework")]
extern "C" {
    fn IOPSCopyPowerSourcesInfo() -> *const c_void;
    fn IOPSGetProvidingPowerSourceType(info: *const c_void) -> *const c_void;
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFRelease(value: *const c_void);
    fn CFStringGetCString(
        string: *const c_void,
        buffer: *mut c_char,
        capacity: isize,
        encoding: u32,
    ) -> u8;
}

pub(crate) fn on_ac_power() -> bool {
    const UTF8: u32 = 0x0800_0100;
    let mut value = [0u8; b"AC Power\0".len()];
    // SAFETY: The copied info is owned until CFRelease. The source string is borrowed
    // and read only while info is live, and the buffer is writable for its full length.
    unsafe {
        let info = IOPSCopyPowerSourcesInfo();
        if info.is_null() {
            return false;
        }
        let source = IOPSGetProvidingPowerSourceType(info);
        let success = !source.is_null()
            && CFStringGetCString(
                source,
                value.as_mut_ptr().cast(),
                value.len() as isize,
                UTF8,
            ) != 0;
        CFRelease(info);
        success && &value == b"AC Power\0"
    }
}
