//! IOKit receipt-validation identity; no network configuration is changed.
use std::ffi::{CString, c_void};
#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IOBSDNameMatching(port: u32, options: u32, name: *const i8) -> *const c_void;
    fn IOServiceGetMatchingService(port: u32, matching: *const c_void) -> u32;
    fn IORegistryEntrySearchCFProperty(
        entry: u32,
        plane: *const i8,
        key: *const c_void,
        allocator: *const c_void,
        options: u32,
    ) -> *const c_void;
    fn IOObjectRelease(object: u32) -> i32;
}
#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFStringCreateWithCString(
        allocator: *const c_void,
        text: *const i8,
        encoding: u32,
    ) -> *const c_void;
    fn CFRelease(object: *const c_void);
    fn CFGetTypeID(object: *const c_void) -> usize;
    fn CFDataGetTypeID() -> usize;
    fn CFDataGetLength(object: *const c_void) -> isize;
    fn CFDataGetBytePtr(object: *const c_void) -> *const u8;
}
pub(super) fn hardware(name: &str) -> Option<[u8; 6]> {
    let name = CString::new(name).ok()?;
    // SAFETY: system functions use their documented C ABI; all CF objects
    // are checked before use and released after copying the six-byte result.
    unsafe {
        let matching = IOBSDNameMatching(0, 0, name.as_ptr());
        if matching.is_null() {
            return None;
        }
        let service = IOServiceGetMatchingService(0, matching);
        if service == 0 {
            return None;
        }
        let key = CFStringCreateWithCString(std::ptr::null(), c"IOMACAddress".as_ptr(), 0x08000100);
        if key.is_null() {
            IOObjectRelease(service);
            return None;
        }
        let property = IORegistryEntrySearchCFProperty(
            service,
            c"IOService".as_ptr(),
            key,
            std::ptr::null(),
            3,
        );
        CFRelease(key);
        IOObjectRelease(service);
        if property.is_null() {
            return None;
        }
        let result = if CFGetTypeID(property) == CFDataGetTypeID() && CFDataGetLength(property) == 6
        {
            let bytes = CFDataGetBytePtr(property);
            if bytes.is_null() {
                None
            } else {
                Some(std::slice::from_raw_parts(bytes, 6).try_into().unwrap())
            }
        } else {
            None
        };
        CFRelease(property);
        result
    }
}
