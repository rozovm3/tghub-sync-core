//! C ABI of the TGHub Sync client core. Every symbol starts with `tgsync_`; the header is `include/tghub_sync.h`.
//! Functions here never panic across the boundary: they take no pointers yet and call only non-panicking code.

/// Version of the C ABI. A client refuses a core whose ABI it does not know.
pub const ABI_VERSION: u32 = 1;

static VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "\0");

/// ABI version (`TGSYNC_ABI_VERSION` in the header).
#[unsafe(no_mangle)]
pub extern "C" fn tgsync_abi_version() -> u32 {
    ABI_VERSION
}

/// Core version as a static NUL-terminated UTF-8 string; the caller must not free it.
#[unsafe(no_mangle)]
pub extern "C" fn tgsync_version() -> *const core::ffi::c_char {
    VERSION.as_ptr().cast()
}

/// Known-answer self-test: 0 if every vector passed, otherwise the number of the first failure.
#[unsafe(no_mangle)]
pub extern "C" fn tgsync_selftest() -> i32 {
    match tghub_sync_core::selftest::run() {
        None => 0,
        Some(failure) => failure as i32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi() {
        assert_eq!(tgsync_abi_version(), 1);
        assert_eq!(tgsync_selftest(), 0);
        let version = unsafe { core::ffi::CStr::from_ptr(tgsync_version()) };
        assert_eq!(version.to_str().unwrap(), tghub_sync_core::VERSION);
    }
}
