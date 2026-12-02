//! The MSIX/AppX manifest Publisher grammar (`fuzz_appx_publisher`) on
//! arbitrary text. `parse_appx` reaches it only through a valid package, so
//! this target feeds it the string directly. The engine asserts that each
//! schema's reading agrees with the comparison's, and that nothing read holds
//! a backslash or passes the length limit.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    rssig_engine::fuzz_appx_publisher(text);
});
