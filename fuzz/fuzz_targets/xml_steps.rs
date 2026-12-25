//! The steps rssig counts before it lets the XML parser read a package's XML or
//! a `.wsf` (`fuzz_xml_steps`, APPX-015, WSH-010), on arbitrary text. The engine asserts that
//! they are at least what the parser compared, and under any limit all counted or over it.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    rssig_engine::fuzz_xml_steps(text);
});
