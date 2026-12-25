//! Format detection's single-pass text-marker scan against the per-marker
//! scans it replaced (LIMIT-T014), through the engine's fuzzing-only
//! `fuzz_detect_markers`: the engine panics unless both find the same markers
//! and detection without a filename classifies as the old scans did. Then detection with
//! the input as its own filename, whose extension it reads.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rssig_engine::format::detect;

fuzz_target!(|data: &[u8]| {
    rssig_engine::fuzz_detect_markers(data);
    if let Ok(filename) = core::str::from_utf8(data) {
        let _ = detect(data, Some(filename));
    }
});
