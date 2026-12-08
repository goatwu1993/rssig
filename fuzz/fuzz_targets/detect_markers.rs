//! Format detection's single-pass text-marker scan against the per-marker
//! scans it replaced (LIMIT-T014), through the engine's fuzzing-only
//! `fuzz_detect_markers`: the engine panics unless both find the same markers
//! and detection without a filename classifies as the old scans did.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    rssig_engine::fuzz_detect_markers(data);
});
