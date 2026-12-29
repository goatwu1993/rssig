//! The engine's inspection (`inspect::{pe, cms, cab, navx}`) on arbitrary
//! bytes, and the two reports of each signature it reads. Inspection projects
//! untrusted parser values without verifying them, so it must never panic.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rssig_engine::inspect;

fuzz_target!(|data: &[u8]| {
    for inspection in [
        inspect::pe(data),
        inspect::cms(data),
        inspect::cab(data),
        inspect::navx(data),
    ]
    .into_iter()
    .flatten()
    {
        let _ = inspection.report();
        let _ = inspection.report_with_der();
    }
});
