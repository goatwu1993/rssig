//! CMS-023's reader of a cmsAlgorithmProtect value, through the engine's
//! fuzzing-only `fuzz_algorithm_protection`, which the `verify_*` targets reach
//! only after a signature over the value verifies. The input is a digest and a
//! signature AlgorithmIdentifier, then the value. The engine panics unless the
//! value that RFC 6211 makes of the two algorithms names them, so the target
//! needs no seeds.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    rssig_engine::fuzz_algorithm_protection(data);
});
