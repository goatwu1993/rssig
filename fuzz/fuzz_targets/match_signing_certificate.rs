//! TSA-011's reader of a signingCertificate or signingCertificateV2 value,
//! through the engine's fuzzing-only `fuzz_signing_certificate`, which the
//! `verify_*` targets reach only after a token's signature over the value
//! verifies. The input is a Name, then the value. The engine panics unless the
//! value that RFC 5035 makes of a certificate of that name names it, so the
//! target needs no seeds.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    rssig_engine::fuzz_signing_certificate(data);
});
