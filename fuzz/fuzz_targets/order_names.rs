//! The walk that puts the attributes of a distinguished name in DER order
//! before x509-cert reads them (LIMIT-T051, `engine/src/set_order.rs`), through
//! the engine's fuzzing-only `fuzz_order_names`: the engine panics unless
//! x509-cert reads the input, taken for each kind of encoding that holds a
//! name, and each extension of a certificate or CRL it decodes as, the same
//! put in order as it was written, one value or one error at one octet, and
//! is given each RDN in the order of its attributes' octets.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    rssig_engine::fuzz_order_names(data);
});
