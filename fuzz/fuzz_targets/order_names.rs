//! The walk that puts the attributes of a distinguished name in DER order
//! before they are decoded (LIMIT-T051, `engine/src/set_order.rs`), through
//! the engine's fuzzing-only `fuzz_order_names`: the engine panics unless
//! the engine reads the input, taken for each kind of encoding that holds a
//! name, and each extension of a certificate or CRL it decodes as, the same
//! put in order as it was written, one value or one error at one octet, and
//! is given each RDN in the order of its attributes' octets. It panics too
//! unless each extension judged one element at a time is judged as when it is
//! decoded whole (LIMIT-T061), and unless an issuingDistributionPoint and an
//! authorityKeyIdentifier read one name at a time are as decoded whole
//! (LIMIT-T054), and unless x509-cert reads the same but for an OID (PATH-033).
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    rssig_engine::fuzz_order_names(data);
});
