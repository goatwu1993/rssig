//! rssig's own reader of the names of an issuingDistributionPoint and an
//! issuerAltName, asked where x509-cert decodes none or a name is no Unicode
//! text (CRL-T130), and of a CRL entry's certificateIssuer (CRL-016)
//! (`engine/src/trust/written_names.rs`), through the engine's fuzzing-only
//! `fuzz_written_names`: the engine panics unless it gives the names and flags
//! x509-cert gives, for the input taken as each and for each such extension of
//! the certificate or CRL, its entries included, it decodes as, wherever both read the value.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    rssig_engine::fuzz_written_names(data);
});
