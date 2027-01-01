//! The test-only CRL differential (CRL-T093) on raw CRL octets:
//! `fuzz_compare_crls` reads the input with rssig's own CRL reader and with
//! webpki 0.103.16's, as given (not re-encoded), and, when the input decodes
//! as a CRL without nextUpdate, again as rssig judges it (its stand-in
//! copy), and panics on any difference in the reading or the report it
//! gives but the predicted differences (CRL-T094, CRL-060, CRL-067, CRL-056,
//! CRL-071, CRL-076, CRL-006, CRL-077). Seeded from every committed CRL fixture.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    rssig_engine::fuzz_compare_crls(data);
});
