//! The test-only path differential (PATH-T028) on raw chains:
//! `harness::compare_paths_input` runs rssig's own path builder and webpki
//! 0.103.16 on the same certificates, as given (not re-encoded), and panics
//! on any difference in how each reads the signer and the roots, which
//! candidates each offers rssig's check, and how each search ends.
//!
//! The input is a run of DER objects, split by their outer length (at most
//! 24; the rest is one more object): a SEQUENCE is a certificate, the first
//! the signer; a `[0]` holds a root; an OCTET STRING holds control octets
//! (the signature mode, the usage and rssig's check's verdicts); anything
//! else is ignored. The exact format is `harness::compare_paths_input`'s.
//!
//! After the input's own come fixed candidates and roots, the committed
//! `path-*` CAs and the test roots, so a seed of one committed certificate
//! can reach a path. A seed may hold several certificates
//! (`path-chain-leaf-no-eku.der`, a signer then its issuer). Offline, at a
//! fixed time.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rssig_engine::harness::compare_paths_input;

/// A time inside every committed path fixture's validity.
const NOW: u64 = 1_800_000_000;

/// The committed path CAs, offered after the input's candidates.
const CANDIDATES: [&[u8]; 5] = [
    include_bytes!("../../tests/fixtures/path-ca-good-eku.der"),
    include_bytes!("../../tests/fixtures/path-issuer.der"),
    include_bytes!("../../tests/fixtures/path-upper.der"),
    include_bytes!("../../tests/fixtures/path-lower.der"),
    include_bytes!("../../tests/fixtures/path-cross.der"),
];

/// The committed test roots, configured after the input's roots.
const ROOTS: [&[u8]; 3] = [
    include_bytes!("../../tests/fixtures/path-root.der"),
    include_bytes!("../../tests/fixtures/path-other-root.der"),
    include_bytes!("../../tests/fixtures/root.der"),
];

fuzz_target!(|data: &[u8]| {
    compare_paths_input(data, &CANDIDATES, &ROOTS, NOW);
});
