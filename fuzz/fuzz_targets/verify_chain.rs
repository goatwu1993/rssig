//! The test-only `harness::verify_chain` (TEST-T028) and
//! `harness::verify_chain_without_signer_usage` (PATH-T038): path validation
//! of untrusted certificates with no signature around them, as the x509-limbo
//! and NIST PKITS harnesses drive it. The input is a run of DER objects, the first the leaf
//! and the rest candidate intermediates, offered beside one fixed CA
//! (`path-ca-good-eku.der`). The store is fixed: the test roots `root.der`
//! and `path-root.der` with their CRLs, so the `path-leaf.der` seed reaches an
//! accepted path (as `a_code_signing_path_verifies_through_its_intermediate`
//! in `engine/tests/chain_harness.rs` checks) and revocation evaluation.
//! Offline: no system roots, clock, network or filesystem.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use rssig_engine::TrustStore;
use rssig_engine::harness::{Usage, verify_chain, verify_chain_without_signer_usage};

/// Fixed validation time (2027-01-15T07:59:59Z), matching the pinned test clock.
const NOW: u64 = 1_799_999_999;

static TRUST: LazyLock<TrustStore> = LazyLock::new(|| {
    let mut trust = TrustStore::default();
    trust
        .add_roots(include_bytes!("../../tests/fixtures/root.der"))
        .expect("committed test root loads");
    trust
        .add_roots(include_bytes!("../../tests/fixtures/path-root.der"))
        .expect("committed path test root loads");
    for crl in [
        &include_bytes!("../../tests/fixtures/good.crl")[..],
        &include_bytes!("../../tests/fixtures/good-intermediate.crl")[..],
        &include_bytes!("../../tests/fixtures/path-root.crl")[..],
    ] {
        trust.add_crl(crl).expect("committed test CRL loads");
    }
    trust
});

/// A CA under `path-root.der` that issued `path-leaf.der`.
const CA: &[u8] = include_bytes!("../../tests/fixtures/path-ca-good-eku.der");

/// Split `data` into DER objects by their outer length; a trailing object
/// that does not fit is passed on whole, for the decoder to reject.
fn objects(mut data: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while data.len() >= 2 && out.len() < 16 {
        let (header, len) = match data[1] {
            n if n < 0x80 => (2, usize::from(n)),
            0x81 if data.len() >= 3 => (3, usize::from(data[2])),
            0x82 if data.len() >= 4 => (4, usize::from(u16::from_be_bytes([data[2], data[3]]))),
            _ => break,
        };
        let end = (header + len).min(data.len());
        out.push(&data[..end]);
        data = &data[end..];
    }
    if !data.is_empty() {
        out.push(data);
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let objects = objects(data);
    let Some((leaf, rest)) = objects.split_first() else {
        return;
    };
    let mut intermediates = rest.to_vec();
    intermediates.push(CA);
    for usage in [Usage::CodeSigning, Usage::ServerAuth, Usage::ClientAuth] {
        for revocation in [true, false] {
            let _ = verify_chain(&TRUST, leaf, &intermediates, usage, NOW, revocation);
        }
    }
    // The same trust step without the signer's usage requirement, as the
    // NIST PKITS harness asks it (PATH-T038).
    for revocation in [true, false] {
        let _ = verify_chain_without_signer_usage(&TRUST, leaf, &intermediates, NOW, revocation);
    }
});
