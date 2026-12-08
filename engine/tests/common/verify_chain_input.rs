//! What the `verify_chain` fuzz target runs: its fixed time, store and CA,
//! how it splits its input, and the harness calls it makes, in one file
//! `engine/tests/chain_harness.rs` and the target
//! (`fuzz/fuzz_targets/verify_chain.rs`) both include, so the tests that its
//! seeds reach accepted paths (`the_code_signing_seed_is_an_accepted_path`
//! and `the_chain_seed_without_an_eku_is_an_accepted_path`, TEST-T037) run
//! exactly what the target runs.

use rssig_engine::TrustStore;
use rssig_engine::domain::{TrustReport, VerificationError};
use rssig_engine::harness::{Usage, verify_chain, verify_chain_without_signer_usage};

/// Fixed validation time (2027-01-15T07:59:59Z), matching the pinned test clock.
const NOW: u64 = 1_799_999_999;

/// A CA under `path-root.der` that issued `path-leaf.der`, offered after the
/// input's own candidates.
const CA: &[u8] = include_bytes!("../../../tests/fixtures/path-ca-good-eku.der");

/// The store: the test roots `root.der` and `path-root.der` with their CRLs.
pub fn trust() -> TrustStore {
    let mut trust = TrustStore::default();
    trust
        .add_roots(include_bytes!("../../../tests/fixtures/root.der"))
        .expect("committed test root loads");
    trust
        .add_roots(include_bytes!("../../../tests/fixtures/path-root.der"))
        .expect("committed path test root loads");
    for crl in [
        &include_bytes!("../../../tests/fixtures/good.crl")[..],
        &include_bytes!("../../../tests/fixtures/good-intermediate.crl")[..],
        &include_bytes!("../../../tests/fixtures/path-root.crl")[..],
    ] {
        trust.add_crl(crl).expect("committed test CRL loads");
    }
    trust
}

/// Split `data` into DER objects by their outer length, at most 16, then
/// whatever is left as one more object, whole: so a trailing object that
/// does not fit is passed on for the decoder to reject.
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

/// The leaf and the candidate intermediates the target offers for `data`:
/// its first object, then the rest followed by [`CA`]; none for empty input.
fn inputs(data: &[u8]) -> Option<(&[u8], Vec<&[u8]>)> {
    let objects = objects(data);
    let (leaf, rest) = objects.split_first()?;
    let mut intermediates = rest.to_vec();
    intermediates.push(CA);
    Some((leaf, intermediates))
}

/// One verdict of [`run`]: the usage asked for (none for
/// `verify_chain_without_signer_usage`), whether revocation was required,
/// and the result.
pub type Verdict = (Option<Usage>, bool, Result<TrustReport, VerificationError>);

/// Everything the target asks of `data` against `trust`, each verdict handed
/// to `each` as it is reached: `verify_chain` for each usage, then
/// `verify_chain_without_signer_usage` (PATH-T038), the same trust step
/// without the signer's usage requirement as the NIST PKITS harness asks it,
/// each with revocation required and disabled. Empty input asks nothing.
pub fn run(trust: &TrustStore, data: &[u8], mut each: impl FnMut(Verdict)) {
    let Some((leaf, intermediates)) = inputs(data) else {
        return;
    };
    for usage in [Usage::CodeSigning, Usage::ServerAuth, Usage::ClientAuth] {
        for revocation in [true, false] {
            let verdict = verify_chain(trust, leaf, &intermediates, usage, NOW, revocation);
            each((Some(usage), revocation, verdict));
        }
    }
    for revocation in [true, false] {
        let verdict =
            verify_chain_without_signer_usage(trust, leaf, &intermediates, NOW, revocation);
        each((None, revocation, verdict));
    }
}
