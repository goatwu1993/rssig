//! CRL retrieval through an injected source, offline. An input that starts
//! like a PE (`MZ`) is the signed artifact, and the source answers with the
//! committed CRL; any other input is the source's answer to every request for
//! a fixed artifact whose signer and issuer both list a distribution point.
//! So `.exe` seeds fuzz the artifact and `.crl`/`.der`/`.pem` seeds the
//! response, once as a response of its own and once repeated past the response
//! entry bound, whose bodies are never loaded but are read for the issuer they
//! claim (CRL-062), and, for one input in sixteen (`gets_padded`), as every body of a source
//! that ignores its allowance, so `fetch_each` reads the envelope of each over-cap
//! body after the first (CRL-062). Reaches retrieval ordering, the DER issuer walker over
//! certificates and fetched CRLs, the envelope reader of bodies that do not
//! load (PEM too), failure recording and the engine's limits. A source that
//! holds the input back and reports it as a failure, telling the engine what
//! it claims (`CrlResponse::note_unread_body`, CRL-T118), is fuzzed as well.
//! Property: no input panics, and the source is the only I/O.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use rssig_engine::TrustStore;
use rssig_engine::retrieval::{
    CrlRequest, CrlResponse, CrlSource, CrlSourceError, CrlSourceErrorKind, MAX_RESPONSE_ENTRIES,
    SourcedCrl, fetch_each, verify_with_crl_source,
};
use rssig_engine::verify::VerifyOptions;

#[path = "../../engine/tests/common/retrieval_padding.rs"]
mod padding;

/// Fixed validation time (2027-01-15T07:59:59Z), matching the pinned test clock.
const NOW: u64 = 1_799_999_999;

static TEST_ROOT: LazyLock<TrustStore> = LazyLock::new(|| {
    let mut trust = TrustStore::default();
    trust
        .add_roots(include_bytes!("../../tests/fixtures/root.der"))
        .expect("committed test root loads");
    trust
});

static PATH_PKI: LazyLock<TrustStore> = LazyLock::new(|| {
    let mut trust = TrustStore::default();
    trust
        .add_roots(include_bytes!("../../tests/fixtures/path-root.der"))
        .expect("committed path test root loads");
    trust
        .add_crl(include_bytes!("../../tests/fixtures/path-issuer.crl"))
        .expect("committed path test issuer CRL loads");
    trust
});

/// The root and CRL under which `crl-leaf-crl-dp-multi.exe` has no usable CRL
/// of its own: its three points are asked about (`PATH_PKI` holds an issuer CRL
/// that decides it good, so nothing is asked).
static PATH_ROOT: LazyLock<TrustStore> = LazyLock::new(|| {
    let mut trust = TrustStore::default();
    trust
        .add_roots(include_bytes!("../../tests/fixtures/path-root.der"))
        .expect("committed path test root loads");
    trust
        .add_crl(include_bytes!("../../tests/fixtures/path-root.crl"))
        .expect("committed path test root CRL loads");
    trust
});

/// Answers every request with the same bytes, at most `max_bytes` of them.
/// An empty answer is a fetch error whose kind follows the URL's length, so
/// every kind, `Abort` included, is reached.
struct Answer<'a>(&'a [u8]);
impl CrlSource for Answer<'_> {
    fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
        Ok(fetch_each(request, |url, max_bytes| {
            if self.0.is_empty() {
                let kinds = [
                    CrlSourceErrorKind::Denied,
                    CrlSourceErrorKind::Failed,
                    CrlSourceErrorKind::Abort,
                    CrlSourceErrorKind::Unknown,
                ];
                return Err(CrlSourceError::new(kinds[url.len() % 4], "fuzz"));
            }
            Ok(SourcedCrl::new(
                self.0[..self.0.len().min(max_bytes)].to_vec(),
            ))
        }))
    }
}

/// Answers every request with one more copy of the same bytes than a response
/// may carry, so the response is not used and each body is read only for the
/// issuer it claims.
struct Flood<'a>(&'a [u8]);
impl CrlSource for Flood<'_> {
    fn crls(&mut self, _: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
        Ok(
            (0..=MAX_RESPONSE_ENTRIES).fold(CrlResponse::new(), |response, _| {
                response.with_crl(SourcedCrl::new(self.0.to_vec()))
            }),
        )
    }
}

/// Answers each point of a certificate that lists three with the same bytes
/// padded to one more than the allowance, as a source that ignores it does:
/// `fetch_each` keeps the first body for the engine and reads the envelope of
/// the others as they pass.
struct Padded<'a>(&'a [u8]);
impl CrlSource for Padded<'_> {
    fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
        Ok(fetch_each(request, |_, max_bytes| {
            let mut body = self.0.to_vec();
            body.resize(body.len().max(max_bytes.saturating_add(1)), 0);
            Ok(SourcedCrl::new(body))
        }))
    }
}

/// Reports each point as a failure and tells the engine what the bytes claim
/// for the request's issuer, as `HttpCrlSource` does for a kept body it will
/// not return.
struct HoldsBack<'a>(&'a [u8]);
impl CrlSource for HoldsBack<'_> {
    fn crls(&mut self, request: &CrlRequest<'_>) -> Result<CrlResponse, CrlSourceError> {
        let mut response = CrlResponse::new();
        for url in request.distribution_points {
            response = response.with_failure(
                CrlSourceError::new(CrlSourceErrorKind::Denied, "fuzz")
                    .with_url(url.clone())
                    .detail("resource", "crl_replay_bytes"),
            );
            response.note_unread_body(request, self.0);
        }
        Ok(response)
    }
}

fuzz_target!(|data: &[u8]| {
    if data.starts_with(b"MZ") {
        let options = VerifyOptions::trusted(&TEST_ROOT, NOW);
        let crl = include_bytes!("../../tests/fixtures/good.crl");
        let _ = verify_with_crl_source(data, None, &options, &mut Answer(crl));
    } else {
        let options = VerifyOptions::trusted(&PATH_PKI, NOW);
        let input = include_bytes!("../../tests/fixtures/crl-chain-crl-dp.exe");
        let _ = verify_with_crl_source(input, None, &options, &mut Answer(data));
        let _ = verify_with_crl_source(input, None, &options, &mut Flood(data));
        let _ = verify_with_crl_source(input, None, &options, &mut HoldsBack(data));
        // Padding is a body of megabytes, so only some inputs are given it.
        if padding::gets_padded(data) {
            let input = include_bytes!("../../tests/fixtures/crl-leaf-crl-dp-multi.exe");
            let options = VerifyOptions::trusted(&PATH_ROOT, NOW);
            let _ = verify_with_crl_source(input, None, &options, &mut Padded(data));
        }
    }
});
