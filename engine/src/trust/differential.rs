//! Test-only path differential (PATH-T028), compiled only with the
//! `path-differential` feature, which no product build enables.
//!
//! Every path search `TrustStore::verify` makes with webpki is made again
//! with rssig's own builder (`rssig_path/`), and any difference panics with
//! a description of it. webpki stays authoritative: its result is the one
//! returned, and the second run changes nothing. rssig's check, which
//! decides revocation, retrieves CRLs, charges budgets and logs, runs once,
//! for webpki: each candidate webpki offered it is recorded with the verdict
//! it gave, and the verdicts are replayed to the second builder, which must
//! offer the same candidates in the same order. The second run charges a
//! budget of its own, without limits, never the caller's. A search during
//! which the caller's budget refused a charge is not compared: webpki was
//! then judged under limits the second run does not share. A refusal
//! earlier in the same verification does not skip a later search.
//!
//! Compared, and counted in [`counts`]: the signer's reading (Ok or the
//! error text), the anchors' reading, and every search: on success the
//! accepted path (intermediates and the roots its anchor stands for); on
//! failure the decisive failure, every rejection in order and the report.
use super::path::{
    AcceptedPath, CandidatePath, PathBuilder, PathRejection, PathRequest, SearchFailure,
};
use crate::verify::budget::Budget;
use alloc::{boxed::Box, format, string::String, vec::Vec};
use core::cell::{Cell, RefCell};
use core::sync::atomic::{AtomicUsize, Ordering};
use rustls_pki_types::CertificateDer;

/// What the differential has compared: in this process ([`counts`]) or on
/// this thread (`thread_counts`, with `std`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Signers read by both builders.
    pub signers: usize,
    /// Sets of configured roots read by both builders.
    pub anchors: usize,
    /// Searches both builders completed alike with an accepted path.
    pub accepted: usize,
    /// Searches both builders failed alike.
    pub rejected: usize,
    /// Searches not compared because the caller's budget refused a charge
    /// during webpki's.
    pub skipped: usize,
}

/// What one comparison compared, besides the readings, which every one
/// compares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compared {
    /// The signer or a root did not read (alike), so there was no search.
    #[cfg(feature = "chain-harness")]
    Readings,
    /// Both searches accepted the same path.
    Accepted,
    /// Both searches failed alike.
    Rejected,
    /// The caller's budget refused a charge during webpki's search.
    Skipped,
}

#[cfg(feature = "std")]
impl Counts {
    const ZERO: Self = Self {
        signers: 0,
        anchors: 0,
        accepted: 0,
        rejected: 0,
        skipped: 0,
    };
}

#[cfg(feature = "std")]
std::thread_local! {
    /// What the differential compared on this thread: a caller that verifies
    /// on its own thread reads what its verifications compared, whatever
    /// other threads do.
    static THREAD: Cell<Counts> = const { Cell::new(Counts::ZERO) };
}

/// Count one comparison, process-wide and, with `std`, on this thread.
fn count(counter: &AtomicUsize, field: fn(&mut Counts) -> &mut usize) {
    counter.fetch_add(1, Ordering::Relaxed);
    #[cfg(feature = "std")]
    THREAD.with(|counts| {
        let mut value = counts.get();
        *field(&mut value) += 1;
        counts.set(value);
    });
    #[cfg(not(feature = "std"))]
    let _ = field;
}

/// The comparisons made so far on this thread.
#[cfg(feature = "std")]
pub fn thread_counts() -> Counts {
    THREAD.with(Cell::get)
}

static SIGNERS: AtomicUsize = AtomicUsize::new(0);
static ANCHORS: AtomicUsize = AtomicUsize::new(0);
static ACCEPTED: AtomicUsize = AtomicUsize::new(0);
static REJECTED: AtomicUsize = AtomicUsize::new(0);
static SKIPPED: AtomicUsize = AtomicUsize::new(0);

/// The comparisons made so far in this process.
pub fn counts() -> Counts {
    Counts {
        signers: SIGNERS.load(Ordering::Relaxed),
        anchors: ANCHORS.load(Ordering::Relaxed),
        accepted: ACCEPTED.load(Ordering::Relaxed),
        rejected: REJECTED.load(Ordering::Relaxed),
        skipped: SKIPPED.load(Ordering::Relaxed),
    }
}

/// Every panic message starts with this.
const DIFFERENCE: &str = "PATH-T028 path differential: rssig's builder differs from webpki";

/// Panic unless `B` reads the signer as webpki did: both succeed, or both
/// fail with the same error text.
pub(super) fn compare_signer<B: PathBuilder, T>(
    der: &CertificateDer<'_>,
    webpki: &anyhow::Result<T>,
) {
    compare_reading("signer", webpki, &B::signer(der), || {
        der_summary(der.as_ref())
    });
    count(&SIGNERS, |c| &mut c.signers);
}

/// Panic unless `B` reads the configured roots as webpki did.
pub(super) fn compare_anchors<B: PathBuilder, T>(
    roots: &[CertificateDer<'static>],
    webpki: &anyhow::Result<T>,
) {
    let summary = || {
        roots
            .iter()
            .map(|root| der_summary(root.as_ref()))
            .collect::<Vec<_>>()
            .join(", ")
    };
    compare_reading("anchors", webpki, &B::anchors(roots), summary);
    count(&ANCHORS, |c| &mut c.anchors);
}

fn compare_reading<T, U>(
    what: &str,
    webpki: &anyhow::Result<T>,
    ours: &anyhow::Result<U>,
    input: impl FnOnce() -> String,
) {
    fn text<V>(result: &anyhow::Result<V>) -> String {
        match result {
            Ok(_) => String::from("Ok"),
            Err(error) => format!("Err({error:#})"),
        }
    }
    let (webpki, ours) = (text(webpki), text(ours));
    assert!(
        webpki == ours,
        "{DIFFERENCE} reading the {what} ({}): webpki {webpki}, rssig {ours}",
        input()
    );
}

/// One candidate webpki offered rssig's check, and the verdict it got.
struct Offered {
    intermediates: Vec<Vec<u8>>,
    anchor_roots: Vec<usize>,
    verdict: Result<(), PathRejection>,
}

/// The candidates webpki offered rssig's check, in order, with its verdicts,
/// and how many charges the caller's budget had refused when the search
/// began.
pub(super) struct Recording {
    offered: RefCell<Vec<Offered>>,
    refusals: usize,
}

impl Recording {
    /// A recording of the search about to be made under `budget`.
    pub(super) fn new(budget: &Budget<'_>) -> Self {
        Self {
            offered: RefCell::new(Vec::new()),
            refusals: budget.refusals(),
        }
    }

    /// Record `verdict` for `candidate`, and hand it back.
    pub(super) fn record(
        &self,
        candidate: &CandidatePath<'_>,
        verdict: Result<(), PathRejection>,
    ) -> Result<(), PathRejection> {
        self.offered.borrow_mut().push(Offered {
            intermediates: candidate
                .intermediates
                .iter()
                .map(|der| der.as_ref().to_vec())
                .collect(),
            anchor_roots: candidate.anchor_roots.clone(),
            verdict: verdict.clone(),
        });
        verdict
    }
}

/// Run `B`'s search on what webpki's searched, replaying the recorded
/// verdicts, and panic on any difference from `webpki`, webpki's result.
/// Nothing is compared when the caller's budget refused a charge during
/// webpki's search ([`Budget::refusals`] grew since [`Recording::new`]);
/// that alone skips a search, and a refusal before it does not. The signer
/// and the roots must already read alike ([`compare_signer`],
/// [`compare_anchors`]).
pub(super) fn compare_search<B: PathBuilder>(
    signer: &CertificateDer<'_>,
    roots: &[CertificateDer<'static>],
    request: &PathRequest<'_>,
    recording: Recording,
    webpki: &Result<AcceptedPath, Box<SearchFailure>>,
) -> Compared {
    if request.budget.refusals() != recording.refusals {
        count(&SKIPPED, |c| &mut c.skipped);
        return Compared::Skipped;
    }
    let budget = Budget::unlimited();
    let shadow = PathRequest {
        candidates: request.candidates,
        time: request.time,
        usage: request.usage,
        budget: &budget,
        algorithms: request.algorithms,
    };
    let context = || {
        format!(
            "signer {}, {} candidate(s), {} root(s), time {}, usage {}",
            der_summary(signer.as_ref()),
            request.candidates.len(),
            roots.len(),
            request.time,
            crate::domain::hex(request.usage),
        )
    };
    let reading = |what| format!("{DIFFERENCE}: {what} reads differently ({})", context());
    let our_signer = B::signer(signer).unwrap_or_else(|_| panic!("{}", reading("the signer")));
    let our_anchors = B::anchors(roots).unwrap_or_else(|_| panic!("{}", reading("a root")));
    let offered = recording.offered.into_inner();
    let next = Cell::new(0usize);
    let replay = |candidate: &CandidatePath<'_>| {
        let at = next.get();
        next.set(at + 1);
        // Described only for a message, never compared.
        let ours = || {
            describe(
                &candidate
                    .intermediates
                    .iter()
                    .map(|der| der.as_ref().to_vec())
                    .collect::<Vec<_>>(),
                &candidate.anchor_roots,
            )
        };
        let Some(expected) = offered.get(at) else {
            panic!(
                "{DIFFERENCE}: it offers candidate {at} ({}), where webpki offered only {} \
                 ({})",
                ours(),
                offered.len(),
                context()
            );
        };
        let same = candidate.intermediates.len() == expected.intermediates.len()
            && candidate
                .intermediates
                .iter()
                .zip(&expected.intermediates)
                .all(|(ours, theirs)| ours.as_ref() == theirs.as_slice())
            && candidate.anchor_roots == expected.anchor_roots;
        assert!(
            same,
            "{DIFFERENCE}: candidate {at} is {}, webpki's is {} ({})",
            ours(),
            describe(&expected.intermediates, &expected.anchor_roots),
            context()
        );
        expected.verdict.clone()
    };
    let ours = B::search(&our_signer, &our_anchors, &shadow, &replay);
    assert!(
        next.get() == offered.len(),
        "{DIFFERENCE}: it offers {} candidate(s), webpki offered {} ({})",
        next.get(),
        offered.len(),
        context()
    );
    match (webpki, &ours) {
        (Ok(theirs), Ok(ours)) => {
            assert!(
                theirs.intermediates == ours.intermediates
                    && theirs.anchor_roots == ours.anchor_roots,
                "{DIFFERENCE}: it accepts {}, webpki accepts {} ({})",
                accepted(ours),
                accepted(theirs),
                context()
            );
            count(&ACCEPTED, |c| &mut c.accepted);
            Compared::Accepted
        }
        (Err(theirs), Err(ours)) => {
            assert!(
                theirs.decisive == ours.decisive,
                "{DIFFERENCE}: its decisive failure is {:?}, webpki's is {:?} ({})",
                ours.decisive,
                theirs.decisive,
                context()
            );
            assert!(
                theirs.rejections == ours.rejections,
                "{DIFFERENCE}: its rejections are {:?}, webpki's are {:?} ({})",
                ours.rejections,
                theirs.rejections,
                context()
            );
            let report = |failure: &SearchFailure| {
                serde_json::to_value(&failure.report).expect("a report serializes")
            };
            assert!(
                report(theirs) == report(ours),
                "{DIFFERENCE}: its report is {}, webpki's is {} ({})",
                report(ours),
                report(theirs),
                context()
            );
            count(&REJECTED, |c| &mut c.rejected);
            Compared::Rejected
        }
        (Ok(theirs), Err(ours)) => panic!(
            "{DIFFERENCE}: it fails ({}), webpki accepts {} ({})",
            ours.report.message,
            accepted(theirs),
            context()
        ),
        (Err(theirs), Ok(ours)) => panic!(
            "{DIFFERENCE}: it accepts {}, webpki fails ({}) ({})",
            accepted(ours),
            theirs.report.message,
            context()
        ),
    }
}

#[cfg(feature = "chain-harness")]
/// The rejection a verdict code stands for in [`compare_raw`]: `0` passes;
/// `1` to `8` are each one of rssig's rejections; other values cycle. The
/// three that carry a certificate (`6` to `8`) take `certificate`, the
/// first input certificate x509-cert decodes, for its validity only (the
/// failure such a rejection ranks as reads it); with none they are
/// `Unreadable`. `at` falls on both sides of a validity near the present.
fn verdict(code: u8, certificate: Option<&x509_cert::Certificate>) -> Result<(), PathRejection> {
    let at = 1_700_000_000 + u64::from(code) * 25_000_000;
    let certificate = || certificate.map(|c| Box::new(c.clone()));
    match code % 9 {
        0 => Ok(()),
        1 => Err(PathRejection::Unreadable),
        2 => Err(PathRejection::AnchorWithoutRoot),
        3 => Err(PathRejection::LacksCertSign),
        4 => Err(PathRejection::Revoked),
        5 => Err(PathRejection::RevocationUnknown),
        code => Err(match (code, certificate()) {
            (_, None) => PathRejection::Unreadable,
            (6, Some(certificate)) => PathRejection::ExtensionDefect(
                certificate,
                super::ExtensionDefect::Repeated(::der::asn1::ObjectIdentifier::new_unwrap(
                    "2.5.29.15",
                )),
            ),
            (7, Some(certificate)) => PathRejection::IssuedAfterSigning { certificate, at },
            (_, Some(certificate)) => PathRejection::ExpiredAtFraction { certificate, at },
        }),
    }
}

#[cfg(feature = "chain-harness")]
/// Compare the two builders on raw DER, as given (the fuzz target
/// `compare_paths`, through `harness::compare_paths`): the signer and roots
/// are read by both, and, when they read, one search is made by each, rssig's
/// check answering the i-th candidate with `verdict(i)`. The certificates are
/// not re-encoded first, unlike `TrustStore::verify`'s, so this reaches what
/// x509-cert would refuse too. Beside what was compared comes the failure
/// both builders report, when there is one: a search's report, or the error
/// reading the signer or a root (the signer's first).
pub(crate) fn compare_raw(
    signer: &[u8],
    candidates: &[&[u8]],
    roots: &[&[u8]],
    time: u64,
    usage: &'static [u8],
    algorithms: &[&dyn rustls_pki_types::SignatureVerificationAlgorithm],
    verdicts: &[u8],
) -> (Compared, Option<crate::domain::VerificationError>) {
    let decoded = core::iter::once(&signer)
        .chain(candidates)
        .chain(roots)
        .find_map(|der| <x509_cert::Certificate as ::der::Decode>::from_der(der).ok());
    let verdict = |at: usize| match verdicts {
        [] => Ok(()),
        codes => verdict(codes[at % codes.len()], decoded.as_ref()),
    };
    use super::rssig_path::Rssig;
    use super::webpki_path::Webpki;
    let signer = CertificateDer::from(signer);
    let roots: Vec<CertificateDer<'static>> = roots
        .iter()
        .map(|root| CertificateDer::from(root.to_vec()))
        .collect();
    let candidates: Vec<CertificateDer<'static>> = candidates
        .iter()
        .map(|candidate| CertificateDer::from(candidate.to_vec()))
        .collect();
    let webpki_signer = Webpki::signer(&signer);
    compare_signer::<Rssig, _>(&signer, &webpki_signer);
    let webpki_anchors = Webpki::anchors(&roots);
    compare_anchors::<Rssig, _>(&roots, &webpki_anchors);
    let (webpki_signer, webpki_anchors) = match (webpki_signer, webpki_anchors) {
        (Ok(signer), Ok(anchors)) => (signer, anchors),
        (Err(error), _) | (_, Err(error)) => {
            let error = crate::domain::VerificationError::from_internal(
                error,
                crate::domain::ErrorCode::CertificateChainInvalid,
                crate::domain::Stage::CertificateChain,
            );
            return (Compared::Readings, Some(error));
        }
    };
    let budget = Budget::default();
    let request = PathRequest {
        candidates: &candidates,
        time,
        usage,
        budget: &budget,
        algorithms,
    };
    let recording = Recording::new(&budget);
    let offered = Cell::new(0);
    let webpki = Webpki::search(&webpki_signer, &webpki_anchors, &request, &|candidate| {
        let at = offered.get();
        offered.set(at + 1);
        recording.record(candidate, verdict(at))
    });
    let compared = compare_search::<Rssig>(&signer, &roots, &request, recording, &webpki);
    (compared, webpki.err().map(|failure| failure.report))
}

fn accepted(path: &AcceptedPath) -> String {
    describe(
        &path
            .intermediates
            .iter()
            .map(|der| der.as_ref().to_vec())
            .collect::<Vec<_>>(),
        &path.anchor_roots,
    )
}

/// A path as its intermediates (each by a SHA-256 prefix and length) and the
/// roots its anchor stands for.
fn describe(intermediates: &[Vec<u8>], anchor_roots: &[usize]) -> String {
    let intermediates: Vec<String> = intermediates.iter().map(|der| der_summary(der)).collect();
    format!(
        "intermediates [{}], anchor roots {anchor_roots:?}",
        intermediates.join(", ")
    )
}

/// A certificate by the first eight octets of its SHA-256 and its length.
fn der_summary(der: &[u8]) -> String {
    let digest = crate::crypto::Hash::Sha256.digest(der);
    format!(
        "sha256:{}.. ({} octets)",
        crate::domain::hex(&digest[..8]),
        der.len()
    )
}

#[cfg(test)]
mod tests;
