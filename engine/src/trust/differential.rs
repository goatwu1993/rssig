//! Test-only path differential (PATH-T028, reversed by PATH-T029), compiled
//! only with the `path-differential` feature, which no product build
//! enables.
//!
//! Every path search `TrustStore::verify` makes with rssig's own builder
//! (`rssig_path/`), the one production uses, is made again with webpki
//! (`webpki_path.rs`), and any difference panics with a description of it.
//! rssig's builder is authoritative: its result is the one returned, and the
//! second run changes nothing. rssig's check, which decides revocation,
//! retrieves CRLs, charges budgets and logs, runs once, for rssig's builder:
//! each candidate that builder offered it is recorded with the verdict it
//! gave, and the verdicts are replayed to the second builder, which must
//! offer the same candidates in the same order. The second run charges a
//! budget of its own, without limits, never the caller's. A search during
//! which the caller's budget refused a charge is not compared: rssig's
//! builder was then judged under limits the second run does not share. A
//! refusal earlier in the same verification does not skip a later search.
//!
//! Compared, and counted in [`counts`]: each configured root as it is loaded
//! (`TrustStore::add_roots`, `TrustStore::from_system_roots`), the signer's
//! reading (Ok or the error text), the anchors' reading, and every search:
//! on success the accepted path (intermediates and the roots its anchor
//! stands for); on failure the decisive failure, every rejection in order
//! and the report; and either way the signature checks and hashed octets
//! each builder charged itself, which decide when a verification's budget
//! runs out.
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
    /// Configured roots read as anchors by both builders as they were
    /// loaded, accepted or not.
    pub roots: usize,
    /// Signers read by both builders.
    pub signers: usize,
    /// Sets of configured roots read by both builders.
    pub anchors: usize,
    /// Searches both builders completed alike with an accepted path.
    pub accepted: usize,
    /// Searches both builders failed alike.
    pub rejected: usize,
    /// Searches not compared because the caller's budget refused a charge
    /// during rssig's builder's.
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
    /// The caller's budget refused a charge during rssig's builder's search.
    Skipped,
}

#[cfg(feature = "std")]
impl Counts {
    const ZERO: Self = Self {
        roots: 0,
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

static ROOTS: AtomicUsize = AtomicUsize::new(0);
static SIGNERS: AtomicUsize = AtomicUsize::new(0);
static ANCHORS: AtomicUsize = AtomicUsize::new(0);
static ACCEPTED: AtomicUsize = AtomicUsize::new(0);
static REJECTED: AtomicUsize = AtomicUsize::new(0);
static SKIPPED: AtomicUsize = AtomicUsize::new(0);

/// The comparisons made so far in this process.
pub fn counts() -> Counts {
    Counts {
        roots: ROOTS.load(Ordering::Relaxed),
        signers: SIGNERS.load(Ordering::Relaxed),
        anchors: ANCHORS.load(Ordering::Relaxed),
        accepted: ACCEPTED.load(Ordering::Relaxed),
        rejected: REJECTED.load(Ordering::Relaxed),
        skipped: SKIPPED.load(Ordering::Relaxed),
    }
}

/// Every panic message starts with this. The second builder is "it" in
/// each message, and the authoritative one is [`FIRST`].
const DIFFERENCE: &str = "PATH-T028 path differential: webpki differs from rssig's builder";

/// The authoritative builder, as each message names it.
const FIRST: &str = "rssig's builder";

/// Panic unless `B` reads the signer as rssig's builder did (`first`): both
/// succeed, or both fail with the same error text.
pub(super) fn compare_signer<B: PathBuilder, T>(
    der: &CertificateDer<'_>,
    first: &anyhow::Result<T>,
) {
    compare_reading("signer", first, &B::signer(der), || {
        der_summary(der.as_ref())
    });
    count(&SIGNERS, |c| &mut c.signers);
}

/// Panic unless `B` reads the configured roots as rssig's builder did.
pub(super) fn compare_anchors<B: PathBuilder, T>(
    roots: &[CertificateDer<'static>],
    first: &anyhow::Result<T>,
) {
    compare_reading("anchors", first, &B::anchors(roots), || {
        roots_summary(roots)
    });
    count(&ANCHORS, |c| &mut c.anchors);
}

/// Panic unless `B` reads one root being loaded as rssig's builder did
/// (`first`, the error loading reports): both read it, or both refuse it
/// with the same error text. Root loading's own comparison, for every root
/// loaded, whether a verification reads it later or not.
pub(super) fn compare_root<B: PathBuilder, T, E: core::fmt::Debug>(
    root: &[u8],
    first: &Result<T, E>,
) {
    let roots = [CertificateDer::from(root.to_vec())];
    let first = match first {
        Ok(_) => Ok(()),
        Err(error) => Err(anyhow::anyhow!("{error:?}")),
    };
    // The error text both builders give, without the prefix `anchors` adds.
    let second = B::anchors(&roots).map(|_| ()).map_err(|error| {
        let text = format!("{error:#}");
        let text = text
            .strip_prefix(ANCHOR_PREFIX)
            .map(String::from)
            .unwrap_or(text);
        anyhow::anyhow!("{text}")
    });
    compare_reading("root being loaded", &first, &second, || {
        roots_summary(&roots)
    });
    count(&ROOTS, |c| &mut c.roots);
}

/// What each builder's `anchors` puts before a root's error.
const ANCHOR_PREFIX: &str = "unsupported configured trust anchor: ";

fn roots_summary(roots: &[CertificateDer<'_>]) -> String {
    roots
        .iter()
        .map(|root| der_summary(root.as_ref()))
        .collect::<Vec<_>>()
        .join(", ")
}

fn compare_reading<T, U>(
    what: &str,
    first: &anyhow::Result<T>,
    second: &anyhow::Result<U>,
    input: impl FnOnce() -> String,
) {
    fn text<V>(result: &anyhow::Result<V>) -> String {
        match result {
            Ok(_) => String::from("Ok"),
            Err(error) => format!("Err({error:#})"),
        }
    }
    let (first, second) = (text(first), text(second));
    assert!(
        first == second,
        "{DIFFERENCE} reading the {what} ({}): rssig {first}, webpki {second}",
        input()
    );
}

/// One candidate rssig's builder offered rssig's check, and the verdict it
/// got.
struct Offered {
    intermediates: Vec<Vec<u8>>,
    anchor_roots: Vec<usize>,
    verdict: Result<(), PathRejection>,
}

/// The candidates rssig's builder offered rssig's check, in order, with its
/// verdicts,
/// and how many charges the caller's budget had refused when the search
/// began.
pub(super) struct Recording<'b> {
    /// The caller's budget the search and rssig's check charge.
    budget: &'b Budget<'b>,
    offered: RefCell<Vec<Offered>>,
    refusals: usize,
    /// The caller's signature checks and hashed octets when the search began.
    start: Charges,
    /// What rssig's check charged of those during the search.
    by_check: Cell<Charges>,
}

/// The two counters a builder charges its signature checks to: checks
/// (`Budget::crypto`) and hashed octets (`Budget::hash_bytes`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Charges {
    signatures: usize,
    hashed: usize,
}

impl Charges {
    fn of(budget: &Budget<'_>) -> Self {
        Self {
            signatures: budget.crypto.used(),
            hashed: budget.hash_bytes.used(),
        }
    }
    fn since(self, earlier: Self) -> Self {
        Self {
            signatures: self.signatures - earlier.signatures,
            hashed: self.hashed - earlier.hashed,
        }
    }
}

impl<'b> Recording<'b> {
    /// A recording of the search about to be made under `budget`.
    pub(super) fn new(budget: &'b Budget<'b>) -> Self {
        Self {
            budget,
            offered: RefCell::new(Vec::new()),
            refusals: budget.refusals(),
            start: Charges::of(budget),
            by_check: Cell::new(Charges::default()),
        }
    }

    /// Run rssig's check (`check`) on `candidate`, under the budget the
    /// recording was made with, and record its verdict: what the check charges of the
    /// builder's counters is set apart, so that the builder's own charges
    /// can be compared ([`compare_search`]).
    pub(super) fn checked(
        &self,
        candidate: &CandidatePath<'_>,
        check: impl FnOnce() -> Result<(), PathRejection>,
    ) -> Result<(), PathRejection> {
        let before = Charges::of(self.budget);
        let verdict = check();
        let charged = Charges::of(self.budget).since(before);
        let total = self.by_check.get();
        self.by_check.set(Charges {
            signatures: total.signatures + charged.signatures,
            hashed: total.hashed + charged.hashed,
        });
        self.record(candidate, verdict)
    }

    /// Record `verdict` for `candidate`, and hand it back. Only through
    /// [`Recording::checked`], which sets apart what the check charged.
    fn record(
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

/// Run `B`'s search on what rssig's builder searched, replaying the
/// recorded verdicts, and panic on any difference from `first`, rssig's
/// builder's result, or in the signature checks and hashed octets the two
/// builders charged themselves (rssig's check's own charges set apart). Nothing is compared when the caller's budget refused a
/// charge during that search ([`Budget::refusals`] grew since [`Recording::new`]);
/// that alone skips a search, and a refusal before it does not. The signer
/// and the roots must already read alike ([`compare_signer`],
/// [`compare_anchors`]).
pub(super) fn compare_search<B: PathBuilder>(
    signer: &CertificateDer<'_>,
    roots: &[CertificateDer<'static>],
    request: &PathRequest<'_>,
    recording: Recording<'_>,
    first: &Result<AcceptedPath, Box<SearchFailure>>,
) -> Compared {
    assert!(
        core::ptr::eq(request.budget, recording.budget),
        "the recording was made under another budget than the search's"
    );
    if request.budget.refusals() != recording.refusals {
        count(&SKIPPED, |c| &mut c.skipped);
        return Compared::Skipped;
    }
    // What rssig's builder charged itself: everything charged since the
    // search began, but rssig's check's own.
    let first_charges = Charges::of(request.budget)
        .since(recording.start)
        .since(recording.by_check.get());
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
    let second_signer = B::signer(signer).unwrap_or_else(|_| panic!("{}", reading("the signer")));
    let second_anchors = B::anchors(roots).unwrap_or_else(|_| panic!("{}", reading("a root")));
    let offered = recording.offered.into_inner();
    let next = Cell::new(0usize);
    let replay = |candidate: &CandidatePath<'_>| {
        let at = next.get();
        next.set(at + 1);
        // Described only for a message, never compared.
        let described = || {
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
                "{DIFFERENCE}: it offers candidate {at} ({}), where {FIRST} offered only {} \
                 ({})",
                described(),
                offered.len(),
                context()
            );
        };
        let same = candidate.intermediates.len() == expected.intermediates.len()
            && candidate
                .intermediates
                .iter()
                .zip(&expected.intermediates)
                .all(|(second, first)| second.as_ref() == first.as_slice())
            && candidate.anchor_roots == expected.anchor_roots;
        assert!(
            same,
            "{DIFFERENCE}: candidate {at} is {}, {FIRST}'s is {} ({})",
            described(),
            describe(&expected.intermediates, &expected.anchor_roots),
            context()
        );
        expected.verdict.clone()
    };
    let second = B::search(&second_signer, &second_anchors, &shadow, &replay);
    assert!(
        next.get() == offered.len(),
        "{DIFFERENCE}: it offers {} candidate(s), {FIRST} offered {} ({})",
        next.get(),
        offered.len(),
        context()
    );
    // The result first, so a difference in it is named before the work
    // charged for it.
    let compared = match (first, &second) {
        (Ok(first), Ok(second)) => {
            assert!(
                first.intermediates == second.intermediates
                    && first.anchor_roots == second.anchor_roots,
                "{DIFFERENCE}: it accepts {}, {FIRST} accepts {} ({})",
                accepted(second),
                accepted(first),
                context()
            );
            Compared::Accepted
        }
        (Err(first), Err(second)) => {
            assert!(
                first.decisive == second.decisive,
                "{DIFFERENCE}: its decisive failure is {:?}, {FIRST}'s is {:?} ({})",
                second.decisive,
                first.decisive,
                context()
            );
            assert!(
                first.rejections == second.rejections,
                "{DIFFERENCE}: its rejections are {:?}, {FIRST}'s are {:?} ({})",
                second.rejections,
                first.rejections,
                context()
            );
            let report = |failure: &SearchFailure| {
                serde_json::to_value(&failure.report).expect("a report serializes")
            };
            assert!(
                report(first) == report(second),
                "{DIFFERENCE}: its report is {}, {FIRST}'s is {} ({})",
                report(second),
                report(first),
                context()
            );
            Compared::Rejected
        }
        (Ok(first), Err(second)) => panic!(
            "{DIFFERENCE}: it fails ({}), {FIRST} accepts {} ({})",
            second.report.message,
            accepted(first),
            context()
        ),
        (Err(first), Ok(second)) => panic!(
            "{DIFFERENCE}: it accepts {}, {FIRST} fails ({}) ({})",
            accepted(second),
            first.report.message,
            context()
        ),
    };
    let second_charges = Charges::of(&budget);
    assert!(
        second_charges == first_charges,
        "{DIFFERENCE}: it charges {} signature check(s) and {} hashed octet(s), {FIRST} {} \
         and {} ({})",
        second_charges.signatures,
        second_charges.hashed,
        first_charges.signatures,
        first_charges.hashed,
        context()
    );
    match compared {
        Compared::Accepted => count(&ACCEPTED, |c| &mut c.accepted),
        Compared::Rejected => count(&REJECTED, |c| &mut c.rejected),
        other => unreachable!("a search compared as {other:?}"),
    }
    compared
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
    let first_signer = Rssig::signer(&signer);
    compare_signer::<Webpki, _>(&signer, &first_signer);
    let first_anchors = Rssig::anchors(&roots);
    compare_anchors::<Webpki, _>(&roots, &first_anchors);
    let (first_signer, first_anchors) = match (first_signer, first_anchors) {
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
    let first = Rssig::search(&first_signer, &first_anchors, &request, &|candidate| {
        let at = offered.get();
        offered.set(at + 1);
        recording.checked(candidate, || verdict(at))
    });
    let compared = compare_search::<Webpki>(&signer, &roots, &request, recording, &first);
    (compared, first.err().map(|failure| failure.report))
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
