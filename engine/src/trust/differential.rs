//! Test-only path differential (PATH-T028, reversed by PATH-T029), compiled
//! only with the `path-differential` feature, which no product build
//! enables.
//!
//! Every path search `TrustStore::verify` makes with rssig's own builder
//! (`rssig_path/`), the one production uses, is made again with webpki
//! (`webpki_path.rs`), and any difference panics with a description of it.
//! rssig's builder is authoritative: its result is the one returned, and the
//! second run changes nothing. rssig's check, which decides revocation,
//! retrieves CRLs and logs, runs once, for rssig's builder:
//! each candidate that builder offered it is recorded with the verdict it
//! gave, and the verdicts are replayed to the second builder, which must
//! offer the same candidates in the same order. No search is skipped.
//!
//! Where rssig reads a certificate otherwise than webpki on purpose, the two
//! builders differ by design: a predicted difference, typed
//! (`PredictedDifference`). There the differential predicts webpki instead
//! of requiring it to agree with rssig: the prediction is rssig's builder
//! with each predicted difference undone (`rssig_path::Prediction`), which
//! reads a certificate as webpki 0.103.16 does and otherwise agrees with it
//! exactly, and webpki must do exactly that, or the differential panics. The
//! first predicted difference (PATH-027) is a critical policy extension, which
//! rssig's check processes and webpki rejects as
//! `UnsupportedCriticalExtension` while reading the certificate, wherever it
//! is: a signer with one does not read, and a candidate with one is refused,
//! ranked 130, before its name is compared. Which certificates have one is
//! `PredictedDifference::of`. The second reading (PATH-045) is a unique
//! identifier, which rssig ignores and webpki refuses: in a signer or a
//! candidate it is told apart and predicted the same way; a configured root
//! that carries one must be refused by webpki as predicted, and webpki
//! searches under the root without the field (`rssig_path::webpki_roots`).
//! A later one (PATH-T037) adds its variant there and its reading in
//! `rssig_path` (`cert::Reading`), and plugs into the same prediction.
//! Four more are rules of rssig's search, not readings (PATH-022, PATH-023,
//! PATH-036): a nameConstraints with an empty subtree list or none, a
//! dNSName constraint with a leading period, a signer that carries
//! nameConstraints, and an rfc822Name constraint over an email name, each of
//! which webpki reads as no constraint, as names below it, not at all, or as
//! failing every rfc822Name. `PredictedDifference::of_constraints` tells
//! which the signer, a candidate or a root meets
//! (`rssig_path::constraint_rules`; a leading period only where the signer or
//! a candidate has a dNSName that could be compared with it, and an
//! rfc822Name constraint only where one has such an email name), and a search
//! with one is compared with
//! the same prediction, whose search takes none of them. PATH-039's is a
//! rule of the search as well: a signer or candidate that has no
//! authorityKeyIdentifier, or one that names nothing, and a candidate with no subjectKeyIdentifier
//! (`rssig_path::key_identifier_rules`), predicted the same way. PATH-020's is one: a signer or
//! candidate whose validity has a date before 1970, which webpki fails where
//! its search checks the validity (`rssig_path::has_early_validity`).
//! PATH-037's is a rule of the search too: a search that holds two names the same as
//! OpenSSL compares names and not the same bytes
//! (`rssig_path::spells_a_name_otherwise`) is predicted with names compared
//! by their bytes. PATH-044's is one too: a candidate that does not read,
//! which webpki counts at every step and rssig only where it is named
//! (`PredictedDifference::UnreadCandidate`). LIMIT-001's is told by what rssig's
//! search did, not by what it was given: one that made more path-build calls
//! than webpki's limit, 200,000, where rssig's is 262,144
//! (`PredictedDifference::PathBuildCalls`). It may have accepted, failed
//! otherwise or stopped at its own limit; the prediction stops at webpki's.
//! PATH-004's and PATH-005's exemption of a self-issued issuer, and
//! PATH-022's comparison of a directoryName or a URI with a constraint, are
//! rules of the search too (`rssig_path::self_issued_rules`,
//! `rssig_path::directory_and_uri_constraints`).
//! A search with no predicted difference is compared with
//! rssig's builder's own result, as before; and in one with a predicted
//! difference, rssig's own result is held to the prediction where its search
//! took none of the rules (`Did::departures`, PATH-T056). A second kind is in the
//! report, not in a certificate (PATH-T044, `MalformedExtKeyUsagePurpose`):
//! a `required_eku_not_found` report is compared as webpki's error can give
//! it (`PredictedDifference::predicted_report`).
//!
//! Compared, and counted in `counts`: each configured root as it is loaded
//! (`TrustStore::add_roots`, `TrustStore::from_system_roots`), the signer's
//! reading (Ok or its report), the anchors' (Ok or the error text), and every search:
//! on success the accepted path (intermediates and the roots its anchor
//! stands for); on failure the decisive failure, every rejection in order
//! and the report; and either way the signatures each builder checked and
//! the octets they are over (`counted`).
use super::TrustCache;
use super::path::{
    AcceptedPath, CandidatePath, Did, PathBuilder, PathRejection, PathRequest, SearchFailure,
};
use crate::domain::VerificationError;
#[cfg(feature = "chain-harness")]
use crate::report::DecodedCertificate;
#[cfg(test)]
use crate::verify::budget::Tally;
use alloc::{boxed::Box, format, string::String, vec::Vec};
use core::cell::{Cell, RefCell};
use core::sync::atomic::{AtomicUsize, Ordering};
use rustls_pki_types::{
    AlgorithmIdentifier, CertificateDer, InvalidSignature, SignatureVerificationAlgorithm,
};

/// What the differential has compared: in this process (`counts`) or on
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
    /// Searches with a predicted difference (`PredictedDifference`): a
    /// candidate read otherwise (PATH-027, PATH-045), or a signer, candidate or root
    /// that meets a name-constraint rule of rssig's search (PATH-022, PATH-023,
    /// PATH-036), a self-issued issuer (PATH-004, PATH-005) or its key-identifier rule (PATH-039), a date before
    /// 1970 (PATH-020), two names spelled
    /// otherwise (PATH-037), a candidate that does not read (PATH-044), or more
    /// path-build calls than webpki's limit (LIMIT-001), where webpki searched exactly as rssig's builder does with
    /// its predicted differences undone. A signer read otherwise has no
    /// search to compare (its reading is compared, in `signers`), so it is
    /// not counted here but in `predicted_signers`; a signer that only meets
    /// a rule of the search reads alike, has a search and is counted here.
    /// Not counted as accepted or rejected.
    pub predicted: usize,
    /// Of `predicted`, the searches in which rssig's builder accepted a path:
    /// what a harness's gate on an accepted search compared counts
    /// (PATH-T028).
    pub predicted_accepted: usize,
    /// Searches whose signer is read otherwise (PATH-027, PATH-045): webpki read it as
    /// predicted (`signers` counts that reading), and there is no search to
    /// compare.
    pub predicted_signers: usize,
    /// Of `predicted_signers`, those whose search rssig's builder accepted.
    pub predicted_signers_accepted: usize,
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
    /// A certificate, a root or the search had a predicted difference (PATH-027, PATH-004,
    /// PATH-005, PATH-020, PATH-022, PATH-023, PATH-036, PATH-037, PATH-039, PATH-044, PATH-045, LIMIT-001), and
    /// webpki did as predicted.
    Predicted,
}

#[cfg(feature = "std")]
impl Counts {
    const ZERO: Self = Self {
        roots: 0,
        signers: 0,
        anchors: 0,
        accepted: 0,
        rejected: 0,
        predicted: 0,
        predicted_accepted: 0,
        predicted_signers: 0,
        predicted_signers_accepted: 0,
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
static PREDICTED: AtomicUsize = AtomicUsize::new(0);
static PREDICTED_ACCEPTED: AtomicUsize = AtomicUsize::new(0);
static PREDICTED_SIGNERS: AtomicUsize = AtomicUsize::new(0);
static PREDICTED_SIGNERS_ACCEPTED: AtomicUsize = AtomicUsize::new(0);

/// The comparisons made so far in this process.
pub fn counts() -> Counts {
    Counts {
        roots: ROOTS.load(Ordering::Relaxed),
        signers: SIGNERS.load(Ordering::Relaxed),
        anchors: ANCHORS.load(Ordering::Relaxed),
        accepted: ACCEPTED.load(Ordering::Relaxed),
        rejected: REJECTED.load(Ordering::Relaxed),
        predicted: PREDICTED.load(Ordering::Relaxed),
        predicted_accepted: PREDICTED_ACCEPTED.load(Ordering::Relaxed),
        predicted_signers: PREDICTED_SIGNERS.load(Ordering::Relaxed),
        predicted_signers_accepted: PREDICTED_SIGNERS_ACCEPTED.load(Ordering::Relaxed),
    }
}

/// Every panic message starts with this. The second builder is "it" in
/// each message, and the authoritative one is [`FIRST`].
const DIFFERENCE: &str = "PATH-T028 path differential: webpki differs from rssig's builder";

/// The authoritative builder, as each message names it.
const FIRST: &str = "rssig's builder";

/// The prediction of webpki where a certificate has a predicted difference,
/// as each message names it.
const PREDICTION: &str = "rssig's builder with its predicted differences undone (PATH-004, PATH-005, PATH-020, PATH-022, PATH-023, PATH-027, \
     PATH-036, PATH-037, PATH-039, PATH-044, PATH-045, LIMIT-001)";

/// A reading rssig's builder gives a certificate on purpose that webpki
/// 0.103.16 cannot, with webpki's search predicted: rssig's builder with
/// every predicted difference undone (`rssig_path::Prediction`, reading as
/// `cert::Reading::Webpki`); except [`Self::MalformedExtKeyUsagePurpose`],
/// which is in a report, not in a certificate's reading: it is never
/// returned by [`Self::of`] and is applied by [`Self::predicted_report`] to
/// every report compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PredictedDifference {
    /// PATH-027: a critical policy extension (certificatePolicies,
    /// policyMappings, policyConstraints, inhibitAnyPolicy), which rssig's
    /// builder lets through for rssig's check to process. Predicted: webpki
    /// rejects it as `UnsupportedCriticalExtension` while reading the
    /// certificate, so a signer with one does not read and a candidate with
    /// one is refused before its name is compared; or, where a later
    /// extension does not read either, webpki fails on the policy extension
    /// first.
    CriticalPolicyExtension,
    /// PATH-045: an issuerUniqueID or subjectUniqueID, which rssig's builder
    /// reads and ignores. Predicted: webpki 0.103.16, which reads nothing but
    /// extensions after the key, refuses the certificate
    /// (`TrailingData(CertificateExtensions)`), whatever follows; so also
    /// where rssig refuses a field that is not DER (`BadDer`).
    UniqueIdentifier,
    /// PATH-026, PATH-T044 (keyed on the report, not on a certificate, and not
    /// counted in [`Counts`]): a `required_eku_not_found` report that lists a
    /// purpose whose octets are no OID (an arc left open at the end, a
    /// leading 0x80 octet) or that has an arc past 56 bits. rssig reports
    /// such a purpose by its octets (`hex`) and a well-formed one by its
    /// exact `oid` too; webpki's error holds only the arcs its decoder read
    /// (an open arc dropped, a pad ignored, an arc kept to its low 56 bits),
    /// which `webpki_error` writes as the `oid` of the purpose and no `hex`.
    /// Predicted: webpki's report is rssig's with each purpose written as
    /// webpki's decoder reads its octets (`oid::purpose_oid`), and the
    /// message rewritten to match. Keyed on the report, not on a certificate:
    /// the search and its rejections read alike.
    MalformedExtKeyUsagePurpose,
    /// PATH-023 (keyed on a search, not on a reading): a candidate's or
    /// configured root's nameConstraints with neither subtree list, or one
    /// that holds no subtree, which rssig's search fails
    /// (`EmptyNameConstraints`) and webpki reads as no constraint.
    /// Predicted: webpki searches as `Prediction`, which reads it as webpki.
    EmptyNameConstraints,
    /// PATH-023 (keyed on a search): a candidate's or configured root's
    /// dNSName constraint with a leading period, which rssig's search fails
    /// where a dNSName is compared with it (`MalformedNameConstraint`) and
    /// webpki reads as any name below it. Predicted as above.
    LeadingPeriodDnsConstraint,
    /// PATH-036 (keyed on a search): a signer that carries nameConstraints,
    /// which rssig's search fails (`EndEntityNameConstraints`) and webpki
    /// ignores. Predicted as above; the signer reads alike in both.
    SignerNameConstraints,
    /// PATH-022 (keyed on a search): a candidate's or configured root's
    /// rfc822Name constraint, where the signer or a candidate holds an email
    /// name, which rssig's search compares with it: webpki fails an rfc822Name
    /// under any, and compares an emailAddress in the subject and a
    /// SmtpUTF8Mailbox with none. Predicted as above.
    EmailNameConstraint,
    /// PATH-022 (keyed on a search): a candidate's or configured root's
    /// directoryName constraint, which rssig's search compares with each
    /// subject and directoryName under it and webpki fails each under.
    /// Predicted as above.
    DirectoryNameConstraint,
    /// PATH-022 (keyed on a search): a candidate's or configured root's URI
    /// constraint, where the signer or a candidate holds a URI, which rssig's
    /// search compares with it and webpki fails under any. Predicted as above.
    UriNameConstraint,
    /// PATH-004, PATH-005 (keyed on a search): a self-issued candidate, which
    /// rssig's search exempts from the path length and the name constraints
    /// above it, and webpki does not, where the search has such a limit or
    /// constraint. Predicted as above.
    SelfIssuedIssuer,
    /// PATH-039 (keyed on a search): a signer or candidate that has no
    /// authorityKeyIdentifier, or one that names nothing, which rssig's search fails (`MissingAuthorityKeyIdentifier`)
    /// and webpki does not read. Predicted as above; the certificate reads
    /// alike in both.
    MissingAuthorityKeyIdentifier,
    /// PATH-039 (keyed on a search): a candidate with no
    /// subjectKeyIdentifier, which rssig's search fails as an issuer
    /// (`MissingSubjectKeyIdentifier`) and webpki does not read. Predicted as
    /// above.
    MissingSubjectKeyIdentifier,
    /// PATH-020 (keyed on a search): a signer or candidate whose validity has
    /// a date before 1970, which rssig's search compares and webpki fails
    /// (`BadDerTime`). Predicted as above; the certificate reads alike in
    /// both, as neither reads its validity before the search checks it.
    EarlyValidity,
    /// PATH-037 (keyed on the search, not on a certificate): the search holds
    /// two names that are the same as OpenSSL compares names and not the same
    /// bytes (`rssig_path::spells_a_name_otherwise`), so rssig's builder may
    /// find an issuer, or a root, by a name webpki compares by its bytes and
    /// misses. Predicted: webpki's search is rssig's builder's with names
    /// compared by their bytes (`cert::Reading::Webpki`), as with any
    /// predicted difference, and must be exactly that. Found by
    /// [`Self::of_search`], never by [`Self::of`].
    IssuerNameSpelling,
    /// PATH-044 (keyed on a search): a candidate that does not read, which
    /// rssig's search counts only where a certificate names it as its issuer,
    /// and webpki, which reads a candidate before it compares its subject, at
    /// every step. Predicted as above; the candidate fails alike in both.
    UnreadCandidate,
    /// LIMIT-001 (keyed on what rssig's search did, not on what it was given):
    /// it made more path-build calls than webpki's limit
    /// (`Prediction::PATH_BUILD_CALLS`), as rssig's own allows, whatever
    /// it ended with. Predicted: webpki stops at its limit, as `Prediction`
    /// does. Found by [`Self::of_build_calls`], never by [`Self::of_search`].
    PathBuildCalls,
}

impl PredictedDifference {
    /// The report webpki is predicted to give for rssig's `report` (as
    /// serialized), and the difference it has, if any. Where the report lists
    /// extKeyUsage purposes, each is written as webpki's error gives it, with
    /// no `hex`, which that error cannot hold. rssig's `oid` is kept where
    /// webpki's decoder reads the octets as rssig does (an OID of arcs up to
    /// 56 bits), so webpki's own `oid` is compared with rssig's; it is
    /// replaced by webpki's reading (`oid::purpose_oid`) only where
    /// the two differ, and then the difference is
    /// [`Self::MalformedExtKeyUsagePurpose`]. rssig's `oid` must be the exact
    /// reading of its `hex` (`oid::exact_oid`), or this panics.
    ///
    /// A purpose too long for the report to write (PATH-026) is there by its
    /// length and SHA-256, from which no reading can be predicted: `theirs`,
    /// webpki's report, gives what stands in its place, so that its number and
    /// position are compared and its text is not.
    pub(super) fn predicted_report(
        report: &serde_json::Value,
        theirs: &serde_json::Value,
    ) -> (Option<Self>, serde_json::Value) {
        use serde_json::{Value, json};
        let unchanged = || (None, report.clone());
        let Some(details) = report.get("details") else {
            return unchanged();
        };
        if details.get("failure") != Some(&json!("required_eku_not_found")) {
            return unchanged();
        }
        let Some(entries) = details.get("present_ekus").and_then(Value::as_array) else {
            return unchanged();
        };
        if entries.is_empty() {
            return unchanged();
        }
        let text = |entry: &Value| {
            if let Some(length) = entry.get("length").and_then(Value::as_u64) {
                return super::rssig_path::long_purpose_text(length as usize);
            }
            entry.get("oid").and_then(Value::as_str).map_or_else(
                || super::rssig_path::purpose_text(""),
                alloc::string::String::from,
            )
        };
        let mut substituted = false;
        let predicted: Vec<Value> = entries
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                if entry.get("length").is_some() {
                    let theirs = &theirs["details"]["present_ekus"][index];
                    return theirs.clone();
                }
                let hex = entry
                    .get("hex")
                    .and_then(Value::as_str)
                    .expect("a listed purpose carries its octets as hex");
                let octets: Vec<u8> = (0..hex.len())
                    .step_by(2)
                    .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).expect("hex octets"))
                    .collect();
                let exact = crate::oid::exact_oid(&octets);
                assert!(
                    entry.get("oid").and_then(Value::as_str) == exact.as_deref(),
                    "{DIFFERENCE}: rssig reports the purpose {hex} as {entry}, not as its exact \
                     reading {exact:?}"
                );
                let webpki = crate::oid::purpose_oid(&octets);
                if exact == webpki {
                    // Compared as it is: webpki's `oid` against rssig's.
                    return match exact {
                        Some(oid) => json!({"oid": oid}),
                        None => json!({}),
                    };
                }
                substituted = true;
                match webpki {
                    Some(oid) => json!({"oid": oid}),
                    None => json!({}),
                }
            })
            .collect();
        let old_listed = entries.iter().map(text).collect::<Vec<_>>().join(", ");
        let new_listed = predicted.iter().map(text).collect::<Vec<_>>().join(", ");
        let more = match details.get("present_ekus_omitted") {
            Some(more) => alloc::format!(" and {more} more"),
            None => String::new(),
        };
        let message = report.get("message").and_then(Value::as_str);
        let mut predicted_report = report.clone();
        // `detail` repeats `message`.
        for member in ["message", "detail"] {
            let Some(text) = report.get(member).and_then(Value::as_str) else {
                continue;
            };
            let stem = text
                .strip_suffix(&format!("(it lists {old_listed}{more})"))
                .unwrap_or_else(|| {
                    panic!("{DIFFERENCE}: the message {text:?} does not end as expected")
                });
            predicted_report[member] =
                Value::String(format!("{stem}(it lists {new_listed}{more})"));
        }
        assert!(message.is_some(), "{DIFFERENCE}: the report has no message");
        predicted_report["details"]["present_ekus"] = Value::Array(predicted);
        (
            substituted.then_some(Self::MalformedExtKeyUsagePurpose),
            predicted_report,
        )
    }

    /// Each certificate of a search, the signer's, a candidate's or a
    /// configured root's, that meets a name-constraint rule of rssig's search
    /// webpki 0.103.16 does not have (PATH-022, PATH-023, PATH-036), with the rule
    /// (`rssig_path::constraint_rules`). Panics on a failure of no known
    /// kind.
    fn of_constraints(
        signer: &[u8],
        candidates: &[CertificateDer<'_>],
        roots: &[CertificateDer<'_>],
    ) -> Vec<(String, Self)> {
        use super::rssig_path::PathError;
        let candidates: Vec<&[u8]> = candidates.iter().map(|c| c.as_ref()).collect();
        let roots: Vec<&[u8]> = roots.iter().map(|r| r.as_ref()).collect();
        super::rssig_path::constraint_rules(signer, &candidates, &roots)
            .into_iter()
            .map(|(der, error)| {
                let kind = match error {
                    PathError::EmptyNameConstraints => Self::EmptyNameConstraints,
                    PathError::MalformedNameConstraint => Self::LeadingPeriodDnsConstraint,
                    PathError::EndEntityNameConstraints => Self::SignerNameConstraints,
                    PathError::NameConstraintViolation => Self::EmailNameConstraint,
                    other => panic!(
                        "{DIFFERENCE}: rssig's search fails {} under a name-constraint rule with \
                         {other:?}: a predicted difference of no known kind",
                        der_summary(der)
                    ),
                };
                (der_summary(der), kind)
            })
            .collect()
    }

    /// Each certificate of a search, the signer's or a candidate's, that
    /// meets the key-identifier rule of rssig's search webpki 0.103.16 does
    /// not have (PATH-039), with the rule
    /// (`rssig_path::key_identifier_rules`). Panics on a failure of no known
    /// kind.
    fn of_key_identifiers(signer: &[u8], candidates: &[CertificateDer<'_>]) -> Vec<(String, Self)> {
        use super::rssig_path::PathError;
        let candidates: Vec<&[u8]> = candidates.iter().map(|c| c.as_ref()).collect();
        super::rssig_path::key_identifier_rules(signer, &candidates)
            .into_iter()
            .map(|(der, error)| {
                let kind = match error {
                    PathError::MissingAuthorityKeyIdentifier => Self::MissingAuthorityKeyIdentifier,
                    PathError::MissingSubjectKeyIdentifier => Self::MissingSubjectKeyIdentifier,
                    other => panic!(
                        "{DIFFERENCE}: rssig's search fails {} under the key-identifier rule \
                         with {other:?}: a predicted difference of no known kind",
                        der_summary(der)
                    ),
                };
                (der_summary(der), kind)
            })
            .collect()
    }

    /// Every predicted difference of what a search is given, each with the certificate
    /// that has it: the signer's, each candidate's and each configured
    /// root's, by reading ([`Self::of`]), by name-constraint rule
    /// ([`Self::of_constraints`]) and by key-identifier rule
    /// ([`Self::of_key_identifiers`]), each with a directoryName constraint
    /// ([`Self::DirectoryNameConstraint`]) or a URI one over a URI
    /// ([`Self::UriNameConstraint`]), each self-issued candidate that may
    /// be exempt ([`Self::SelfIssuedIssuer`]), each date before 1970
    /// ([`Self::EarlyValidity`]), each candidate that does not read
    /// ([`Self::UnreadCandidate`]), and the search's names when two are spelled
    /// otherwise ([`Self::IssuerNameSpelling`]).
    fn of_search(
        signer: &[u8],
        candidates: &[CertificateDer<'_>],
        roots: &[CertificateDer<'_>],
    ) -> Vec<(String, Self)> {
        let mut found = Vec::new();
        let mut add = |der: &[u8], difference: Option<Self>| {
            if let Some(difference) = difference {
                found.push((der_summary(der), difference));
            }
        };
        let early =
            |der: &[u8]| super::rssig_path::has_early_validity(der).then_some(Self::EarlyValidity);
        add(signer, Self::of(signer));
        add(signer, early(signer));
        for candidate in candidates {
            let der = candidate.as_ref();
            let (rssig, webpki) = super::rssig_path::readings(der);
            let unread = rssig.is_err().then_some(Self::UnreadCandidate);
            add(
                der,
                Self::kind(rssig != webpki, webpki, || der_summary(der)),
            );
            add(der, unread);
            add(der, early(der));
        }
        found.extend(Self::of_constraints(signer, candidates, roots));
        found.extend(Self::of_key_identifiers(signer, candidates));
        let candidate_ders: Vec<&[u8]> = candidates.iter().map(|c| c.as_ref()).collect();
        let root_ders: Vec<&[u8]> = roots.iter().map(|r| r.as_ref()).collect();
        let (directory, uri) =
            super::rssig_path::directory_and_uri_constraints(signer, &candidate_ders, &root_ders);
        for der in directory {
            found.push((der_summary(der), Self::DirectoryNameConstraint));
        }
        for der in uri {
            found.push((der_summary(der), Self::UriNameConstraint));
        }
        for der in super::rssig_path::self_issued_rules(&candidate_ders, &root_ders) {
            found.push((der_summary(der), Self::SelfIssuedIssuer));
        }
        if super::rssig_path::spells_a_name_otherwise(signer, candidates, roots) {
            found.push(("the search's names".into(), Self::IssuerNameSpelling));
        }
        found
    }

    /// The predicted difference of a search in which rssig's builder made
    /// `calls` path-build calls: [`Self::PathBuildCalls`] past webpki's limit.
    /// Up to it, the two stop nowhere apart.
    fn of_build_calls(calls: usize) -> Option<(String, Self)> {
        (calls > super::rssig_path::Prediction::PATH_BUILD_CALLS).then(|| {
            (
                format!("the search's {calls} path-build calls"),
                Self::PathBuildCalls,
            )
        })
    }

    /// The predicted difference `der` has, if any: none where rssig's
    /// builder reads it as it does with its predicted differences undone;
    /// otherwise the kind that webpki's reading shows. A later variant
    /// tells its certificates apart here.
    fn of(der: &[u8]) -> Option<Self> {
        let (rssig, webpki) = super::rssig_path::readings(der);
        Self::kind(rssig != webpki, webpki, || der_summary(der))
    }

    /// [`Self::of`] with whether the readings differ and webpki's reading
    /// given. Panics on a difference of no known kind.
    ///
    /// The kind is read from webpki's error, which is sound while each rule
    /// of reading `cert::Reading::Webpki` undoes gives an error of its own
    /// (the name-constraint rules it undoes are the search's, not the
    /// reading's, and [`Self::of_constraints`] tells them apart). PATH-027's
    /// is `UnsupportedCriticalExtension`: the policy extensions are the only
    /// critical extensions rssig's builder lets through
    /// (`only_the_policy_extensions_have_the_predicted_difference` fails
    /// otherwise). PATH-045's is that of a field that is no `[3]`, given
    /// before any extension is read. The task that adds a rule whose error is
    /// one of these splits that reading per rule.
    fn kind(
        differs: bool,
        webpki: Result<(), super::rssig_path::PathError>,
        certificate: impl FnOnce() -> String,
    ) -> Option<Self> {
        use super::rssig_path::PathError;
        if !differs {
            return None;
        }
        match webpki {
            // Read with the policy extensions let through, the certificate
            // reads or fails otherwise; read as webpki, it fails on the
            // first critical extension it does not know. An unknown
            // critical extension that is not a policy one fails both alike,
            // so a difference with this error is PATH-027's.
            Err(PathError::UnsupportedCriticalExtension) => Some(Self::CriticalPolicyExtension),
            // A `[3]` that is itself no Extensions fails both alike, so a
            // difference with this error is a unique identifier's.
            Err(error) if error.is_no_extensions() => Some(Self::UniqueIdentifier),
            other => panic!(
                "{DIFFERENCE}: rssig's builder reads {} otherwise than {PREDICTION}, which \
                 reads it as {other:?}: a predicted difference of no known kind",
                certificate()
            ),
        }
    }
}

#[cfg(test)]
std::thread_local! {
    /// How long this thread's searches spent being compared, which a
    /// measurement of rssig's own time leaves out.
    pub(super) static SPENT: core::cell::Cell<core::time::Duration> =
        const { core::cell::Cell::new(core::time::Duration::ZERO) };
}

/// Panic unless `B` reads the signer as rssig's builder did (`first`): both
/// succeed, or both fail with the same report.
pub(super) fn compare_signer<B: PathBuilder, T>(
    der: &CertificateDer<'_>,
    first: &Result<T, VerificationError>,
) {
    let summary = || der_summary(der.as_ref());
    // The whole report as text, not its message alone.
    fn reported<V>(read: &Result<V, VerificationError>) -> anyhow::Result<()> {
        match read {
            Ok(_) => Ok(()),
            Err(error) => Err(anyhow::anyhow!("{}", serde_json::json!(error))),
        }
    }
    if let Some(difference) = PredictedDifference::of(der.as_ref()) {
        // webpki cannot read a signer with a critical policy extension
        // (PATH-027) or a unique identifier (PATH-045); it must refuse it as
        // predicted.
        compare_reading(
            &format!("signer, which has a predicted difference ({difference:?})"),
            &reported(&super::rssig_path::Prediction::signer(der)),
            &reported(&B::signer(der)),
            summary,
        );
    } else {
        compare_reading(
            "signer",
            &reported(first),
            &reported(&B::signer(der)),
            summary,
        );
    }
    count(&SIGNERS, |c| &mut c.signers);
}

/// Panic unless `B` reads the configured roots as rssig's builder did, or,
/// where one carries a unique identifier (PATH-045), refuses them as predicted.
pub(super) fn compare_anchors<B: PathBuilder, T>(
    roots: &[CertificateDer<'static>],
    first: &anyhow::Result<T>,
) {
    let summary = || roots_summary(roots);
    if roots
        .iter()
        .any(|root| super::rssig_path::root_reads_otherwise(root.as_ref()))
    {
        compare_reading(
            "anchors, one with a unique identifier",
            &super::rssig_path::Prediction::anchors(roots),
            &B::anchors(roots),
            summary,
        );
    } else {
        compare_reading("anchors", first, &B::anchors(roots), summary);
    }
    count(&ANCHORS, |c| &mut c.anchors);
}

/// Panic unless `B` reads one root being loaded as rssig's builder did
/// (`first`, the error loading reports): both read it, or both refuse it
/// with the same error text; one that carries a unique identifier (PATH-045)
/// `B` refuses as predicted. Root loading's own comparison, for every root
/// loaded, whether a verification reads it later or not.
pub(super) fn compare_root<B: PathBuilder, T>(
    root: &[u8],
    first: &Result<T, super::rssig_path::PathError>,
) {
    let roots = [CertificateDer::from(root.to_vec())];
    // The error text a builder gives, without the prefix `anchors` adds.
    let bare = |error: anyhow::Error| {
        let text = format!("{error:#}");
        let text = text
            .strip_prefix(ANCHOR_PREFIX)
            .map(String::from)
            .unwrap_or(text);
        anyhow::anyhow!("{text}")
    };
    let first = if super::rssig_path::root_reads_otherwise(root) {
        super::rssig_path::Prediction::anchors(&roots)
            .map(|_| ())
            .map_err(bare)
    } else {
        match first {
            Ok(_) => Ok(()),
            Err(error) => Err(anyhow::anyhow!("{}", error.text())),
        }
    };
    let second = B::anchors(&roots).map(|_| ()).map_err(bare);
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

/// A candidate the prediction offers: its intermediates and anchor roots.
type Offer = (Vec<Vec<u8>>, Vec<usize>);

/// What a search found.
type Found = Result<AcceptedPath, Box<SearchFailure>>;

/// The signatures one search checked, and the octets they are over; and the
/// what else it did, nothing for webpki's search, which does not tell it, so
/// [`same_checks`] does not compare that.
#[derive(Clone, Debug)]
pub(super) struct Checked {
    signatures: usize,
    octets: usize,
    did: Did,
}

/// A signature algorithm that counts what it is asked to check. Atomic, as
/// an algorithm must be `Sync`.
#[derive(Debug)]
struct Counting<'a> {
    algorithm: &'a dyn SignatureVerificationAlgorithm,
    signatures: &'a AtomicUsize,
    octets: &'a AtomicUsize,
}

impl SignatureVerificationAlgorithm for Counting<'_> {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.algorithm.public_key_alg_id()
    }
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.algorithm.signature_alg_id()
    }
    fn verify_signature(
        &self,
        key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        self.signatures.fetch_add(1, Ordering::Relaxed);
        self.octets.fetch_add(message.len(), Ordering::Relaxed);
        self.algorithm.verify_signature(key, message, signature)
    }
}

/// `search` with `request`, and the signatures it checked with the request's
/// algorithms and what else it did. The signatures rssig's check of a candidate makes are its own.
pub(super) fn counted<T>(
    request: &PathRequest<'_>,
    search: impl FnOnce(&PathRequest<'_>) -> T,
) -> (T, Checked) {
    let (signatures, octets) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let counting: Vec<_> = request
        .algorithms
        .iter()
        .map(|&algorithm| Counting {
            algorithm,
            signatures: &signatures,
            octets: &octets,
        })
        .collect();
    let algorithms: Vec<&dyn SignatureVerificationAlgorithm> = counting
        .iter()
        .map(|algorithm| algorithm as &dyn SignatureVerificationAlgorithm)
        .collect();
    let did = RefCell::new(Did::default());
    let found = search(&PathRequest {
        algorithms: &algorithms,
        did: Some(&did),
        ..*request
    });
    let checked = Checked {
        signatures: signatures.load(Ordering::Relaxed),
        octets: octets.load(Ordering::Relaxed),
        did: did.into_inner(),
    };
    (found, checked)
}

/// The candidates rssig's builder offered rssig's check, in order, with its
/// verdicts.
#[derive(Default)]
pub(super) struct Recording {
    offered: RefCell<Vec<Offered>>,
}

impl Recording {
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

/// Run `B`'s search on what rssig's builder searched, through `candidates`
/// that each builder run here reads for itself, replaying the
/// recorded verdicts, and panic on any difference from `first`, rssig's
/// builder's result, or in the signatures the two builders checked (`checked`,
/// from [`counted`]) and the octets they are over. Where the search has a
/// predicted difference, `B` is compared with the prediction instead
/// ([`compare_predicted`]). A root that
/// carries a unique identifier, which `B` refuses, is searched under without it
/// (`rssig_path::webpki_roots`, PATH-045). The signer
/// and the roots must already read alike ([`compare_signer`],
/// [`compare_anchors`]).
pub(super) fn compare_search<B: PathBuilder>(
    signer: &CertificateDer<'_>,
    roots: &[CertificateDer<'static>],
    candidates: &[CertificateDer<'_>],
    request: &PathRequest<'_>,
    recording: Recording,
    first: &Result<AcceptedPath, Box<SearchFailure>>,
    checked: Checked,
) -> Compared {
    let roots = &*super::rssig_path::webpki_roots(roots);
    let mut differences = PredictedDifference::of_search(signer.as_ref(), candidates, roots);
    assert!(
        !differences.is_empty() || checked.did.departures.is_empty(),
        "{DIFFERENCE}: {FIRST} took {:?} in a search of no predicted difference (signer {})",
        checked.did.departures,
        der_summary(signer.as_ref()),
    );
    differences.extend(PredictedDifference::of_build_calls(checked.did.build_calls));
    if !differences.is_empty() {
        let given = (signer, roots, candidates);
        if compare_predicted::<B>(given, request, recording, &differences, first, &checked) {
            count(&PREDICTED, |c| &mut c.predicted);
            if first.is_ok() {
                count(&PREDICTED_ACCEPTED, |c| &mut c.predicted_accepted);
            }
        } else {
            count(&PREDICTED_SIGNERS, |c| &mut c.predicted_signers);
            if first.is_ok() {
                count(&PREDICTED_SIGNERS_ACCEPTED, |c| {
                    &mut c.predicted_signers_accepted
                });
            }
        }
        return Compared::Predicted;
    }
    #[cfg(test)]
    let tally = Tally::default();
    let shadow = PathRequest {
        #[cfg(test)]
        tally: &tally,
        ..*request
    };
    let context = || {
        format!(
            "signer {}, {} candidate(s), {} root(s), time {}, usage {}",
            der_summary(signer.as_ref()),
            candidates.len(),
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
    let (second, second_checked) = counted(&shadow, |request| {
        let candidates = B::candidates(candidates, &TrustCache::default());
        B::search(
            &second_signer,
            &second_anchors,
            &candidates,
            request,
            &replay,
        )
    });
    assert!(
        next.get() == offered.len(),
        "{DIFFERENCE}: it offers {} candidate(s), {FIRST} offered {} ({})",
        next.get(),
        offered.len(),
        context()
    );
    // The result first, so a difference in it is named before the work done
    // for it.
    let compared = compare_results(FIRST, first, &second, webpkis_report, &context);
    same_checks(FIRST, &checked, &second_checked, &context);
    match compared {
        Compared::Accepted => count(&ACCEPTED, |c| &mut c.accepted),
        Compared::Rejected => count(&REJECTED, |c| &mut c.rejected),
        other => unreachable!("a search compared as {other:?}"),
    }
    compared
}

/// A predicted difference (PATH-027, PATH-004, PATH-005, PATH-020, PATH-022, PATH-023, PATH-036,
/// PATH-037, PATH-039, PATH-044, PATH-045, LIMIT-001), those of the search being
/// `differences`: `B` must do exactly what rssig's builder does with its
/// predicted differences undone. A signer read otherwise (PATH-027, PATH-045) reads in
/// neither (`compare_signer` compared that), so there is no search; one that
/// only meets a rule of the search reads alike and is searched. Otherwise the
/// prediction searches first and `B` must offer its candidates in its
/// order: each candidate rssig's builder offered gets the verdict rssig's
/// check gave it, and one it never offered (its search ended first) passes,
/// for both alike. Their results and the signatures each checked must be equal.
///
/// `first`, the result of rssig's builder, which did `checked`, is held to
/// the prediction too, where its search took no rule webpki lacks
/// (`Did::departures`), whatever it was given: whole ([`same_as_predicted`]),
/// or, past webpki's path-build calls, up to them
/// ([`same_until_webpkis_limit`]).
///
/// Whether a search was compared: not for a signer read otherwise.
fn compare_predicted<B: PathBuilder>(
    (signer, roots, candidates): (
        &CertificateDer<'_>,
        &[CertificateDer<'static>],
        &[CertificateDer<'_>],
    ),
    request: &PathRequest<'_>,
    recording: Recording,
    differences: &[(String, PredictedDifference)],
    first: &Result<AcceptedPath, Box<SearchFailure>>,
    checked: &Checked,
) -> bool {
    use super::rssig_path::Prediction;
    if PredictedDifference::of(signer.as_ref()).is_some() {
        return false;
    }
    let context = || {
        format!(
            "signer {}, {} candidate(s), with a predicted difference: {}, {} root(s), time {}, \
             usage {}",
            der_summary(signer.as_ref()),
            candidates.len(),
            differences
                .iter()
                .map(|(certificate, difference)| format!("{certificate} ({difference:?})"))
                .collect::<Vec<_>>()
                .join(", "),
            roots.len(),
            request.time,
            crate::domain::hex(request.usage),
        )
    };
    let offered = recording.offered.into_inner();
    // Of a path offered twice, the verdict given at the same place.
    let oracle = |at: usize, candidate: &CandidatePath<'_>| {
        offered
            .get(at)
            .into_iter()
            .chain(&offered)
            .find(|o| same_candidate(candidate, &o.intermediates, &o.anchor_roots))
            .map_or(Ok(()), |o| o.verdict.clone())
    };
    #[cfg(test)]
    let tally = Tally::default();
    let shadow = PathRequest {
        #[cfg(test)]
        tally: &tally,
        ..*request
    };
    let reading = |what| format!("{DIFFERENCE}: {what} reads differently ({})", context());
    let predicted_offers = RefCell::new(Vec::new());
    let (predicted, predicted_checked) = counted(&shadow, |request| {
        Prediction::search(
            &Prediction::signer(signer).unwrap_or_else(|_| panic!("{}", reading("the signer"))),
            &Prediction::anchors(roots).unwrap_or_else(|_| panic!("{}", reading("a root"))),
            &Prediction::candidates(candidates, &TrustCache::default()),
            request,
            &|candidate| {
                let at = predicted_offers.borrow().len();
                predicted_offers.borrow_mut().push((
                    candidate
                        .intermediates
                        .iter()
                        .map(|der| der.as_ref().to_vec())
                        .collect::<Vec<_>>(),
                    candidate.anchor_roots.clone(),
                ));
                oracle(at, candidate)
            },
        )
    });
    let predicted_offers = predicted_offers.into_inner();
    if checked.did.departures.is_empty() {
        if PredictedDifference::of_build_calls(checked.did.build_calls).is_some() {
            same_until_webpkis_limit(
                &offered,
                &predicted_offers,
                &predicted,
                &predicted_checked,
                &context,
            );
        } else {
            same_as_predicted(
                (&offered, first, checked),
                (&predicted_offers, &predicted, &predicted_checked),
                &context,
            );
        }
    }
    let next = Cell::new(0usize);
    let (second, second_checked) = counted(&shadow, |request| {
        B::search(
            &B::signer(signer).unwrap_or_else(|_| panic!("{}", reading("the signer"))),
            &B::anchors(roots).unwrap_or_else(|_| panic!("{}", reading("a root"))),
            &B::candidates(candidates, &TrustCache::default()),
            request,
            &|candidate| {
                let at = next.get();
                next.set(at + 1);
                let Some((intermediates, anchor_roots)) = predicted_offers.get(at) else {
                    panic!(
                        "{DIFFERENCE}: it offers candidate {at}, where {PREDICTION} offers only {} \
                     ({})",
                        predicted_offers.len(),
                        context()
                    );
                };
                assert!(
                    same_candidate(candidate, intermediates, anchor_roots),
                    "{DIFFERENCE}: candidate {at} is {}, {PREDICTION}'s is {} ({})",
                    describe(
                        &candidate
                            .intermediates
                            .iter()
                            .map(|der| der.as_ref().to_vec())
                            .collect::<Vec<_>>(),
                        &candidate.anchor_roots
                    ),
                    describe(intermediates, anchor_roots),
                    context()
                );
                oracle(at, candidate)
            },
        )
    });
    assert!(
        next.get() == predicted_offers.len(),
        "{DIFFERENCE}: it offers {} candidate(s), {PREDICTION} {} ({})",
        next.get(),
        predicted_offers.len(),
        context()
    );
    compare_results(PREDICTION, &predicted, &second, webpkis_report, &context);
    same_checks(PREDICTION, &predicted_checked, &second_checked, &context);
    true
}

/// LIMIT-001: panic unless the prediction of a search that took no rule webpki
/// lacks, but made more path-build calls than webpki's limit, stopped at it,
/// having offered what rssig's builder `offered` first. The two search alike up to that call, so a
/// prediction that ends otherwise shows that rssig's builder made calls it
/// need not have made.
fn same_until_webpkis_limit(
    offered: &[Offered],
    predicted_offers: &[(Vec<Vec<u8>>, Vec<usize>)],
    predicted: &Result<AcceptedPath, Box<SearchFailure>>,
    checked: &Checked,
    context: &dyn Fn() -> String,
) {
    let stopped = predicted.as_ref().is_err_and(|failure| {
        failure
            .report
            .details()
            .get("failure")
            .is_some_and(|failure| failure == "path_build_limit")
    });
    assert!(
        stopped && checked.did.build_calls == super::rssig_path::Prediction::PATH_BUILD_CALLS,
        "{DIFFERENCE}: {PREDICTION} ends after {} path-build calls, not at webpki's limit, where \
         {FIRST} went past it ({})",
        checked.did.build_calls,
        context()
    );
    assert!(
        offers_first(offered, predicted_offers),
        "{DIFFERENCE}: {FIRST} does not first offer the {} candidate(s) {PREDICTION} does ({})",
        predicted_offers.len(),
        context()
    );
}

/// Whether what rssig's builder `offered` begins with all the prediction did.
fn offers_first(offered: &[Offered], predicted: &[Offer]) -> bool {
    predicted.len() <= offered.len()
        && predicted
            .iter()
            .zip(offered)
            .all(|((intermediates, anchor_roots), offer)| {
                *intermediates == offer.intermediates && *anchor_roots == offer.anchor_roots
            })
}

/// Panic unless rssig's builder, whose search took no rule webpki lacks, did
/// all its prediction did: what it offered, its result, its report as it is,
/// the signatures it checked and its path-build calls.
fn same_as_predicted(
    (offered, first, checked): (&[Offered], &Found, &Checked),
    (predicted_offers, predicted, predicted_checked): (&[Offer], &Found, &Checked),
    context: &dyn Fn() -> String,
) {
    let context = || {
        format!(
            "compared: {PREDICTION}, of which the search took no rule; {}",
            context()
        )
    };
    assert!(
        predicted_offers.len() == offered.len() && offers_first(offered, predicted_offers),
        "{DIFFERENCE}: it offers {} candidate(s), not the {} {FIRST} did ({})",
        predicted_offers.len(),
        offered.len(),
        context()
    );
    compare_results(FIRST, first, predicted, |ours, _| ours.clone(), &context);
    same_checks(FIRST, checked, predicted_checked, &context);
    assert!(
        checked.did.build_calls == predicted_checked.did.build_calls,
        "{DIFFERENCE}: it makes {} path-build call(s), {FIRST} {} ({})",
        predicted_checked.did.build_calls,
        checked.did.build_calls,
        context()
    );
}

/// Panic unless the second builder checked the signatures `name`'s did.
fn same_checks(name: &str, first: &Checked, second: &Checked, context: &dyn Fn() -> String) {
    assert!(
        (second.signatures, second.octets) == (first.signatures, first.octets),
        "{DIFFERENCE}: it checks {} signature(s) over {} octet(s), {name} {} over {} ({})",
        second.signatures,
        second.octets,
        first.signatures,
        first.octets,
        context()
    );
}

/// Whether `candidate` is the path of `intermediates` to `anchor_roots`.
fn same_candidate(
    candidate: &CandidatePath<'_>,
    intermediates: &[Vec<u8>],
    anchor_roots: &[usize],
) -> bool {
    candidate.intermediates.len() == intermediates.len()
        && candidate
            .intermediates
            .iter()
            .zip(intermediates)
            .all(|(der, other)| der.as_ref() == other.as_slice())
        && candidate.anchor_roots == anchor_roots
}

/// The report webpki must give beside rssig's `ours`: one that lists
/// extKeyUsage purposes is compared as webpki reads them
/// (`PredictedDifference::MalformedExtKeyUsagePurpose`).
fn webpkis_report(ours: &serde_json::Value, theirs: &serde_json::Value) -> serde_json::Value {
    PredictedDifference::predicted_report(ours, theirs).1
}

/// Panic unless `second`, the second builder's result, is `first`, the
/// result of `name` (rssig's builder, or its prediction of webpki): the same
/// accepted path, or the same decisive failure, rejections and report, which
/// is `expected_report` of the two reports.
fn compare_results(
    name: &str,
    first: &Result<AcceptedPath, Box<SearchFailure>>,
    second: &Result<AcceptedPath, Box<SearchFailure>>,
    expected_report: fn(&serde_json::Value, &serde_json::Value) -> serde_json::Value,
    context: &dyn Fn() -> String,
) -> Compared {
    match (first, second) {
        (Ok(first), Ok(second)) => {
            assert!(
                first.intermediates == second.intermediates
                    && first.anchor_roots == second.anchor_roots,
                "{DIFFERENCE}: it accepts {}, {name} accepts {} ({})",
                accepted(second),
                accepted(first),
                context()
            );
            Compared::Accepted
        }
        (Err(first), Err(second)) => {
            assert!(
                first.decisive == second.decisive,
                "{DIFFERENCE}: its decisive failure is {:?}, {name}'s is {:?} ({})",
                second.decisive,
                first.decisive,
                context()
            );
            assert!(
                first.rejections == second.rejections,
                "{DIFFERENCE}: its rejections are {:?}, {name}'s are {:?} ({})",
                second.rejections,
                first.rejections,
                context()
            );
            let report = |failure: &SearchFailure| {
                serde_json::to_value(&failure.report).expect("a report serializes")
            };
            let expected = expected_report(&report(first), &report(second));
            assert!(
                expected == report(second),
                "{DIFFERENCE}: its report is {}, {name}'s is {} ({})",
                report(second),
                expected,
                context()
            );
            Compared::Rejected
        }
        (Ok(first), Err(second)) => panic!(
            "{DIFFERENCE}: it fails ({}), {name} accepts {} ({})",
            second.report.message,
            accepted(first),
            context()
        ),
        (Err(first), Ok(second)) => panic!(
            "{DIFFERENCE}: it accepts {}, {name} fails ({}) ({})",
            accepted(second),
            first.report.message,
            context()
        ),
    }
}

#[cfg(feature = "chain-harness")]
/// The rejection a verdict code stands for in [`compare_raw`]: `0` passes;
/// `1` to `10` are each one of rssig's rejections (`UndecodableRoot`, which
/// ranks as `3` does, has none); other values cycle. The
/// five that carry a certificate (`3`, `6` to `8` and `10`) take `certificate`,
/// the first input certificate x509-cert decodes that has no date before 1970
/// (the failure a validity rejection ranks as reads its validity, and webpki
/// offers no path with such a date, PATH-020); with none they are
/// `Unreadable`. `at` falls on both sides of a validity near the present.
fn verdict(code: u8, certificate: Option<&DecodedCertificate>) -> Result<(), PathRejection> {
    let at = 1_700_000_000 + u64::from(code) * 25_000_000;
    let certificate = || certificate.map(|c| Box::new(c.clone()));
    match code % 11 {
        0 => Ok(()),
        1 => Err(PathRejection::Unreadable),
        2 => Err(PathRejection::AnchorWithoutRoot),
        4 => Err(PathRejection::Revoked),
        5 => Err(PathRejection::RevocationUnknown),
        9 => Err(PathRejection::Policy(
            super::policy::PolicyFailure::NoValidPolicy,
            None,
        )),
        code => Err(match (code, certificate()) {
            (_, None) => PathRejection::Unreadable,
            (3, Some(certificate)) => PathRejection::LacksCertSign(certificate),
            (6, Some(certificate)) => PathRejection::ExtensionDefect(
                certificate,
                super::ExtensionDefect::Repeated(::der::asn1::ObjectIdentifier::new_unwrap(
                    "2.5.29.15",
                )),
            ),
            (7, Some(certificate)) => PathRejection::IssuedAfterSigning { certificate, at },
            (10, Some(certificate)) => PathRejection::ChainCarriesEku(certificate),
            (_, Some(certificate)) => PathRejection::ExpiredAtFraction { certificate, at },
        }),
    }
}

#[cfg(feature = "chain-harness")]
/// Compare the two builders on raw DER, as given (the fuzz target
/// `compare_paths`, through `harness::compare_paths`): the signer and roots
/// are read by both, and, when they read, one search is made by each, rssig's
/// check answering the i-th candidate with `verdict(i)`. The certificates are
/// not decoded by x509-cert first, unlike `TrustStore::verify`'s, so this
/// reaches what x509-cert would refuse too. Beside what was compared comes the failure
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
) -> (Compared, Option<VerificationError>) {
    let decoded = core::iter::once(&signer)
        .chain(candidates)
        .chain(roots)
        .filter_map(|der| DecodedCertificate::decode(der).ok())
        .find(|cert| {
            crate::early_time::not_before(cert) >= 0 && crate::early_time::not_after(cert) >= 0
        });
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
        (Err(error), _) => return (Compared::Readings, Some(error)),
        (_, Err(error)) => {
            let error = VerificationError::from_internal(
                error,
                crate::domain::ErrorCode::CertificateChainInvalid,
                crate::domain::Stage::CertificateChain,
            );
            return (Compared::Readings, Some(error));
        }
    };
    #[cfg(test)]
    let tally = Tally::default();
    let request = PathRequest {
        time,
        usage,
        algorithms,
        #[cfg(test)]
        tally: &tally,
        did: None,
    };
    let recording = Recording::default();
    let offered = Cell::new(0);
    let (first, checked) = counted(&request, |request| {
        let candidates = Rssig::candidates(&candidates, &TrustCache::default());
        Rssig::search(
            &first_signer,
            &first_anchors,
            &candidates,
            request,
            &|candidate| {
                let at = offered.get();
                offered.set(at + 1);
                recording.record(candidate, verdict(at))
            },
        )
    });
    let compared = compare_search::<Webpki>(
        &signer,
        &roots,
        &candidates,
        &request,
        recording,
        &first,
        checked,
    );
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
