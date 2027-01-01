//! The path-building seam (PATH-T027).
//!
//! A path builder finds candidate paths from the signer through untrusted
//! certificates to a configured root, applies its own checks to each, and
//! hands every candidate that passes them to rssig's check
//! (`PathEvaluator::check` in `path_check.rs`). rssig's rules (PATH-003 to
//! PATH-014 where rssig judges them, PATH-050, CRL-015, CRL-053, revocation, lifetime
//! signing and the fractional signing time) live in that check and in
//! `path_error`, which ranks the typed results this seam returns. Nothing
//! here names a builder's own types: rssig's own live in `rssig_path/`
//! (PATH-T028), the builder production uses since PATH-T029, and webpki's
//! in `webpki_path.rs`, which runs only in test builds, beside rssig's, in
//! the path differential (`differential.rs`).
use super::{DecodedCertificate, TrustCache};
use crate::domain::VerificationError;
#[cfg(test)]
use crate::verify::budget::Tally;
use alloc::{boxed::Box, vec::Vec};
use anyhow::Result;
use rustls_pki_types::{CertificateDer, SignatureVerificationAlgorithm};

/// A path builder.
///
/// `signer` and `anchors` are separate steps so that each fails where
/// `TrustStore::verify` has always asked for it: the signer before the
/// loaded roots, the anchors after. `candidates` is one
/// so that what a builder reads of them can serve more searches than one.
pub(super) trait PathBuilder {
    /// The signer, read the way the builder needs it.
    type Signer<'a>;
    /// The configured roots, read as anchors.
    type Anchors<'a>;
    /// The untrusted certificates a path may use as issuers.
    type Candidates<'a>;
    /// Read the signer (DER, as the file holds it: PATH-032); fails for one
    /// the builder cannot read, with that failure's report (PATH-016), which
    /// does not name the certificate.
    fn signer<'a>(
        der: &'a CertificateDer<'a>,
    ) -> core::result::Result<Self::Signer<'a>, VerificationError>;
    /// Read the configured roots, in configuration order; fails for one the
    /// builder cannot use as an anchor.
    fn anchors<'a>(roots: &'a [CertificateDer<'static>]) -> Result<Self::Anchors<'a>>;
    /// The certificates `octets` (DER, as the file holds them: PATH-032) as
    /// chain candidates only, never anchors, for searches of the verification
    /// that reads the store by `trust`. None is read, so one that does not read fails
    /// nothing here.
    fn candidates<'a>(octets: &'a [CertificateDer<'a>], trust: &TrustCache)
    -> Self::Candidates<'a>;
    /// Search for a path from `signer` through `candidates` to one of
    /// `anchors` that passes the builder's checks and `check`. Every path that
    /// passes the builder's checks is offered to `check`, in the order the
    /// builder tries them, until one passes.
    fn search(
        signer: &Self::Signer<'_>,
        anchors: &Self::Anchors<'_>,
        candidates: &Self::Candidates<'_>,
        request: &PathRequest<'_>,
        check: &dyn Fn(&CandidatePath<'_>) -> core::result::Result<(), PathRejection>,
    ) -> core::result::Result<AcceptedPath, Box<SearchFailure>>;
}

/// What a search needs besides the signer, the anchors and the candidates.
#[derive(Clone, Copy)]
pub(super) struct PathRequest<'a> {
    /// The time every certificate on a path must be valid at, in seconds.
    pub(super) time: u64,
    /// The extended key usage the path must permit: a certificate on it that
    /// carries an extKeyUsage must list it. The signer's own is judged before
    /// any search (`SignerRequirements`).
    pub(super) usage: &'static [u8],
    /// The signature algorithms a path's signatures are verified with:
    /// `crypto::ALGORITHMS` in production.
    pub(super) algorithms: &'a [&'a dyn SignatureVerificationAlgorithm],
    /// What the search adds its work to.
    #[cfg(test)]
    pub(super) tally: &'a Tally,
    /// Where rssig's builder leaves what the search did, for the path
    /// differential (`differential::counted`).
    #[cfg(feature = "path-differential")]
    pub(super) did: Option<&'a core::cell::RefCell<Did>>,
}

/// Test-only: what a search of rssig's builder did that its result does not
/// tell, for the path differential.
#[cfg(feature = "path-differential")]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Did {
    /// The path-build calls it made.
    pub(super) build_calls: usize,
    /// The decision entry of each rule webpki 0.103.16 lacks that it took
    /// where webpki may do otherwise, the signer's reading apart, which comes
    /// before the search. With none, it did as webpki does, up to webpki's
    /// path-build calls (LIMIT-001, which `build_calls` tells).
    pub(super) departures: alloc::collections::BTreeSet<&'static str>,
}

/// A candidate path the builder's own checks accept, offered to rssig's.
pub(super) struct CandidatePath<'p> {
    /// The issuers between the signer and the anchor, the signer's issuer
    /// first.
    pub(super) intermediates: Vec<CertificateDer<'p>>,
    /// The anchor, as the configured roots it stands for: every root that is
    /// the same anchor to the builder (one name, key and name constraints),
    /// by index in configuration order. Never empty.
    pub(super) anchor_roots: Vec<usize>,
}

/// The path a search accepted: the candidate rssig's check passed, where the
/// search stops.
pub(super) struct AcceptedPath {
    /// The issuers between the signer and the anchor, the signer's issuer
    /// first.
    pub(super) intermediates: Vec<CertificateDer<'static>>,
    /// As in [`CandidatePath::anchor_roots`].
    pub(super) anchor_roots: Vec<usize>,
}

/// Why rssig's check rejected one candidate path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum PathRejection {
    /// A certificate on the path could not be read, or did not re-encode.
    Unreadable,
    /// The anchor stands for no configured root rssig holds.
    AnchorWithoutRoot,
    /// PATH-013, PATH-014 or PATH-006: an intermediate's extensions; PATH-050:
    /// its issuer name.
    CertificateDefect(Box<DecodedCertificate>, super::CertificateDefect),
    /// A CA certificate issued after the lifetime signing time `at`.
    IssuedAfterSigning {
        certificate: Box<DecodedCertificate>,
        at: u64,
    },
    /// TIME-005: the signer or a CA expires within the whole second `at` of
    /// a fractional signing time.
    ExpiredAtFraction {
        certificate: Box<DecodedCertificate>,
        at: u64,
    },
    /// PATH-008: this CA certificate's KeyUsage lacks keyCertSign.
    LacksCertSign(Box<DecodedCertificate>),
    /// PATH-007: the signer carries no extKeyUsage, so the path is accepted
    /// only when no other certificate on it carries one, the configured
    /// root included; `certificate` is the first that does.
    ChainCarriesEku(Box<DecodedCertificate>),
    /// PATH-013 and PATH-014, only before the first request (CRL-011): the
    /// path passes every check but ends at a root with an extension that is
    /// there twice or does not decode.
    /// Its failure is the result when no other path passes.
    DefectiveRoot,
    /// A certificate on the path is revoked.
    Revoked,
    /// A certificate on the path has no usable CRL.
    RevocationUnknown,
    /// PATH-027 to PATH-029: the path's certificate policies fail, naming
    /// the certificate whose extension decides it, when one does.
    Policy(
        super::policy::PolicyFailure,
        Option<Box<DecodedCertificate>>,
    ),
}

/// Why a search found no path.
pub(super) struct SearchFailure {
    /// Every candidate rssig's check rejected, in the order tried.
    pub(super) rejections: Vec<PathRejection>,
    /// What the builder's own ranking of every candidate's failure kept.
    pub(super) decisive: Decisive,
    /// The builder's report of that failure, for when rssig's ranking
    /// (`path_error`) has nothing more specific.
    pub(super) report: VerificationError,
    /// Whether a path was not followed for its depth, whatever failure was
    /// kept: read of a CRL signer's search alone (LIMIT-011), and never set by
    /// webpki's builder, which makes none.
    pub(super) too_deep: bool,
}

/// The failure a builder's ranking kept across every candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Decisive {
    /// The rejection at this index of [`SearchFailure::rejections`], which
    /// the builder keeps in range. A
    /// builder that ranks rejections as its own errors reads its own error
    /// equal to one a rejection is ranked as as that rejection, as rssig
    /// always read webpki's (webpki's own `BadDer` as `Unreadable`, say); the
    /// builder's `report` of the two is the same.
    Rejection(usize),
    /// One of the builder's own search limits decides, and no other
    /// candidate's status is final. For webpki that is a limit that stops the
    /// search (calls, signature checks, name-constraint comparisons), or the
    /// depth limit, which does not stop it and decides only when no other
    /// candidate's failure ranks higher.
    SearchLimit,
    /// No candidate failed for a reason the builder ranks: no issuer was
    /// found, or every one found was rejected without a rank (as
    /// [`PathRejection::LacksCertSign`] is).
    UnknownIssuer,
    /// A failure of the builder's own checks.
    Builder,
}

impl SearchFailure {
    /// The rejection the builder's ranking kept, if one did.
    pub(super) fn decisive_rejection(&self) -> Option<&PathRejection> {
        match self.decisive {
            Decisive::Rejection(index) => {
                debug_assert!(
                    index < self.rejections.len(),
                    "a decisive rejection the builder did not return"
                );
                self.rejections.get(index)
            }
            _ => None,
        }
    }
}
