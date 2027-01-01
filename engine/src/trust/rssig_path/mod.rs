//! rssig's own path builder behind the seam (`path.rs`), PATH-T028: the one
//! `TrustStore::verify` builds every production path with (PATH-T029), and
//! the one root loading reads a configured root with (`read_anchor`). With
//! the test-only `path-differential` feature, webpki (`webpki_path.rs`) runs
//! beside it on every search and every root loaded, and any difference
//! panics (`differential.rs`).
//!
//! The builder is written for rssig, around RFC 5280 section 6.1 and
//! rssig's rules, and agrees with webpki 0.103.16 exactly, including where
//! webpki departs from RFC 5280 (every such place names the task that will
//! decide it), but for the rules rssig decided otherwise on purpose: the
//! path differential's predicted differences (PATH-003, PATH-004, PATH-005, PATH-020, PATH-022, PATH-023,
//! PATH-027, PATH-037, PATH-039, PATH-044, PATH-045, LIMIT-001), which
//! `Reading::Webpki` undoes. Each rule,
//! with the decision entry that owns it and the webpki source it was matched against, is
//! listed in `docs/path-builder.md`.
//!
//! A search is depth-first from the signer. At each certificate it applies
//! the checks that need no issuer (validity, basicConstraints and the path
//! length, extKeyUsage), then tries each configured root that names the
//! certificate's issuer, in configuration order, and then each candidate
//! issuer, in the order given. When a root issues the top of the path, the
//! whole path's signatures, name constraints and key identifiers (PATH-039)
//! are checked and the path is offered to rssig's check; the first path that check passes is accepted.
//! Each failure is ranked, and the search keeps the first of the highest
//! rank, and beside it whether a path was not followed for its depth
//! (LIMIT-011).
mod cert;
mod distrusted;
mod error;
mod names;
/// Shared with rssig's CRL reader (`rssig_crl.rs`, CRL-T093).
pub(super) mod reader;
#[cfg(test)]
pub(super) mod tests;

use super::TrustCache;
use super::names::{CanonicalName, NameDigest, NameKey};
use super::path::{
    AcceptedPath, CandidatePath, Decisive, PathBuilder, PathRejection, PathRequest, SearchFailure,
};
use crate::domain::VerificationError;
use crate::early_time::{is_after, not_after, not_before};
#[cfg(test)]
use crate::verify::budget::Tally;
use alloc::{
    boxed::Box,
    collections::{BTreeMap, BinaryHeap},
    rc::Rc,
    vec::Vec,
};
use anyhow::Result;
pub(super) use cert::Reading;
pub(crate) use cert::{Anchor, AnchorFields};
use cert::{Cert, Remembered};
use core::cell::{OnceCell, RefCell};
use core::time::Duration;
pub(crate) use error::PathError;
/// The OID and algorithm reading `webpki_error` (test-only) shares, as the
/// octets are the same on both sides (LIB-T021).
#[cfg(any(test, feature = "path-differential"))]
pub(crate) use error::{
    LISTED_PURPOSES, algorithm_oid, long_purpose_text, purpose_text, required_eku_message,
};
use error::{RequiredEkuNotFoundContext, Structure};
use reader::{
    GENERALIZED_TIME, OID, Reader, SEQUENCE, UTC_TIME, nested, optional_boolean, read_all,
    read_all_optional, small_unsigned, whole_octets,
};
use rustls_pki_types::{CertificateDer, SignatureVerificationAlgorithm, UnixTime};

/// The first year webpki 0.103.16 reads (`time.rs`, `UnixTime::from_der`).
#[cfg(any(
    test,
    feature = "crl-differential",
    feature = "path-differential",
    all(feature = "revocation-crosscheck", debug_assertions)
))]
pub(super) const FROM_1970: i64 = 1970;

/// At most this many signature checks in one search; one more ends it with
/// `MaximumSignatureChecksExceeded`. webpki 0.103.16 `verify_cert.rs`,
/// `Budget::default`, `signatures`.
pub(super) const MAX_SIGNATURE_CHECKS: usize = 100;
/// At most this many candidate issuers tried in one search (path-build
/// calls); one more ends it with `MaximumPathBuildCallsExceeded`. Bouncy
/// Castle's default count of nodes for one path build (bc-java e03fee0b
/// `PKIXCertPathBuilderSpi.java:101`, checked at `:142`), which counts the
/// target too (LIMIT-001).
pub(super) const MAX_PATH_BUILD_CALLS: usize = 262_144;
/// Test-only: the same limit of webpki 0.103.16 (`verify_cert.rs`,
/// `Budget::default`, `build_chain_calls`), which a search that reads as
/// webpki does stops at (`Reading::Webpki`).
#[cfg(any(
    feature = "path-differential",
    all(feature = "revocation-crosscheck", debug_assertions)
))]
const WEBPKI_PATH_BUILD_CALLS: usize = 200_000;
/// At most this many subtrees read in one search; one more ends it with
/// `MaximumNameConstraintComparisonsExceeded`. webpki 0.103.16
/// `verify_cert.rs`, `Budget::default`, `name_constraint_comparisons`.
pub(super) const MAX_NAME_CONSTRAINT_COMPARISONS: usize = 250_000;
/// At most this many issuers between the signer and the anchor; a candidate
/// that would be one more is rejected with `MaximumPathDepthExceeded`, which
/// does not end the search. webpki 0.103.16 `verify_cert.rs`,
/// `MAX_SUB_CA_COUNT`.
pub(super) const MAX_INTERMEDIATES: usize = 6;

/// rssig's path builder.
pub(crate) struct Rssig;

/// Read a configured root as an anchor, as a search reads it: root loading's
/// check (`loading.rs`), so that a store holds only roots every search can
/// read (PATH-011).
pub(crate) fn read_anchor(der: &[u8]) -> core::result::Result<(), PathError> {
    Anchor::read(der).map(|_| ())
}

/// Where each of `anchors`, which the builder read from `roots`, stands in its
/// root, for [`anchors_from`].
pub(super) fn anchor_fields(
    roots: &[CertificateDer<'_>],
    anchors: &[Anchor<'_>],
) -> Result<Vec<AnchorFields>> {
    anyhow::ensure!(
        roots.len() == anchors.len(),
        "the anchors are not one for each configured root"
    );
    roots
        .iter()
        .zip(anchors)
        .map(|(root, anchor)| {
            AnchorFields::of(anchor, root.as_ref())
                .ok_or_else(|| anyhow::anyhow!("an anchor's field is not part of its root"))
        })
        .collect()
}

/// The anchors `PathBuilder::anchors` read from `roots`, had again from
/// where they stand in them (LIMIT-T029).
pub(super) fn anchors_from<'a>(
    roots: &'a [CertificateDer<'static>],
    fields: &[AnchorFields],
) -> Vec<Anchor<'a>> {
    roots
        .iter()
        .zip(fields)
        .map(|(root, fields)| fields.anchor(root.as_ref()))
        .collect()
}

/// An anchor keeps no extension but its name constraints, so a root's
/// extKeyUsage cannot steer a search (RDP's `usage_steers_the_path`,
/// LIMIT-T007): this stops compiling if `Anchor` gains a field.
#[cfg(test)]
pub(crate) fn anchors_hold_no_usage(root: &[u8]) {
    let Anchor {
        subject: _,
        spki: _,
        name_constraints: _,
    } = Anchor::read(root).unwrap();
}

/// Each of `roots` as an anchor, read as `reading` does; the first that does
/// not read fails them all.
fn anchors<'a>(roots: &'a [CertificateDer<'static>], reading: Reading) -> Result<Vec<Anchor<'a>>> {
    roots
        .iter()
        .map(|root| {
            Anchor::read_as(root.as_ref(), reading)
                .map_err(|e| anyhow::anyhow!("unsupported configured trust anchor: {}", e.text()))
        })
        .collect()
}

impl PathBuilder for Rssig {
    type Signer<'a> = Cert<'a>;
    type Anchors<'a> = Vec<Anchor<'a>>;
    type Candidates<'a> = Candidates<'a>;

    fn signer<'a>(
        der: &'a CertificateDer<'a>,
    ) -> core::result::Result<Self::Signer<'a>, VerificationError> {
        Cert::read(der.as_ref()).map_err(|e| e.signer_error())
    }

    fn anchors<'a>(roots: &'a [CertificateDer<'static>]) -> Result<Self::Anchors<'a>> {
        anchors(roots, Reading::Rssig)
    }

    fn candidates<'a>(
        octets: &'a [CertificateDer<'a>],
        trust: &TrustCache,
    ) -> Self::Candidates<'a> {
        Candidates::new(octets, Reading::Rssig, trust.names())
    }

    fn search(
        signer: &Self::Signer<'_>,
        anchors: &Self::Anchors<'_>,
        candidates: &Self::Candidates<'_>,
        request: &PathRequest<'_>,
        check: &dyn Fn(&CandidatePath<'_>) -> core::result::Result<(), PathRejection>,
    ) -> core::result::Result<AcceptedPath, Box<SearchFailure>> {
        search(Role::Signer, signer, anchors, candidates, request, check)
    }
}

/// Test-only: rssig's builder with every predicted difference from webpki
/// 0.103.16 undone (`Reading::Webpki`): the path differential's prediction
/// of what webpki does (`differential.rs`). It refuses a root that carries a
/// unique identifier, as webpki does (PATH-045); its search applies an anchor's name constraints as webpki does
/// (PATH-022, PATH-023), exempts no self-issued issuer (PATH-004, PATH-005) and stops after webpki's path-build calls (LIMIT-001).
#[cfg(feature = "path-differential")]
pub(crate) struct Prediction;

#[cfg(feature = "path-differential")]
impl Prediction {
    /// The path-build calls after which webpki 0.103.16 stops a search, and
    /// this builder with it.
    pub(crate) const PATH_BUILD_CALLS: usize = WEBPKI_PATH_BUILD_CALLS;
}

#[cfg(feature = "path-differential")]
impl PathBuilder for Prediction {
    type Signer<'a> = Cert<'a>;
    type Anchors<'a> = Vec<Anchor<'a>>;
    type Candidates<'a> = Candidates<'a>;

    fn signer<'a>(
        der: &'a CertificateDer<'a>,
    ) -> core::result::Result<Self::Signer<'a>, VerificationError> {
        Cert::read_as(der.as_ref(), Reading::Webpki).map_err(|e| e.signer_error())
    }

    fn anchors<'a>(roots: &'a [CertificateDer<'static>]) -> Result<Self::Anchors<'a>> {
        anchors(roots, Reading::Webpki)
    }

    /// With names of their own, since webpki's classes are by a name's bytes
    /// and those of the verification are not (`Names`).
    fn candidates<'a>(octets: &'a [CertificateDer<'a>], _: &TrustCache) -> Self::Candidates<'a> {
        Candidates::new(octets, Reading::Webpki, Rc::default())
    }

    fn search(
        signer: &Self::Signer<'_>,
        anchors: &Self::Anchors<'_>,
        candidates: &Self::Candidates<'_>,
        request: &PathRequest<'_>,
        check: &dyn Fn(&CandidatePath<'_>) -> core::result::Result<(), PathRejection>,
    ) -> core::result::Result<AcceptedPath, Box<SearchFailure>> {
        #[cfg(all(test, feature = "std"))]
        let _uncounted = Uncounted::new();
        search(Role::Signer, signer, anchors, candidates, request, check)
    }
}

/// Whether `der` reads otherwise as rssig's builder reads it than with its
/// predicted differences undone: a certificate on which the builders differ
/// by design (the path differential's predicted difference). That is not
/// only one rssig reads and webpki does not: one with a critical policy
/// extension and, after it, an extension rssig refuses fails in both, with
/// another error in each. The revocation cross-check skips such a path; the
/// path differential types the difference (`PredictedDifference::of`).
#[cfg(all(feature = "revocation-crosscheck", debug_assertions))]
pub(crate) fn has_predicted_difference(der: &[u8]) -> bool {
    let (rssig, webpki) = readings(der);
    rssig != webpki || has_early_validity(der)
}

/// Test-only: whether `der` reads and one of the dates of its validity is
/// before 1970, which webpki 0.103.16 fails (`BadDerTime`) where the search
/// checks its validity and rssig reads (PATH-020). A date that does not read
/// fails both alike, and the one before it decides which failure webpki has.
#[cfg(any(
    feature = "path-differential",
    all(feature = "revocation-crosscheck", debug_assertions)
))]
pub(crate) fn has_early_validity(der: &[u8]) -> bool {
    let Ok(cert) = Cert::read(der) else {
        return false;
    };
    is_early(cert.validity)
}

/// Test-only: [`has_early_validity`] of a certificate that reads, by its
/// validity's content octets.
#[cfg(any(
    feature = "path-differential",
    all(feature = "revocation-crosscheck", debug_assertions)
))]
fn is_early(validity: &[u8]) -> bool {
    let mut validity = Reader::new(validity);
    core::iter::from_fn(|| read_time(&mut validity, Reading::Rssig.first_year()).ok())
        .take(2)
        .any(|seconds| seconds < 0)
}

/// Test-only: the error webpki 0.103.16 fails the names of `certificates` with, from
/// the one `anchor` issued down to the signer, under the name constraints
/// among them and the anchor's, though rssig's rules pass them: it fails every
/// rfc822Name under an rfc822Name constraint, every URI under a URI one, every
/// name under a directoryName one (PATH-022) and a wildcard dNSName it takes for one
/// an excluded leading period covers (PATH-023), and exempts no self-issued intermediate (PATH-005), so it
/// may also find a name or a constraint rssig does not compare malformed. The revocation
/// cross-check predicts webpki's result by it for a path rssig accepts, so
/// names rssig's rules fail are not predicted, and webpki's failure of them
/// panics.
#[cfg(all(feature = "revocation-crosscheck", debug_assertions))]
pub(crate) fn webpki_refuses_names(anchor: &[u8], certificates: &[&[u8]]) -> Option<PathError> {
    let anchor = Anchor::read(anchor).expect("an accepted path's issuer reads as an anchor");
    let certificates: Vec<Cert<'_>> = certificates
        .iter()
        .map(|der| Cert::read(der).expect("an accepted path's certificate reads"))
        .collect();
    let path: Vec<&Cert<'_>> = certificates.iter().collect();
    let name = |name| CanonicalName::new(name_der(name));
    let signer = path.len().saturating_sub(1);
    let exempt: Vec<bool> = path
        .iter()
        .enumerate()
        .map(|(at, cert)| at != signer && name(cert.subject).matches(&name(cert.issuer)))
        .collect();
    let none = alloc::vec![false; path.len()];
    let names = |reading| {
        names::check_path(
            &path,
            match reading {
                Reading::Rssig => &exempt,
                Reading::Webpki => &none,
            },
            anchor.name_constraints,
            &mut names::Directories::default(),
            &mut Limits::of(reading),
            reading,
        )
    };
    names(Reading::Rssig)
        .ok()
        .and_then(|()| names(Reading::Webpki).err())
}

/// How `der` reads as rssig's builder reads it, and with every predicted
/// difference undone, as webpki 0.103.16 reads it: what tells whether a
/// certificate has a predicted difference, and its kind
/// (`differential.rs`, `PredictedDifference::of`).
#[cfg(any(
    feature = "path-differential",
    all(feature = "revocation-crosscheck", debug_assertions)
))]
pub(crate) fn readings(
    der: &[u8],
) -> (
    core::result::Result<(), PathError>,
    core::result::Result<(), PathError>,
) {
    (
        Cert::read(der).map(|_| ()),
        Cert::read_as(der, Reading::Webpki).map(|_| ()),
    )
}

/// Test-only: `der`, a certificate, without its `[1]` and `[2]` fields, which
/// are its issuerUniqueID and subjectUniqueID; `None` when it has neither, or
/// is not read so far.
#[cfg(any(
    feature = "path-differential",
    all(feature = "revocation-crosscheck", debug_assertions)
))]
fn without_unique_identifiers(der: &[u8]) -> Option<Vec<u8>> {
    let element = |tag: u8, body: &[u8]| {
        let [high, low] = u16::try_from(body.len()).ok()?.to_be_bytes();
        Some(match body.len() {
            0..=0x7f => [&[tag, low], body].concat(),
            0x80..=0xff => [&[tag, 0x81, low], body].concat(),
            _ => [&[tag, 0x82, high, low], body].concat(),
        })
    };
    let mut outer = Reader::new(Reader::new(der).expect(SEQUENCE).ok()?);
    let mut tbs = Reader::new(outer.expect(SEQUENCE).ok()?);
    let (mut kept, mut found) = (Vec::new(), false);
    while !tbs.at_end() {
        let (tag, value) = tbs.tlv().ok()?;
        if matches!(
            tag,
            reader::CONTEXT_1_PRIMITIVE | reader::CONTEXT_2_PRIMITIVE
        ) {
            found = true;
        } else {
            kept.extend(element(tag, value)?);
        }
    }
    if !found {
        return None;
    }
    let mut body = element(SEQUENCE, &kept)?;
    body.extend_from_slice(outer.read_to_end());
    element(SEQUENCE, &body)
}

/// Test-only: `roots` as webpki 0.103.16 can read them: one that carries a
/// unique identifier, which webpki refuses (PATH-045), stands without it. The
/// stand-in has the root's name, key and name constraints, all an anchor is
/// (PATH-011).
#[cfg(any(
    feature = "path-differential",
    all(feature = "revocation-crosscheck", debug_assertions)
))]
pub(crate) fn webpki_roots<'a>(
    roots: &'a [CertificateDer<'static>],
) -> alloc::borrow::Cow<'a, [CertificateDer<'static>]> {
    let mut stand_ins = alloc::borrow::Cow::Borrowed(roots);
    for (at, root) in roots.iter().enumerate() {
        if let Some(der) = without_unique_identifiers(root.as_ref()) {
            stand_ins.to_mut()[at] = CertificateDer::from(der);
        }
    }
    stand_ins
}

/// Test-only: whether `root` reads otherwise as rssig's builder reads an anchor
/// than as webpki 0.103.16 does: it carries a unique identifier (PATH-045),
/// the one rule of a certificate's reading that touches a root, so the path
/// differential compares webpki's reading with `Prediction`'s.
#[cfg(feature = "path-differential")]
pub(crate) fn root_reads_otherwise(root: &[u8]) -> bool {
    let read = |reading| Anchor::read_as(root, reading).map(|_| ());
    read(Reading::Rssig) != read(Reading::Webpki)
}

/// Test-only: a name-constraint rule of rssig's search that webpki 0.103.16
/// does not have (`constraint_rules`).
#[cfg(feature = "path-differential")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConstraintRule {
    Empty,
    LeadingPeriod,
    Email,
}

/// Whether `cert`'s basicConstraints says cA, as far as it reads.
fn asserts_ca(cert: &Cert<'_>) -> bool {
    cert.extension(Remembered::BasicConstraints)
        .is_some_and(|value| optional_boolean(&mut Reader::new(value)) == Ok(true))
}

/// Test-only: whether `der` is a signer that is a CA, which rssig accepts
/// (PATH-003) and webpki 0.103.16 refuses (`CaUsedAsEndEntity`).
#[cfg(feature = "path-differential")]
pub(crate) fn is_ca_signer(der: &[u8]) -> bool {
    Cert::read(der).is_ok_and(|cert| asserts_ca(&cert))
}

/// Test-only: each certificate of a search under whose name-constraint rule
/// webpki 0.103.16 lacks (PATH-022, PATH-023) rssig's search may end
/// otherwise than webpki's: a search with one is one in which
/// rssig's builder may differ from webpki by design, so the path
/// differential compares webpki with `Prediction` there
/// (`PredictedDifference::of_constraints`). A candidate
/// or a configured root, read as an anchor is, for its name constraints
/// only: `Empty` for neither subtree list or an empty one (`names::empty`);
/// `LeadingPeriod` for an excluded dNSName subtree with one, when the signer or
/// a candidate has a wildcard dNSName, the only name webpki compares with it
/// otherwise (`names::may_hold_wildcard`); and `Email` when it has an
/// rfc822Name subtree and the signer or a candidate an email name, which
/// webpki does not compare with it (`names::holds_email_name`). A certificate that does
/// not read has none.
#[cfg(feature = "path-differential")]
pub(crate) fn constraint_rules<'a>(
    signer: &'a [u8],
    candidates: &[&'a [u8]],
    roots: &[&'a [u8]],
) -> Vec<(&'a [u8], ConstraintRule)> {
    let wildcard = core::iter::once(signer)
        .chain(candidates.iter().copied())
        .any(names::may_hold_wildcard);
    let email = core::iter::once(signer)
        .chain(candidates.iter().copied())
        .any(names::holds_email_name);
    let mut found = Vec::new();
    for der in candidates.iter().chain(roots).copied() {
        let Some(constraints) = Anchor::read(der)
            .ok()
            .and_then(|anchor| anchor.name_constraints)
        else {
            continue;
        };
        if email && names::constrained_forms(constraints).email {
            found.push((der, ConstraintRule::Email));
        }
        match names::constraints_rule(constraints) {
            Some(ConstraintRule::LeadingPeriod) if !wildcard => {}
            Some(rule) => found.push((der, rule)),
            None => {}
        }
    }
    found
}

/// Test-only: each candidate and configured root with a directoryName
/// constraint, and each with a URI one where the signer or a candidate holds
/// a URI. rssig's search compares each subject, or that URI, with it
/// (PATH-022) and webpki 0.103.16 fails each under it: the path differential's
/// `PredictedDifference::DirectoryNameConstraint` and `UriNameConstraint`.
#[cfg(feature = "path-differential")]
pub(crate) fn directory_and_uri_constraints<'a>(
    signer: &'a [u8],
    candidates: &[&'a [u8]],
    roots: &[&'a [u8]],
) -> (Vec<&'a [u8]>, Vec<&'a [u8]>) {
    let (mut directory, mut uri) = (Vec::new(), Vec::new());
    for der in candidates.iter().chain(roots).copied() {
        let anchor = Anchor::read(der).ok();
        let Some(constraints) = anchor.and_then(|anchor| anchor.name_constraints) else {
            continue;
        };
        let forms = names::constrained_forms(constraints);
        if forms.directory {
            directory.push(der);
        }
        if forms.uri {
            uri.push(der);
        }
    }
    let mut certificates = core::iter::once(signer).chain(candidates.iter().copied());
    if !uri.is_empty() && !certificates.any(names::holds_uri) {
        uri.clear();
    }
    (directory, uri)
}

/// Test-only: each self-issued candidate rssig's search may exempt where
/// webpki 0.103.16 does not: from name constraints (PATH-005), where a
/// candidate or root carries any, or from the path length (PATH-004), where a
/// candidate limits it and one of the same name and another key could stand
/// above this one. The path differential's
/// `PredictedDifference::SelfIssuedIssuer`.
#[cfg(feature = "path-differential")]
pub(crate) fn self_issued_rules<'a>(candidates: &[&'a [u8]], roots: &[&'a [u8]]) -> Vec<&'a [u8]> {
    let read: Vec<Cert<'a>> = candidates
        .iter()
        .filter_map(|der| Cert::read(der).ok())
        .collect();
    let constrained = read
        .iter()
        .any(|cert| cert.extension(Remembered::NameConstraints).is_some())
        || roots
            .iter()
            .filter_map(|root| Anchor::read(root).ok())
            .any(|root| root.name_constraints.is_some());
    let limited = read.iter().any(|cert| {
        cert.extension(Remembered::BasicConstraints)
            .is_some_and(|value| {
                let mut value = Reader::new(value);
                optional_boolean(&mut value).is_err() || !value.at_end()
            })
    });
    if !constrained && !limited {
        return Vec::new();
    }
    // Each distinct name prepared once.
    let mut keys: BTreeMap<&[u8], NameKey> = BTreeMap::new();
    for name in read.iter().flat_map(|cert| [cert.issuer, cert.subject]) {
        keys.entry(name)
            .or_insert_with(|| CanonicalName::new(name_der(name)).key());
    }
    let above = |cert: &Cert<'_>| {
        read.iter()
            .any(|other| keys[other.subject] == keys[cert.subject] && other.spki != cert.spki)
    };
    read.iter()
        .filter(|cert| keys[cert.issuer] == keys[cert.subject])
        .filter(|cert| constrained || above(cert))
        .map(|cert| cert.der)
        .collect()
}

/// Whether a search of `signer` over `candidates` and `roots` holds two
/// names the builder takes as one, as OpenSSL compares names (PATH-037), that
/// are not the same bytes: an issuer, a subject or a root's subject, written
/// otherwise in another place. webpki 0.103.16 compares names by their bytes
/// (the path differential's `PredictedDifference::IssuerNameSpelling`), so
/// there its search is predicted (`Prediction`, reading names as
/// `Reading::Webpki`). A certificate that does not read gives no name.
#[cfg(feature = "path-differential")]
pub(crate) fn spells_a_name_otherwise(
    signer: &[u8],
    candidates: &[CertificateDer<'_>],
    roots: &[CertificateDer<'_>],
) -> bool {
    use alloc::collections::BTreeSet;
    let mut names: BTreeSet<&[u8]> = BTreeSet::new();
    for der in core::iter::once(signer).chain(candidates.iter().map(|c| c.as_ref())) {
        if let Ok(cert) = Cert::read(der) {
            names.insert(cert.issuer);
            names.insert(cert.subject);
        }
    }
    for root in roots {
        if let Ok(anchor) = Anchor::read(root.as_ref()) {
            names.insert(anchor.subject);
        }
    }
    // Distinct bytes, each prepared once: fewer keys are names that match.
    let keys: BTreeSet<NameKey> = names
        .iter()
        .map(|name| CanonicalName::new(name_der(name)).key())
        .collect();
    keys.len() < names.len()
}

#[cfg(all(test, feature = "std"))]
std::thread_local! {
    // Test-only: the work of this thread's searches that no limit of a
    // search counts, which a test bounds (LIMIT-T036).
    /// Certificates parsed, whoever asked (`Cert::read_with`): a signer, a
    /// root, a candidate, and the differential's own reading.
    pub(crate) static PARSED: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    /// Candidates read (`Candidates::issuers`).
    pub(crate) static READ: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    /// Roots a search gave the class of their name (`Search::rooted`).
    pub(crate) static ROOTS_NAMED: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    /// Candidates a path-build call took up as an issuer.
    pub(crate) static MET: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    /// Candidates judged by the checks that need no issuer.
    pub(crate) static CHECKED: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    /// Certificates whose extKeyUsage was read for the search's usage.
    pub(crate) static USAGES_READ: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Test-only: one more of the work `count` counts.
#[cfg(all(test, feature = "std"))]
pub(crate) fn count(count: &'static std::thread::LocalKey<core::cell::Cell<usize>>) {
    count.with(|count| count.set(count.get() + 1));
}

/// The counts of a search's own work, but for [`PARSED`], which is of
/// whoever asked.
#[cfg(all(test, feature = "std", feature = "path-differential"))]
const COUNTS: [&std::thread::LocalKey<core::cell::Cell<usize>>; 5] =
    [&READ, &ROOTS_NAMED, &MET, &CHECKED, &USAGES_READ];

/// Test-only: until it is dropped, what a search adds to [`COUNTS`] is not
/// kept. The path differential's prediction searches beside rssig's builder
/// on the same thread, and the counts are of the builder's work.
#[cfg(all(test, feature = "std", feature = "path-differential"))]
struct Uncounted([usize; 5]);

#[cfg(all(test, feature = "std", feature = "path-differential"))]
impl Uncounted {
    fn new() -> Self {
        Self(COUNTS.map(|count| count.with(core::cell::Cell::get)))
    }
}

#[cfg(all(test, feature = "std", feature = "path-differential"))]
impl Drop for Uncounted {
    fn drop(&mut self) {
        for (count, before) in COUNTS.iter().zip(self.0) {
            count.with(|count| count.set(before));
        }
    }
}

/// What a search for a CRL signer's path needs (`crl_signer.rs`, CRL-007): a
/// [`PathRequest`] without a usage.
pub(super) struct CrlSignerRequest<'a> {
    pub(super) time: u64,
    pub(super) algorithms: &'a [&'a dyn SignatureVerificationAlgorithm],
    #[cfg(test)]
    pub(super) tally: &'a Tally,
}

/// Search for a path from the CRL signer `signer` to one of `anchors`, as
/// `PathBuilder::search` does from a file's signer, but that a
/// self-issued CA needs no subjectKeyIdentifier here (PATH-039), and that no
/// certificate's extKeyUsage is read, as OpenSSL verifies this path for `X509_PURPOSE_CRL_SIGN`, whatever purpose the file's
/// signer is verified for (`crypto/x509/x509_vfy.c`,
/// `check_chain`). Its KeyUsage is the caller's to read. The path differential
/// does not run beside it: webpki has no search without a usage, nor one from
/// a CA (this module's tests pin each check).
pub(super) fn search_crl_signer(
    signer: &Cert<'_>,
    anchors: &[Anchor<'_>],
    candidates: &Candidates<'_>,
    request: &CrlSignerRequest<'_>,
    check: &dyn Fn(&CandidatePath<'_>) -> core::result::Result<(), PathRejection>,
) -> core::result::Result<AcceptedPath, Box<SearchFailure>> {
    let request = PathRequest {
        time: request.time,
        usage: &[],
        algorithms: request.algorithms,
        #[cfg(test)]
        tally: request.tally,
        #[cfg(feature = "path-differential")]
        did: None,
    };
    let first = Role::CrlSigner;
    search(first, signer, anchors, candidates, &request, check)
}

/// One search, with names and certificates read as `candidates` reads them,
/// from a certificate judged as `first`; from a CRL signer the request's usage
/// is not read.
fn search(
    first: Role,
    signer: &Cert<'_>,
    anchors: &[Anchor<'_>],
    candidates: &Candidates<'_>,
    request: &PathRequest<'_>,
    check: &dyn Fn(&CandidatePath<'_>) -> core::result::Result<(), PathRejection>,
) -> core::result::Result<AcceptedPath, Box<SearchFailure>> {
    let mut search = Search {
        first,
        anchors,
        candidates,
        time: request.time,
        usage: (first != Role::CrlSigner).then_some(request.usage),
        algorithms: request.algorithms,
        check,
        rejections: Vec::new(),
        limits: Limits::of(candidates.reading),
        directories: names::Directories::default(),
        too_deep: false,
        groups: BTreeMap::new(),
        rooted: None,
        issuers: None,
        checked: BTreeMap::new(),
        usages: BTreeMap::new(),
    };
    let mut path = Path {
        signer,
        issuers: Vec::new(),
        marks: alloc::vec![Mark {
            subject: candidates.class(signer.subject),
            issuer: candidates.class(signer.issuer),
            key: None,
            at: None,
        }],
    };
    let found = search.extend(&mut path, 0);
    #[cfg(test)]
    search.limits.tally(candidates.reading, request.tally);
    #[cfg(feature = "path-differential")]
    if let Some(did) = request.did {
        did.replace(super::path::Did {
            build_calls: search.limits.build_calls_made(candidates.reading),
            departures: core::mem::take(&mut search.limits.departures),
        });
    }
    match found {
        Ok(anchor) => Ok(AcceptedPath {
            intermediates: path
                .issuers
                .iter()
                .map(|cert| CertificateDer::from(cert.der).into_owned())
                .collect(),
            anchor_roots: search.anchor_roots(anchor),
        }),
        Err(Flow::Stop(error) | Flow::Next(error)) => Err(Box::new(SearchFailure {
            too_deep: search.too_deep,
            ..failure(error, search.rejections)
        })),
    }
}

/// The work limits of one search, counted down (LIMIT-001).
pub(super) struct Limits {
    signatures: usize,
    build_calls: usize,
    comparisons: usize,
    /// Test-only: what the search leaves in `path::Did::departures`. Here,
    /// since every part of a search that takes such a rule holds its limits.
    #[cfg(feature = "path-differential")]
    departures: alloc::collections::BTreeSet<&'static str>,
}

impl Limits {
    /// What a search that reads as `reading` may do: rssig's limits, or
    /// webpki's, which are the same but for the path-build calls.
    fn of(reading: Reading) -> Self {
        Self {
            signatures: MAX_SIGNATURE_CHECKS,
            build_calls: match reading {
                Reading::Rssig => MAX_PATH_BUILD_CALLS,
                #[cfg(any(
                    feature = "path-differential",
                    all(feature = "revocation-crosscheck", debug_assertions)
                ))]
                Reading::Webpki => WEBPKI_PATH_BUILD_CALLS,
            },
            comparisons: MAX_NAME_CONSTRAINT_COMPARISONS,
            #[cfg(feature = "path-differential")]
            departures: Default::default(),
        }
    }
    /// Test-only: the search took the rule of the decision entry `entry`,
    /// which webpki 0.103.16 lacks, where webpki may do otherwise.
    #[cfg(feature = "path-differential")]
    pub(super) fn departs(&mut self, entry: &'static str) {
        self.departures.insert(entry);
    }
    fn take(left: &mut usize, exceeded: PathError) -> core::result::Result<(), PathError> {
        *left = left.checked_sub(1).ok_or(exceeded)?;
        Ok(())
    }
    fn check_signature(&mut self) -> core::result::Result<(), PathError> {
        Self::take(
            &mut self.signatures,
            PathError::MaximumSignatureChecksExceeded,
        )
    }
    fn build(&mut self) -> core::result::Result<(), PathError> {
        Self::take(
            &mut self.build_calls,
            PathError::MaximumPathBuildCallsExceeded,
        )
    }
    pub(super) fn compare_names(&mut self) -> core::result::Result<(), PathError> {
        Self::take(
            &mut self.comparisons,
            PathError::MaximumNameConstraintComparisonsExceeded,
        )
    }
    /// The path-build calls made of those [`Limits::of`] `reading` allows.
    #[cfg(any(test, feature = "path-differential"))]
    fn build_calls_made(&self, reading: Reading) -> usize {
        Self::of(reading).build_calls - self.build_calls
    }
    /// Adds what was taken, reading as `reading`, to `tally`.
    #[cfg(test)]
    fn tally(&self, reading: Reading, tally: &Tally) {
        Tally::add(&tally.checks, MAX_SIGNATURE_CHECKS - self.signatures);
        Tally::add(&tally.issuers, self.build_calls_made(reading));
        Tally::add(
            &tally.subtrees,
            MAX_NAME_CONSTRAINT_COMPARISONS - self.comparisons,
        );
    }
}

/// How a failure leaves the search: `Stop` ends it (a work limit), `Next`
/// rejects one candidate and the search goes on.
enum Flow {
    Stop(PathError),
    Next(PathError),
}

impl From<PathError> for Flow {
    fn from(error: PathError) -> Self {
        if error.is_fatal() {
            Self::Stop(error)
        } else {
            Self::Next(error)
        }
    }
}

/// The path being built: the signer and the issuers above it, the signer's
/// issuer first.
struct Path<'p, 'c> {
    signer: &'p Cert<'p>,
    issuers: Vec<Cert<'c>>,
    /// The signer's mark, then each issuer's.
    marks: Vec<Mark>,
}

/// A certificate as numbered, so that a path-build call compares numbers and
/// reads no name or key (LIMIT-T036): a candidate once for all the searches
/// that share it (`Candidates`), the signer by its own search.
#[derive(Clone, Copy)]
struct Mark {
    /// The classes of its subject and of its issuer (`Names`).
    subject: usize,
    issuer: usize,
    /// Its key: one number for each distinct subjectPublicKeyInfo among the
    /// candidates (`Issuers::keys`). None for a signer whose key no candidate
    /// has, which so is no candidate's, and until the search needs the
    /// candidates (`Search::issuers`).
    key: Option<usize>,
    /// Its place among the candidates; none for the signer.
    at: Option<usize>,
}

impl<'p> Path<'p, 'p> {
    fn head(&self) -> &Cert<'p> {
        self.issuers.last().unwrap_or(self.signer)
    }
    /// Test-only: the subject of the certificate whose mark is at `at`.
    #[cfg(feature = "path-differential")]
    fn subject(&self, at: usize) -> &'p [u8] {
        match at.checked_sub(1) {
            None => self.signer.subject,
            Some(issuer) => self.issuers[issuer].subject,
        }
    }
    /// Every certificate on the path from the top down to the signer.
    fn top_down(&self) -> Vec<&Cert<'p>> {
        self.issuers
            .iter()
            .rev()
            .chain(core::iter::once(self.signer))
            .collect()
    }
}

/// Whether a certificate is judged as the signer, as the CRL signer a search
/// starts from, or as an issuer.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Signer,
    CrlSigner,
    Issuer,
}

struct Search<'s, 'p, 'c> {
    /// What the certificate the search starts from is judged as.
    first: Role,
    anchors: &'s [Anchor<'p>],
    /// The candidates, which searches share, and what every name of this one
    /// is compared by.
    candidates: &'s Candidates<'c>,
    time: u64,
    /// None on a CRL signer's path, whose extKeyUsages are not read.
    usage: Option<&'static [u8]>,
    algorithms: &'s [&'s dyn SignatureVerificationAlgorithm],
    check: &'s dyn Fn(&CandidatePath<'_>) -> core::result::Result<(), PathRejection>,
    rejections: Vec<PathRejection>,
    limits: Limits,
    /// The directoryNames it compared with a constraint.
    directories: names::Directories<'p>,
    /// Whether a candidate issuer was refused for the depth (PATH-024), but a
    /// copy of the root (`Search::repeats_the_root`).
    too_deep: bool,
    /// The configured roots each anchor stands for, worked out once per
    /// anchor a path ends at.
    groups: BTreeMap<usize, Vec<usize>>,
    /// The anchors by the class of their subject, in configuration order:
    /// worked out at the search's first path-build call.
    rooted: Option<Rc<BTreeMap<usize, Vec<usize>>>>,
    /// The candidates as read, had when a path-build call first finds no
    /// anchor to end at, so a search that ends at its signer reads none.
    issuers: Option<&'s Issuers<'c>>,
    /// What the checks that need no issuer made of a candidate, by its place
    /// among the candidates and the issuers below it on the path: they read
    /// the certificate's extensions, so they are made once for each, not at
    /// every path-build call that puts it there (LIMIT-T036).
    checked: BTreeMap<(usize, usize), core::result::Result<(), PathError>>,
    /// What a candidate's extKeyUsage made of the search's usage, by its
    /// place among the candidates: the one of those checks whose failure
    /// lists what the certificate holds, so it is made once for the
    /// candidate, wherever it stands on a path, and its failure is kept
    /// small and shared (`error::Purposes`).
    usages: BTreeMap<usize, core::result::Result<(), PathError>>,
}

/// The certificates a path may go through, and what the builder reads of them
/// when a search first needs an issuer: once for all the searches that borrow
/// them, a file's signer's and those of its CRL signers (LIMIT-T074). What is
/// kept rests on the octets, `reading` and `names` alone. What rests on a
/// search too, its time, usage and signer and a certificate's place on its
/// path, is the search's own (`Search::checked`, `Search::usages`, `Mark`).
///
/// A class is a number only within one `Names`, so a search has `reading` and
/// `names` from here and from nowhere else.
pub(crate) struct Candidates<'c> {
    octets: &'c [CertificateDer<'c>],
    /// How each certificate is read, and whether a search takes rssig's
    /// rules or does as webpki does: each predicted difference the module's
    /// head lists.
    reading: Reading,
    /// Every name the searches compare, each given its class once
    /// (`a_search_prepares_each_distinct_name_once`).
    names: Rc<RefCell<Names>>,
    issuers: OnceCell<Issuers<'c>>,
}

impl<'c> Candidates<'c> {
    fn new(octets: &'c [CertificateDer<'c>], reading: Reading, names: Rc<RefCell<Names>>) -> Self {
        Self {
            octets,
            reading,
            names,
            issuers: OnceCell::new(),
        }
    }

    /// The class of `name`, given by its content octets.
    fn class(&self, name: &[u8]) -> usize {
        self.names.borrow_mut().class(name, self.reading)
    }

    /// The certificates as read, each once (LIMIT-T036).
    fn issuers(&self) -> &Issuers<'c> {
        self.issuers.get_or_init(|| self.read())
    }

    fn read(&self) -> Issuers<'c> {
        let mut issuers = Issuers {
            read: Vec::new(),
            named: BTreeMap::new(),
            keys: BTreeMap::new(),
            unread: BTreeMap::new(),
            #[cfg(feature = "path-differential")]
            refused: Vec::new(),
        };
        for (at, candidate) in self.octets.iter().enumerate() {
            #[cfg(all(test, feature = "std"))]
            count(&READ);
            let read = Cert::read_as(candidate.as_ref(), self.reading);
            #[cfg(feature = "path-differential")]
            if self.reading == Reading::Rssig {
                let refused = self.refused(at, candidate.as_ref(), read.as_ref().err());
                issuers.refused.extend(refused);
            }
            match read {
                Ok(cert) => {
                    let subject = self.class(cert.subject);
                    let next = issuers.keys.len();
                    let key = *issuers.keys.entry(cert.spki).or_insert(next);
                    let mark = Mark {
                        subject,
                        issuer: self.class(cert.issuer),
                        key: Some(key),
                        at: Some(at),
                    };
                    issuers
                        .named
                        .entry((subject, key))
                        .or_default()
                        .push(issuers.read.len());
                    issuers.read.push(Read { at, cert, mark });
                }
                Err(failure) => {
                    debug_assert!(!failure.is_fatal(), "a limit read from a candidate");
                    let Some(subject) = self.reading.unread_subject(candidate.as_ref()) else {
                        continue;
                    };
                    let under = self.reading.unread_under(self.class(subject));
                    let more = issuers
                        .unread
                        .get(&under)
                        .is_none_or(|(_, first)| first.rank() < failure.rank());
                    if more {
                        issuers.unread.insert(under, (at, failure));
                    }
                }
            }
        }
        issuers
    }

    /// Test-only: the candidate at `at`, `der`, when webpki 0.103.16 does not
    /// read it; `ours` is rssig's failure to read it.
    #[cfg(feature = "path-differential")]
    fn refused(&self, at: usize, der: &[u8], ours: Option<&PathError>) -> Option<Refused> {
        let failure = Cert::read_as(der, Reading::Webpki).err()?;
        let counted_under = ours.and_then(|_| cert::subject(der));
        Some(Refused {
            at,
            counted_under: counted_under.map(|subject| self.class(subject)),
            entry: match &failure {
                same if ours == Some(same) => "PATH-044",
                PathError::UnsupportedCriticalExtension => "PATH-027",
                _ => "PATH-045",
            },
            failure,
        })
    }
}

/// Test-only: a candidate webpki 0.103.16 does not read, and so counts at
/// every step that ends without a path.
#[cfg(feature = "path-differential")]
struct Refused {
    /// Its place among the candidates.
    at: usize,
    /// The class of the name rssig's search counts it under (PATH-044): none
    /// for one rssig reads, or whose subject cannot be found.
    counted_under: Option<usize>,
    /// webpki's failure.
    failure: PathError,
    /// The entry of the rule by which rssig reads it, or fails it, otherwise
    /// (PATH-027, PATH-045); PATH-044 when both fail it alike.
    entry: &'static str,
}

#[cfg(feature = "path-differential")]
impl Refused {
    /// Whether a step that seeks an issuer of the name `named`, and ends with
    /// `error` in rssig's search, may end otherwise in webpki's for this
    /// candidate: rssig counts it there with another failure, or does not
    /// count it and webpki's failure of it would not rank below `error`.
    fn may_decide(&self, named: usize, error: &PathError) -> bool {
        if self.counted_under == Some(named) {
            self.entry != "PATH-044"
        } else {
            self.failure.rank() >= error.rank()
        }
    }
}

/// Names by class: two names are of one class exactly when the builder takes
/// them as the same name. Read as rssig reads names (`Reading::Rssig`) that is
/// as OpenSSL compares names (PATH-037), so a name is prepared (decoded) when
/// it is first given a class: once for a verification, whose searches share
/// these (`TrustCache`, LIMIT-T048), however many path-build calls compare it.
/// Read as webpki 0.103.16 reads names (`Reading::Webpki`) it is by their
/// bytes, nothing is prepared, and each `Candidates` has its own. A class is only
/// ever asked whether it is another, so which number it is decides nothing.
#[derive(Default)]
pub(super) struct Names {
    /// The class of each name seen, by its bytes (content octets).
    classes: BTreeMap<Box<[u8]>, usize>,
    /// The class of each prepared name (`CanonicalName::key`).
    keys: BTreeMap<NameKey, usize>,
    /// The digest of each class's name as OpenSSL reads it, equal for two that
    /// OpenSSL alone finds equal (PATH-039); of `Reading::Rssig` only.
    openssl: Vec<NameDigest>,
    /// The classes given so far: the next class.
    count: usize,
}

impl Names {
    /// The octets it holds for the names of the certificate `der` alone: of
    /// one the builder does not read, its subject's.
    #[cfg(test)]
    pub(super) fn kept_for(der: &[u8]) -> usize {
        let mut names = Self::default();
        if let Ok(cert) = Cert::read(der) {
            names.class(cert.subject, Reading::Rssig);
            names.class(cert.issuer, Reading::Rssig);
        } else if let Some(subject) = cert::subject(der) {
            names.class(subject, Reading::Rssig);
        }
        names.kept().0
    }

    /// The octets it holds, and those of the names it holds something of; not
    /// what is as long for any name, its class's number and digest.
    #[cfg(test)]
    pub(super) fn kept(&self) -> (usize, usize) {
        let octets = self.classes.keys().map(|name| name.len()).sum::<usize>();
        (
            octets + self.keys.keys().map(NameKey::kept).sum::<usize>(),
            octets,
        )
    }

    fn class(&mut self, name: &[u8], reading: Reading) -> usize {
        if let Some(class) = self.classes.get(name) {
            return *class;
        }
        let class = if reading == Reading::Rssig {
            let name = CanonicalName::new(name_der(name));
            *self.keys.entry(name.key()).or_insert_with(|| {
                self.openssl.push(name.openssl_digest());
                self.count
            })
        } else {
            self.count
        };
        if class == self.count {
            self.count += 1;
        }
        self.classes.insert(name.into(), class);
        class
    }
}

/// The candidates as read, each once (LIMIT-T036): a path-build
/// call looks up the candidates of its head's issuer's name whose key is not
/// on the path, and reads nothing, so it works only on candidates it tries,
/// each charged to the search's path-build calls.
struct Issuers<'c> {
    /// Each candidate that reads, in candidate order.
    read: Vec<Read<'c>>,
    /// The candidates of one name and key, by the class of their subject and
    /// then their key: their places in `read`, in order.
    named: BTreeMap<(usize, usize), Vec<usize>>,
    /// The number of each key a candidate that reads has, by its
    /// subjectPublicKeyInfo (content octets).
    keys: BTreeMap<&'c [u8], usize>,
    /// The candidates that do not read, by the class of their subject
    /// (PATH-044), those of a name as one: the failure a path-build call ends
    /// with is the most specific of those it met, the earlier on a tie
    /// (`PathError::most_specific`), so of these only the first of the most
    /// specific can be it, at its place among the candidates. One whose
    /// subject cannot be found (`cert::subject`) is left out. No
    /// failure to read ends a search (`PathError::is_fatal`).
    ///
    /// Read as webpki 0.103.16 reads them, all stand under `None`: it reads a
    /// candidate before it compares its subject, so each counts at every
    /// call (`PredictedDifference::UnreadCandidate`).
    unread: BTreeMap<Option<usize>, (usize, PathError)>,
    /// Test-only: the candidates webpki 0.103.16 does not read, in order.
    /// Read as webpki reads them, none is kept.
    #[cfg(feature = "path-differential")]
    refused: Vec<Refused>,
}

/// A candidate that reads, with its place among the candidates.
struct Read<'c> {
    at: usize,
    cert: Cert<'c>,
    mark: Mark,
}

/// A Name's DER from its content octets, as the builder reads names: the
/// SEQUENCE header written before them.
fn name_der(contents: &[u8]) -> Vec<u8> {
    let mut der = name_header(contents.len());
    der.extend_from_slice(contents);
    der
}

/// The SEQUENCE header of a Name of `length` content octets.
pub(super) fn name_header(length: usize) -> Vec<u8> {
    let mut der = Vec::with_capacity(length + 6);
    der.push(SEQUENCE);
    if length < 0x80 {
        der.push(length as u8);
    } else {
        let octets = length.to_be_bytes();
        let skip = octets.iter().take_while(|octet| **octet == 0).count();
        der.push(0x80 | (octets.len() - skip) as u8);
        der.extend_from_slice(&octets[skip..]);
    }
    der
}

impl<'s, 'p, 'c: 'p> Search<'s, 'p, 'c> {
    /// Complete `path` from its head to an anchor: the anchor's index.
    /// `sub_cas` counts the issuers below the head, self-issued ones not
    /// counted (webpki's `sub_ca_count`, which counts them), for the
    /// path length.
    fn extend(&mut self, path: &mut Path<'p, 'p>, sub_cas: usize) -> Result<usize, Flow> {
        let head = path.head();
        let mark = path.marks[path.issuers.len()];
        if distrusted::DISTRUSTED.contains(&head.spki) {
            return Err(Flow::Next(PathError::CertDistrusted));
        }
        // As each certificate on the path writes it: webpki 0.103.16 finds an
        // issuer by these octets.
        #[cfg(feature = "path-differential")]
        let sought = head.issuer;
        let role = match mark.at {
            None => {
                #[cfg(feature = "path-differential")]
                self.departs_in_validity(head);
                #[cfg(feature = "path-differential")]
                if self.first == Role::Signer && asserts_ca(head) {
                    self.limits.departs("PATH-003");
                }
                issuer_independent(head, self.time, self.first, sub_cas, self.usage)?;
                self.first
            }
            Some(at) => {
                #[cfg(feature = "path-differential")]
                self.departs_in_path_length(head, sub_cas, path.issuers.len() - 1);
                self.issuer_independent(head, at, sub_cas)?;
                Role::Issuer
            }
        };
        // An anchor or candidate of another name is `UnknownIssuer`, the
        // least specific failure, which this starts as: only those the head's
        // issuer names (PATH-037) are tried.
        let mut error = PathError::UnknownIssuer;
        let named = mark.issuer;
        let rooted = self.rooted();
        for index in rooted.get(&named).into_iter().flatten().copied() {
            #[cfg(feature = "path-differential")]
            if self.anchors[index].subject != sought {
                self.limits.departs("PATH-037");
            }
            match self.try_anchor(path, index) {
                Ok(()) => return Ok(index),
                Err(Flow::Stop(stop)) => return Err(Flow::Stop(stop)),
                Err(Flow::Next(next)) => error = error.most_specific(next),
            }
        }
        // The signer's issuer starts the count; each issuer above it adds one,
        // but a self-issued one (PATH-004).
        let next_sub_cas = match role {
            Role::Signer | Role::CrlSigner => sub_cas,
            Role::Issuer if self.exempts(mark) => sub_cas,
            Role::Issuer => sub_cas + 1,
        };
        let issuers = self.issuers(path);
        // The candidates of this name that do not read (PATH-044) count where
        // the first of their most specific failures stands among the
        // candidates.
        let mut unread = issuers
            .unread
            .get(&self.candidates.reading.unread_under(named));
        // A loop by a name webpki tells from the one sought is none to it.
        #[cfg(feature = "path-differential")]
        if path.marks.iter().enumerate().any(|(at, on)| {
            on.subject == named
                && on
                    .key
                    .is_some_and(|key| issuers.named.contains_key(&(named, key)))
                && path.subject(at) != sought
        }) {
            self.limits.departs("PATH-037");
        }
        // The candidates of this name, in candidate order, but those whose
        // key a certificate of this name on the path has: a loop, which is
        // `UnknownIssuer` too. Each key's candidates are in order, so the
        // next is the earliest of each key's next.
        let mut next: BinaryHeap<core::cmp::Reverse<(usize, usize, usize)>> = issuers
            .named
            .range((named, usize::MIN)..=(named, usize::MAX))
            .filter(|((_, key), _)| {
                !path
                    .marks
                    .iter()
                    .any(|on| on.subject == named && on.key == Some(*key))
            })
            .filter_map(|((_, key), of_key)| Some(core::cmp::Reverse((*of_key.first()?, *key, 0))))
            .collect();
        while let Some(core::cmp::Reverse((place, key, index))) = next.pop() {
            if let Some(after) = issuers.named[&(named, key)].get(index + 1) {
                next.push(core::cmp::Reverse((*after, key, index + 1)));
            }
            let issuer = &issuers.read[place];
            #[cfg(feature = "path-differential")]
            {
                if issuer.cert.subject != sought {
                    self.limits.departs("PATH-037");
                }
                let refused = issuers.refused.binary_search_by_key(&issuer.at, |r| r.at);
                if let Ok(refused) = refused {
                    self.limits.departs(issuers.refused[refused].entry);
                }
            }
            if let Some((_, failure)) = unread.take_if(|(before, _)| *before < issuer.at) {
                error = error.most_specific(failure.clone());
            }
            match self.try_issuer(path, issuer, next_sub_cas) {
                Ok(anchor) => return Ok(anchor),
                Err(Flow::Stop(stop)) => return Err(Flow::Stop(stop)),
                Err(Flow::Next(next)) => error = error.most_specific(next),
            }
        }
        if let Some((_, failure)) = unread {
            error = error.most_specific(failure.clone());
        }
        #[cfg(feature = "path-differential")]
        for refused in &issuers.refused {
            if refused.may_decide(named, &error) {
                self.limits.departs(refused.entry);
            }
        }
        Err(Flow::Next(error))
    }

    /// Test-only: PATH-020's departure, when `head`, whose validity is about
    /// to be judged, has a date before 1970.
    #[cfg(feature = "path-differential")]
    fn departs_in_validity(&mut self, head: &Cert<'p>) {
        if is_early(head.validity) {
            self.limits.departs("PATH-020");
        }
    }

    /// Test-only: PATH-004's departure, when `head` is judged otherwise above
    /// `sub_cas` issuers than above the `below` that webpki 0.103.16 counts,
    /// self-issued ones too.
    #[cfg(feature = "path-differential")]
    fn departs_in_path_length(&mut self, head: &Cert<'p>, sub_cas: usize, below: usize) {
        let judged = |count| before_usage(head, self.time, Role::Issuer, count);
        if sub_cas != below && judged(sub_cas) != judged(below) {
            self.limits.departs("PATH-004");
        }
    }

    /// Whether an issuer with this mark is self-issued, its subject its issuer
    /// as names are compared (PATH-037), and so exempt from the path length
    /// (PATH-004) and from the name constraints above it (PATH-005). webpki
    /// 0.103.16 exempts none.
    fn exempts(&self, issuer: Mark) -> bool {
        self.candidates.reading == Reading::Rssig && issuer.subject == issuer.issuer
    }

    /// The candidates as read. When the search first has them, the signer of
    /// `path` is given the number they have for its key, without which a
    /// candidate of its name and key would not be a loop.
    fn issuers(&mut self, path: &mut Path<'p, 'p>) -> &'s Issuers<'c> {
        let candidates = self.candidates;
        self.issuers.get_or_insert_with(|| {
            let issuers = candidates.issuers();
            if let Some(signer) = path.marks.first_mut() {
                signer.key = issuers.keys.get(path.signer.spki).copied();
            }
            issuers
        })
    }

    /// The checks of the candidate at `at`, the path's head, that need no
    /// issuer, as made the first time it stood above `sub_cas` issuers.
    fn issuer_independent(
        &mut self,
        head: &Cert<'p>,
        at: usize,
        sub_cas: usize,
    ) -> core::result::Result<(), PathError> {
        if let Some(checked) = self.checked.get(&(at, sub_cas)) {
            return checked.clone();
        }
        #[cfg(all(test, feature = "std"))]
        count(&CHECKED);
        #[cfg(feature = "path-differential")]
        self.departs_in_validity(head);
        let checked = before_usage(head, self.time, Role::Issuer, sub_cas).and_then(|()| {
            self.usages
                .entry(at)
                .or_insert_with(|| usage_listed(head, self.usage))
                .clone()
        });
        self.checked.insert((at, sub_cas), checked.clone());
        checked
    }

    /// The anchors by the class of their subject, in configuration order.
    fn rooted(&mut self) -> Rc<BTreeMap<usize, Vec<usize>>> {
        if let Some(rooted) = &self.rooted {
            return rooted.clone();
        }
        let mut rooted: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (index, anchor) in self.anchors.iter().enumerate() {
            #[cfg(all(test, feature = "std"))]
            count(&ROOTS_NAMED);
            let class = self.candidates.class(anchor.subject);
            rooted.entry(class).or_default().push(index);
        }
        self.rooted.insert(Rc::new(rooted)).clone()
    }

    /// The anchor at `index`, whose subject names the head's issuer
    /// (PATH-037), as the issuer of the path's head: the path's signatures,
    /// then its name constraints, then its key identifiers (PATH-039), then
    /// rssig's check.
    fn try_anchor(&mut self, path: &Path<'p, 'p>, index: usize) -> Result<(), Flow> {
        let anchors = self.anchors;
        let anchor = &anchors[index];
        if distrusted::DISTRUSTED.contains(&anchor.spki) {
            return Err(Flow::Next(PathError::CertDistrusted));
        }
        let top_down = path.top_down();
        // Each certificate is signed by the key above it, starting with the
        // anchor's.
        let mut issuer_key = anchor.spki;
        for cert in &top_down {
            self.limits.check_signature()?;
            verify_signature(self.algorithms, issuer_key, &cert.signed)?;
            issuer_key = cert.spki;
        }
        // The signer, last on the path, is judged self-issued or not.
        let issuers = path.marks.iter().skip(1).rev();
        let exempt: Vec<bool> = issuers
            .map(|issuer| self.exempts(*issuer))
            .chain([false])
            .collect();
        names::check_path(
            &top_down,
            &exempt,
            anchor.name_constraints,
            &mut self.directories,
            &mut self.limits,
            self.candidates.reading,
        )?;
        if self.candidates.reading == Reading::Rssig {
            let judged = self.path_key_identifiers(path, anchor);
            #[cfg(feature = "path-differential")]
            if judged.is_err() {
                self.limits.departs("PATH-039");
            }
            judged?;
        }
        let candidate = CandidatePath {
            intermediates: path
                .issuers
                .iter()
                .map(|cert| CertificateDer::from(cert.der))
                .collect(),
            anchor_roots: self.anchor_roots(index),
        };
        (self.check)(&candidate).map_err(|rejection| {
            let error = ranked(&rejection);
            self.rejections.push(rejection);
            // A rejection never ends the search, whatever it is ranked as.
            Flow::Next(error)
        })
    }

    /// PATH-039 on a complete `path`, from the certificate `anchor` issued
    /// down to the signer: the key identifiers (`key_identifiers`) of each
    /// certificate that is self-issued, its subject its issuer as names are
    /// compared (PATH-037) or as OpenSSL alone finds them equal, the signer's
    /// as a signer's. One at the top with the
    /// anchor's name and key, a copy of the root (a self-signed
    /// signer trusted as a root among them), stands for the anchor and is not
    /// judged (PATH-011).
    fn path_key_identifiers(
        &self,
        path: &Path<'p, 'p>,
        anchor: &Anchor<'p>,
    ) -> core::result::Result<(), PathError> {
        let top_down = path.top_down();
        let signer = top_down.len() - 1;
        for (at, (cert, mark)) in top_down.iter().zip(path.marks.iter().rev()).enumerate() {
            let self_issued = mark.subject == mark.issuer;
            let names = self.candidates.names.borrow();
            if names.openssl[mark.subject] != names.openssl[mark.issuer]
                || self_issued && at == 0 && cert.spki == anchor.spki
            {
                continue;
            }
            let role = if at == signer {
                self.first
            } else {
                Role::Issuer
            };
            key_identifiers(cert, role)?;
        }
        Ok(())
    }

    /// `issuer`, whose subject names the head's issuer (PATH-037) and whose
    /// key no certificate of that name on the path has, as the issuer of the
    /// path's head, and the rest of the path above it.
    fn try_issuer(
        &mut self,
        path: &mut Path<'p, 'p>,
        issuer: &Read<'p>,
        sub_cas: usize,
    ) -> Result<usize, Flow> {
        #[cfg(all(test, feature = "std"))]
        count(&MET);
        self.limits.build()?;
        if path.issuers.len() >= MAX_INTERMEDIATES {
            self.too_deep = self.too_deep || !self.repeats_the_root(issuer);
            return Err(Flow::Next(PathError::MaximumPathDepthExceeded));
        }
        path.issuers.push(issuer.cert.clone());
        path.marks.push(issuer.mark);
        let result = self.extend(path, sub_cas);
        if result.is_err() {
            path.issuers.pop();
            path.marks.pop();
        }
        result
    }

    /// Whether `issuer`, refused for the depth, is a self-issued copy of the
    /// root its place on the path was tried under, with nothing else above it:
    /// a path through it is the one that root ended, and one certificate more.
    /// A certificate of the root's name with another key could stand above it.
    fn repeats_the_root(&mut self, issuer: &Read<'p>) -> bool {
        let Mark { subject, key, .. } = issuer.mark;
        let rooted = self.rooted();
        let mut roots = rooted.get(&subject).into_iter().flatten();
        issuer.mark.issuer == subject
            && roots.any(|&root| self.anchors[root].spki == issuer.cert.spki)
            && self
                .candidates
                .issuers()
                .named
                .range((subject, usize::MIN)..=(subject, usize::MAX))
                .all(|((_, other), _)| Some(*other) == key)
    }

    /// The configured roots the anchor at `index` stands for: every one with
    /// its name, key and name constraints, in configuration order.
    fn anchor_roots(&mut self, index: usize) -> Vec<usize> {
        let anchors = self.anchors;
        self.groups
            .entry(index)
            .or_insert_with(|| {
                anchors
                    .iter()
                    .enumerate()
                    .filter(|(_, other)| **other == anchors[index])
                    .map(|(at, _)| at)
                    .collect()
            })
            .clone()
    }
}

/// The checks of one certificate that need no issuer, in this order:
/// validity at `time`, basicConstraints for its role and the path length,
/// then extKeyUsage, unless no usage is asked for (webpki 0.103.16
/// `verify_cert.rs`, `check_issuer_independent_properties`).
fn issuer_independent(
    cert: &Cert<'_>,
    time: u64,
    role: Role,
    sub_cas: usize,
    usage: Option<&[u8]>,
) -> core::result::Result<(), PathError> {
    before_usage(cert, time, role, sub_cas)?;
    usage_listed(cert, usage)
}

/// The first two of [`issuer_independent`]'s checks: validity at `time`,
/// then basicConstraints for the role and the path length. A CRL signer may be
/// a CA or not, and issues nothing on its path, so its are not judged.
fn before_usage(
    cert: &Cert<'_>,
    time: u64,
    role: Role,
    sub_cas: usize,
) -> core::result::Result<(), PathError> {
    read_all(cert.validity, PathError::BadDer, |validity| {
        check_validity(validity, time, cert.reading.first_year())
    })?;
    if role == Role::CrlSigner {
        return Ok(());
    }
    read_all_optional(
        cert.extension(Remembered::BasicConstraints),
        PathError::BadDer,
        |value| check_basic_constraints(value, role, sub_cas, cert.reading),
    )
}

/// The last of [`issuer_independent`]'s checks: extKeyUsage, which is the
/// certificate's alone, whatever its place on a path.
fn usage_listed(cert: &Cert<'_>, usage: Option<&[u8]>) -> core::result::Result<(), PathError> {
    let Some(usage) = usage else {
        return Ok(());
    };
    #[cfg(all(test, feature = "std"))]
    count(&USAGES_READ);
    read_all_optional(
        cert.extension(Remembered::ExtendedKeyUsage),
        PathError::BadDer,
        |value| check_usage(value, usage),
    )
}

/// PATH-039: a self-issued certificate must carry an authorityKeyIdentifier
/// that names something (RFC 5280 section 4.2.1.1, whose exemption is the
/// self-signed certificate that distributes a CA's key: here the root, which
/// a configured root or a copy of it at the top of the path stands for, and
/// which `Search::path_key_identifiers` does not judge), and an issuer,
/// or a file's signer that is a CA (PATH-003), a subjectKeyIdentifier
/// (section 4.2.1.2). Without them OpenSSL takes it for
/// a self-signed one. Judged on a complete path, after
/// its signatures and name constraints and before rssig's check. Taken under
/// `Reading::Rssig` only: webpki 0.103.16 reads neither extension.
fn key_identifiers(cert: &Cert<'_>, role: Role) -> core::result::Result<(), PathError> {
    // An authorityKeyIdentifier of no field, `30 00`, names nothing
    // (OpenSSL's X509_V_ERR_EMPTY_AUTHORITY_KEY_IDENTIFIER). One that does not
    // decode is present here and fails as malformed in rssig's check
    // (PATH-013).
    let names_nothing = matches!(cert.key_identifiers.authority, None | Some([0x30, 0x00]));
    if names_nothing {
        return Err(PathError::MissingAuthorityKeyIdentifier);
    }
    let ca = role == Role::Issuer || role == Role::Signer && asserts_ca(cert);
    if ca && cert.key_identifiers.subject.is_none() {
        return Err(PathError::MissingSubjectKeyIdentifier);
    }
    Ok(())
}

/// Test-only: each certificate of a search under whose key-identifier rule
/// (PATH-039), which webpki 0.103.16 lacks, rssig's search may fail where
/// webpki's does not, with the failure: a self-issued signer judged as a
/// signer, its subjectKeyIdentifier too when it is a CA, each self-issued candidate that may issue as an issuer. A search with one is one in which
/// rssig's builder may differ from webpki by design, so the path
/// differential compares webpki with `Prediction` there
/// (`PredictedDifference::of_key_identifiers`). A candidate whose
/// basicConstraints does not say cA fails as an issuer before the rule
/// (`EndEntityUsedAsCa`), so it is not judged; one whose basicConstraints
/// does not read is. A
/// certificate that does not read has none. A copy of a root, which the
/// search does not judge at the top of a path, is judged here: that only
/// compares a search with the prediction where rssig's builder could be.
#[cfg(feature = "path-differential")]
pub(crate) fn key_identifier_rules<'a>(
    signer: &'a [u8],
    candidates: &[&'a [u8]],
) -> Vec<(&'a [u8], PathError)> {
    let may_issue = |cert: &Cert<'_>| {
        read_all_optional(
            cert.extension(Remembered::BasicConstraints),
            PathError::BadDer,
            |value| {
                Ok(value.is_some_and(|value| {
                    let ca = optional_boolean(value).unwrap_or(true);
                    value.read_to_end();
                    ca
                }))
            },
        )
        .unwrap_or(true)
    };
    core::iter::once((signer, Role::Signer))
        .chain(candidates.iter().map(|der| (*der, Role::Issuer)))
        .filter_map(|(der, role)| {
            let cert = Cert::read(der).ok()?;
            let error = key_identifiers(&cert, role).err()?;
            let name = |name| CanonicalName::new(name_der(name));
            let self_issued = name(cert.subject).openssl_matches(&name(cert.issuer));
            (self_issued && (role == Role::Signer || may_issue(&cert))).then_some((der, error))
        })
        .collect()
}

/// notBefore <= time <= notAfter, both inclusive, in whole seconds
/// (webpki `check_validity`).
fn check_validity(
    validity: &mut Reader<'_>,
    time: u64,
    first_year: i64,
) -> core::result::Result<(), PathError> {
    let not_before = read_time(validity, first_year)?;
    let not_after = read_time(validity, first_year)?;
    let at = UnixTime::since_unix_epoch(Duration::from_secs(time));
    if not_before > not_after {
        return Err(PathError::InvalidCertValidity);
    }
    if is_after(not_before, time) {
        return Err(PathError::CertNotValidYet {
            time: at,
            not_before,
        });
    }
    if u64::try_from(not_after).map_or(true, |not_after| time > not_after) {
        return Err(PathError::CertExpired {
            time: at,
            not_after,
        });
    }
    Ok(())
}

/// An issuer must be a CA, with no more issuers below it (self-issued ones not
/// counted) than its pathLenConstraint allows. An absent basicConstraints is
/// not a CA (webpki `check_basic_constraints`). A signer may be one, and its
/// own pathLenConstraint limits nothing (PATH-003); webpki refuses it.
fn check_basic_constraints(
    value: Option<&mut Reader<'_>>,
    role: Role,
    sub_cas: usize,
    reading: Reading,
) -> core::result::Result<(), PathError> {
    let (ca, path_len) = match value {
        Some(value) => {
            let ca = optional_boolean(value)?;
            let path_len = if value.at_end() {
                None
            } else {
                Some(usize::from(small_unsigned(value)?))
            };
            (ca, path_len)
        }
        None => (false, None),
    };
    match (role, ca, path_len) {
        (Role::Signer, true, _) if reading != Reading::Rssig => Err(PathError::CaUsedAsEndEntity),
        (Role::Issuer, false, _) => Err(PathError::EndEntityUsedAsCa),
        (Role::Issuer, true, Some(limit)) if sub_cas > limit => {
            Err(PathError::PathLenConstraintViolated)
        }
        _ => Ok(()),
    }
}

/// An extKeyUsage, where present, must list `usage`; one that lists nothing
/// fails. Its purposes are read only up to the one that matches. Absent, any
/// usage passes (webpki `KeyUsage::required_if_present`, `check_eku`).
fn check_usage(
    value: Option<&mut Reader<'_>>,
    usage: &[u8],
) -> core::result::Result<(), PathError> {
    let Some(value) = value else {
        return Ok(());
    };
    if value.at_end() {
        return Err(PathError::EmptyEkuExtension);
    }
    let mut present = Vec::new();
    while !value.at_end() {
        let purpose = value.expect(OID)?;
        if purpose == usage {
            value.read_to_end();
            return Ok(());
        }
        error::Purposes::add(&mut present, purpose);
    }
    Err(PathError::RequiredEkuNotFoundContext(
        RequiredEkuNotFoundContext {
            required: usage.to_vec(),
            present: error::Purposes::of(present),
        },
    ))
}

/// A UTCTime or GeneralizedTime as seconds since the epoch: `YYMMDDHHMMSSZ`
/// (years 1950 to 2049) or `YYYYMMDDHHMMSSZ`, no fraction or offset, in no
/// year before `first_year` (`Reading::first_year`), for a certificate's
/// validity and a CRL's times. A tag or
/// length that does not read, or octets after the `Z`, is
/// `TrailingData(Time)`; any other defect is `BadDerTime`.
pub(super) fn read_time(
    reader: &mut Reader<'_>,
    first_year: i64,
) -> core::result::Result<i64, PathError> {
    let utc = reader.peek(UTC_TIME);
    let tag = if utc { UTC_TIME } else { GENERALIZED_TIME };
    nested(
        reader,
        tag,
        PathError::TrailingData(Structure::Time),
        |value| {
            let mut two = |min: i64, max: i64| -> core::result::Result<i64, PathError> {
                let mut digit = || match value.read_byte() {
                    Some(octet @ b'0'..=b'9') => Ok(i64::from(octet - b'0')),
                    _ => Err(PathError::BadDerTime),
                };
                let number = digit()? * 10 + digit()?;
                if (min..=max).contains(&number) {
                    Ok(number)
                } else {
                    Err(PathError::BadDerTime)
                }
            };
            let year = if utc {
                let year = two(0, 99)?;
                if year >= 50 { 1900 + year } else { 2000 + year }
            } else {
                two(0, 99)? * 100 + two(0, 99)?
            };
            let month = two(1, 12)?;
            let day = two(1, days_in_month(year, month))?;
            let hours = two(0, 23)?;
            let minutes = two(0, 59)?;
            let seconds = two(0, 59)?;
            if value.read_byte() != Some(b'Z') {
                return Err(PathError::BadDerTime);
            }
            if year < first_year {
                return Err(PathError::BadDerTime);
            }
            let days = days_before_year(year) + days_before_month(year, month) + day - 1;
            Ok(days * 86_400 + hours * 3_600 + minutes * 60 + seconds)
        },
    )
}

fn leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days from 1970-01-01 to the first of `year`, negative before it.
fn days_before_year(year: i64) -> i64 {
    // Rounded down, for the year before the year 0.
    let leaps = |y: i64, every| y.div_euclid(every);
    let before = |y: i64| y * 365 + leaps(y, 4) - leaps(y, 100) + leaps(y, 400);
    before(year - 1) - before(1969)
}

fn days_before_month(year: i64, month: i64) -> i64 {
    (1..month).map(|m| days_in_month(year, m)).sum()
}

/// Verify one certificate's signature with the issuer key `spki` (the
/// subjectPublicKeyInfo's content octets): webpki 0.103.16 `signed_data.rs`,
/// `verify_signed_data`. Each algorithm whose signature identifier is the
/// certificate's is tried in order: the first whose public-key identifier
/// is the key's decides. With none of those, the last one tried is reported
/// as unsupported for the key; with no algorithm of that identifier at all,
/// the identifier is unsupported.
fn verify_signature(
    algorithms: &[&dyn SignatureVerificationAlgorithm],
    spki: &[u8],
    signed: &cert::SignedData<'_>,
) -> core::result::Result<(), PathError> {
    let mut wrong_key = None;
    for algorithm in algorithms
        .iter()
        .filter(|a| a.signature_alg_id().as_ref() == signed.algorithm)
    {
        // SubjectPublicKeyInfo ::= SEQUENCE { algorithm, subjectPublicKey }.
        let (key_algorithm, key) = read_all(
            spki,
            PathError::TrailingData(Structure::SubjectPublicKeyInfo),
            |spki| Ok((spki.expect(SEQUENCE)?, whole_octets(spki)?)),
        )?;
        if algorithm.public_key_alg_id().as_ref() != key_algorithm {
            wrong_key = Some(error::UnsupportedSignatureAlgorithmForPublicKeyContext {
                signature_algorithm_id: algorithm.signature_alg_id().as_ref().to_vec(),
                public_key_algorithm_id: key_algorithm.to_vec(),
            });
            continue;
        }
        return algorithm
            .verify_signature(key, signed.data, signed.signature)
            .map_err(|_| PathError::InvalidSignatureForPublicKey);
    }
    Err(match wrong_key {
        Some(context) => PathError::UnsupportedSignatureAlgorithmForPublicKeyContext(context),
        None => PathError::UnsupportedSignatureAlgorithmContext(
            error::UnsupportedSignatureAlgorithmContext {
                signature_algorithm_id: signed.algorithm.to_vec(),
                supported_algorithms: algorithms.iter().map(|a| a.signature_alg_id()).collect(),
            },
        ),
    })
}

/// The failure rssig's check rejecting a path ranks as: the one webpki
/// ranks the same rejection as (`ranked` in `webpki_path.rs`). A rejection
/// of rank 0 never replaces the search's default `UnknownIssuer`.
fn ranked(rejection: &PathRejection) -> PathError {
    let at = |seconds: u64| UnixTime::since_unix_epoch(Duration::from_secs(seconds));
    match rejection {
        PathRejection::Unreadable => PathError::BadDer,
        PathRejection::AnchorWithoutRoot
        | PathRejection::LacksCertSign(..)
        | PathRejection::UndecodableRoot => PathError::UnknownIssuer,
        PathRejection::CertificateDefect(..) => PathError::IntermediateExtensions,
        PathRejection::IssuedAfterSigning {
            certificate,
            at: time,
        } => PathError::CertNotValidYet {
            time: at(*time),
            not_before: not_before(certificate),
        },
        PathRejection::ExpiredAtFraction {
            certificate,
            at: time,
        } => PathError::CertExpired {
            time: at(*time),
            not_after: not_after(certificate),
        },
        PathRejection::Revoked => PathError::CertRevoked,
        PathRejection::RevocationUnknown => PathError::UnknownRevocationStatus,
        PathRejection::Policy(..) => PathError::PolicyRejected,
        PathRejection::ChainCarriesEku(..) => PathError::ChainCarriesEku,
    }
}

/// The search's final failure as the seam's: a limit decides; an
/// `UnknownIssuer` is the default; otherwise the first rejection ranked as
/// that failure, or the builder's own.
fn failure(error: PathError, rejections: Vec<PathRejection>) -> SearchFailure {
    let decisive = if error.is_search_limit() {
        Decisive::SearchLimit
    } else if error == PathError::UnknownIssuer {
        Decisive::UnknownIssuer
    } else if let Some(index) = rejections.iter().position(|r| ranked(r) == error) {
        Decisive::Rejection(index)
    } else {
        Decisive::Builder
    };
    SearchFailure {
        rejections,
        decisive,
        report: error.report(),
        too_deep: false,
    }
}
