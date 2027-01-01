//! webpki behind the path seam (`path.rs`), compiled only for the engine's
//! tests and the test-only path differential (`differential.rs`), which runs
//! it beside rssig's own builder, the one production uses (PATH-T029), and
//! the only place webpki's path errors are ranked. The test-only revocation
//! cross-check (`crosscheck.rs`) rebuilds the accepted path with webpki on
//! its own.
//!
//! rssig's check runs as webpki's path callback. Each typed rejection it
//! returns is handed to webpki as the error it has always been ranked as
//! (`ranked`), and webpki's final error is read back as the seam's
//! `Decisive`: which rejection webpki kept, or which failure of its own.
//! No rule of rssig's is applied here.
use super::TrustCache;
use super::path::{
    AcceptedPath, CandidatePath, Decisive, PathBuilder, PathRejection, PathRequest, SearchFailure,
};
use crate::domain::{ErrorCode, Stage, VerificationError};
use crate::early_time::{not_after, not_before};
#[cfg(test)]
use crate::verify::budget::Tally;
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use anyhow::Result;
use core::time::Duration;
use rustls_pki_types::{CertificateDer, TrustAnchor, UnixTime};
use serde_json::{Value, json};

/// The report webpki's error gets: the report every rssig path failure must
/// match (`rssig_path/error.rs`, PATH-026), that this builder gives, and that
/// each `RevocationFailure` matches (`error.rs`, CRL-T093).
///
/// The code, stage and details are those `main` reported before the
/// switch from webpki (PATH-T029); the message and `details.failure` are
/// written here from webpki's error alone (LIB-T021), apart from
/// `rssig_path/error.rs`, so the path differential's comparison of reports
/// is a comparison of two writings of the same failure. Two parts of webpki's
/// error are read back: an OID's arcs, which webpki's `OidDecoder` shifts by
/// eight bits per octet ([`true_oid`] undoes it), and the algorithm
/// identifier octets, which are the same octets in both.
pub(crate) fn webpki_error(error: webpki::Error) -> VerificationError {
    reported("certificate chain validation failed", error)
}

/// The code, stage, words and details of webpki's error.
fn parts(error: webpki::Error) -> (ErrorCode, Stage, String, Value) {
    use webpki::Error as W;
    let failure = |name: &str| json!({ "failure": name });
    match &error {
        W::BadDer => (
            ErrorCode::CertificateChainInvalid,
            Stage::CertificateChain,
            "a certificate is not valid DER".to_string(),
            failure("bad_der"),
        ),
        W::BadDerTime => (
            ErrorCode::CertificateChainInvalid,
            Stage::CertificateChain,
            "a certificate has a time that is not valid".to_string(),
            failure("bad_der_time"),
        ),
        W::CaUsedAsEndEntity => (
            ErrorCode::CertificateChainInvalid,
            Stage::CertificateChain,
            "the signer certificate is a CA certificate".to_string(),
            failure("ca_used_as_end_entity"),
        ),
        W::CertDistrusted => (
            ErrorCode::CertificateChainInvalid,
            Stage::CertificateChain,
            "a certificate's key is on the list of distrusted keys".to_string(),
            failure("cert_distrusted"),
        ),
        W::CertExpired { time, not_after } => (
            ErrorCode::CertificateExpired,
            Stage::CertificateChain,
            "a certificate in the path has expired".to_string(),
            json!({"validation_time":time.as_secs(),"not_after":not_after.as_secs()}),
        ),
        W::CertNotValidYet { time, not_before } => (
            ErrorCode::CertificateNotYetValid,
            Stage::CertificateChain,
            "a certificate in the path is not yet valid".to_string(),
            json!({"validation_time":time.as_secs(),"not_before":not_before.as_secs()}),
        ),
        W::UnknownIssuer => (
            ErrorCode::UntrustedRoot,
            Stage::CertificateChain,
            "no issuer chains the signer certificate to a configured trust anchor".to_string(),
            json!({}),
        ),
        W::CertRevoked => (
            ErrorCode::CertificateRevoked,
            Stage::Revocation,
            "a certificate in the path is revoked".to_string(),
            json!({}),
        ),
        W::CrlExpired { time, next_update } => (
            ErrorCode::CrlExpired,
            Stage::Revocation,
            "a CRL has expired".to_string(),
            json!({"validation_time":time.as_secs(),"next_update":next_update.as_secs()}),
        ),
        W::InvalidCrlSignatureForPublicKey => (
            ErrorCode::InvalidCrlSignature,
            Stage::Revocation,
            "a CRL's signature does not verify under its issuer's public key".to_string(),
            json!({}),
        ),
        W::UnknownRevocationStatus => (
            ErrorCode::RevocationUnknown,
            Stage::Revocation,
            "the revocation status of a certificate in the path is unknown".to_string(),
            json!({}),
        ),
        W::IssuerNotCrlSigner => (
            ErrorCode::InvalidKeyUsage,
            Stage::Revocation,
            "a CRL's issuer does not have the cRLSign key usage".to_string(),
            json!({}),
        ),
        W::EmptyEkuExtension => (
            ErrorCode::InvalidEku,
            Stage::CertificateChain,
            "a certificate's extKeyUsage lists no purpose".to_string(),
            failure("empty_eku_extension"),
        ),
        W::RequiredEkuNotFoundContext(context) => {
            // webpki's error holds only the arcs it decoded, so a purpose is
            // an `oid` where it decoded one and nothing else: no `hex`, which
            // the path differential's prediction of this report drops too
            // (`PredictedDifference::MalformedExtKeyUsagePurpose`).
            // As many as rssig's report lists, and the number of the others.
            let most = super::rssig_path::LISTED_PURPOSES;
            let omitted = context.present.len().saturating_sub(most);
            let present: Vec<String> = context
                .present
                .iter()
                .take(most)
                .map(|arcs| true_oid(arcs))
                .collect();
            let required = super::rssig_path::purpose_text(&true_oid(
                &context.required.oid_values().collect::<Vec<_>>(),
            ));
            let listed: Vec<String> = present
                .iter()
                .map(|oid| super::rssig_path::purpose_text(oid))
                .collect();
            let entries: Vec<serde_json::Value> = present
                .iter()
                .map(|oid| {
                    if oid.is_empty() {
                        json!({})
                    } else {
                        json!({"oid": oid})
                    }
                })
                .collect();
            (
                ErrorCode::InvalidEku,
                Stage::CertificateChain,
                super::rssig_path::required_eku_message(&required, &listed, omitted),
                match omitted {
                    0 => json!({"failure": "required_eku_not_found", "present_ekus": entries}),
                    _ => json!({
                        "failure": "required_eku_not_found",
                        "present_ekus": entries,
                        "present_ekus_omitted": omitted,
                    }),
                },
            )
        }
        W::EndEntityUsedAsCa => (
            ErrorCode::CertificateChainInvalid,
            Stage::CertificateChain,
            "an issuing certificate is not a CA certificate".to_string(),
            failure("end_entity_used_as_ca"),
        ),
        W::ExtensionValueInvalid => (
            ErrorCode::CertificateChainInvalid,
            Stage::CertificateChain,
            "a certificate carries one of its extensions twice".to_string(),
            failure("repeated_extension"),
        ),
        W::InvalidCertValidity => (
            ErrorCode::CertificateChainInvalid,
            Stage::CertificateChain,
            "a certificate's notBefore is after its notAfter".to_string(),
            failure("invalid_cert_validity"),
        ),
        W::InvalidNetworkMaskConstraint => (
            ErrorCode::CertificateChainInvalid,
            Stage::CertificateChain,
            "an iPAddress name constraint has a mask that is not a prefix".to_string(),
            failure("invalid_network_mask_constraint"),
        ),
        W::InvalidSignatureForPublicKey => (
            ErrorCode::CertificateChainInvalid,
            Stage::CertificateChain,
            "a certificate's signature does not verify under its issuer's public key".to_string(),
            failure("invalid_signature"),
        ),
        W::MalformedDnsIdentifier => (
            ErrorCode::CertificateChainInvalid,
            Stage::CertificateChain,
            "a dNSName in a certificate is not a valid name".to_string(),
            failure("malformed_dns_name"),
        ),
        W::MalformedNameConstraint => (
            ErrorCode::CertificateChainInvalid,
            Stage::CertificateChain,
            "a dNSName name constraint is not a valid name".to_string(),
            failure("malformed_name_constraint"),
        ),
        W::MaximumNameConstraintComparisonsExceeded => (
            ErrorCode::CertificateChainInvalid,
            Stage::CertificateChain,
            "the path search exceeded its limit of name constraint comparisons".to_string(),
            failure("name_constraint_comparison_limit"),
        ),
        W::MaximumPathBuildCallsExceeded => (
            ErrorCode::CertificateChainInvalid,
            Stage::CertificateChain,
            "the path search exceeded its limit of path-building steps".to_string(),
            failure("path_build_limit"),
        ),
        W::MaximumPathDepthExceeded => (
            ErrorCode::CertificateChainInvalid,
            Stage::CertificateChain,
            "a path is deeper than the path search allows".to_string(),
            failure("path_depth_limit"),
        ),
        W::MaximumSignatureChecksExceeded => (
            ErrorCode::CertificateChainInvalid,
            Stage::CertificateChain,
            "the path search exceeded its limit of signature checks".to_string(),
            failure("signature_check_limit"),
        ),
        W::NameConstraintViolation => (
            ErrorCode::CertificateChainInvalid,
            Stage::CertificateChain,
            "a certificate's name violates a name constraint".to_string(),
            failure("name_constraint_violation"),
        ),
        W::PathLenConstraintViolated => (
            ErrorCode::CertificateChainInvalid,
            Stage::CertificateChain,
            "a path is longer than a certificate's pathLenConstraint allows".to_string(),
            failure("path_length_constraint_violated"),
        ),
        W::SignatureAlgorithmMismatch => (
            ErrorCode::CertificateChainInvalid,
            Stage::CertificateChain,
            "a certificate's two signature algorithms differ".to_string(),
            failure("signature_algorithm_mismatch"),
        ),
        W::TrailingData(structure) => {
            let (name, what) = match structure {
                webpki::DerTypeId::BitString => ("bit_string", "a BIT STRING"),
                webpki::DerTypeId::Bool => ("bool", "a BOOLEAN"),
                webpki::DerTypeId::Certificate => ("certificate", "a certificate"),
                webpki::DerTypeId::CertificateExtensions => {
                    ("certificate_extensions", "a certificate's extensions")
                }
                webpki::DerTypeId::CertificateTbsCertificate => {
                    ("tbs_certificate", "a certificate's TBSCertificate")
                }
                webpki::DerTypeId::Extension => ("extension", "an extension"),
                webpki::DerTypeId::GeneralName => ("general_name", "a general name"),
                webpki::DerTypeId::SignedData => ("signed_data", "a certificate's signed part"),
                webpki::DerTypeId::SubjectPublicKeyInfo => {
                    ("subject_public_key_info", "a SubjectPublicKeyInfo")
                }
                webpki::DerTypeId::Time => ("time", "a time"),
                other => unmapped(other),
            };
            (
                ErrorCode::CertificateChainInvalid,
                Stage::CertificateChain,
                format!("trailing data after {what}"),
                json!({"failure": "trailing_data", "structure": name}),
            )
        }
        W::UnsupportedCertVersion => (
            ErrorCode::CertificateChainInvalid,
            Stage::CertificateChain,
            "a certificate is not version 3".to_string(),
            failure("unsupported_cert_version"),
        ),
        W::UnsupportedCriticalExtension => (
            ErrorCode::CertificateChainInvalid,
            Stage::CertificateChain,
            "a certificate has a critical extension that is not processed".to_string(),
            failure("unsupported_critical_extension"),
        ),
        W::UnsupportedSignatureAlgorithmContext(context) => {
            let algorithm = algorithm(&context.signature_algorithm_id);
            (
                ErrorCode::CertificateChainInvalid,
                Stage::CertificateChain,
                format!(
                    "unsupported signature algorithm {}",
                    algorithm
                        .0
                        .as_deref()
                        .unwrap_or("with an unreadable identifier")
                ),
                json!({"failure": "unsupported_signature_algorithm", "signature_algorithm": algorithm.1}),
            )
        }
        W::UnsupportedSignatureAlgorithmForPublicKeyContext(context) => {
            let signature = algorithm(&context.signature_algorithm_id);
            let key = algorithm(&context.public_key_algorithm_id);
            (
                ErrorCode::CertificateChainInvalid,
                Stage::CertificateChain,
                format!(
                    "signature algorithm {} does not match the issuer's public key algorithm {}",
                    signature
                        .0
                        .as_deref()
                        .unwrap_or("with an unreadable identifier"),
                    key.0.as_deref().unwrap_or("with an unreadable identifier"),
                ),
                json!({
                    "failure": "signature_algorithm_key_mismatch",
                    "signature_algorithm": signature.1,
                    "public_key_algorithm": key.1,
                }),
            )
        }
        other => unmapped(other),
    }
}

/// The report of webpki's error, with `prefix` before its words.
fn reported(prefix: &str, error: webpki::Error) -> VerificationError {
    let (code, stage, text, details) = parts(error);
    let result = VerificationError::new(code, stage, format!("{prefix}: {text}"));
    let Value::Object(map) = details else {
        return result;
    };
    map.into_iter()
        .fold(result, |result, (key, value)| result.detail(&key, value))
}

/// webpki's error in words, as `webpki_error` writes it without the prefix: an
/// anchor that does not read.
fn webpki_text(error: webpki::Error) -> String {
    parts(error).2
}

/// A signer webpki does not read, as rssig's builder reports one
/// (`PathError::signer_error`): `webpki_error`'s report with another prefix.
fn webpki_signer_error(error: webpki::Error) -> VerificationError {
    reported("invalid signer certificate", error)
}

/// A webpki error no rssig failure stands for: the differential panics with
/// its name (a test-only report is no place for a guess).
fn unmapped(error: impl core::fmt::Debug) -> ! {
    panic!("webpki reported {error:?}, which no rssig path failure stands for")
}

/// The OID webpki's `OidDecoder` read, with its arcs as it decodes them (each
/// continuation octet shifts an arc eight bits, not seven; the first
/// sub-identifier splits into two arcs), as the dotted OID of the octets it
/// read, or an empty string when it read no arc. webpki's `usize` holds no
/// more than eight octets' arcs, so a longer arc is its low 56 bits, which
/// `oid::purpose_oid` reads alike
/// (`an_arc_past_eight_octets_reads_as_webpki_holds_it`).
pub(super) fn true_oid(webpki_arcs: &[usize]) -> String {
    // webpki's arc, as 7-bit groups in base 256, is the true value in base 128.
    let unshift = |arc: usize| -> u128 {
        let mut value = 0u128;
        let mut place = 0;
        let mut rest = arc;
        while rest > 0 {
            value |= u128::from((rest & 0xff) as u8 & 0x7f) << place;
            rest >>= 8;
            place += 7;
        }
        value
    };
    let [first, second, rest @ ..] = webpki_arcs else {
        return String::new();
    };
    // webpki split the first sub-identifier into two arcs; join them, undo
    // the shift, and split again.
    let joined = if *first < 2 {
        first * 40 + second
    } else {
        80 + second
    };
    let joined = unshift(joined);
    let first = (joined / 40).min(2);
    let mut arcs = vec![first, joined - first * 40];
    arcs.extend(rest.iter().map(|arc| unshift(*arc)));
    arcs.iter()
        .map(u128::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

/// An algorithm identifier's octets as webpki's error carries them: the OID
/// the octets open with, when they open with one, and the report's value.
fn algorithm(octets: &[u8]) -> (Option<String>, Value) {
    let oid = super::rssig_path::algorithm_oid(octets);
    let hex = crate::quoted::octets(octets, crate::quoted::WRITTEN);
    let value = match &oid {
        Some(oid) => json!({"oid": oid, "hex": hex}),
        None => json!({"hex": hex}),
    };
    (oid, value)
}

/// rustls-webpki, as pinned in the workspace `Cargo.toml`.
pub(super) struct Webpki;

impl PathBuilder for Webpki {
    type Signer<'a> = webpki::EndEntityCert<'a>;
    type Anchors<'a> = Vec<TrustAnchor<'a>>;
    type Candidates<'a> = &'a [CertificateDer<'a>];

    fn signer<'a>(
        der: &'a CertificateDer<'a>,
    ) -> core::result::Result<Self::Signer<'a>, VerificationError> {
        webpki::EndEntityCert::try_from(der).map_err(webpki_signer_error)
    }

    fn anchors<'a>(roots: &'a [CertificateDer<'static>]) -> Result<Self::Anchors<'a>> {
        roots
            .iter()
            .map(|c| {
                webpki::anchor_from_trusted_cert(c).map_err(|e| {
                    anyhow::anyhow!("unsupported configured trust anchor: {}", webpki_text(e))
                })
            })
            .collect()
    }

    fn candidates<'a>(octets: &'a [CertificateDer<'a>], _: &TrustCache) -> Self::Candidates<'a> {
        octets
    }

    fn search(
        signer: &Self::Signer<'_>,
        anchors: &Self::Anchors<'_>,
        candidates: &Self::Candidates<'_>,
        request: &PathRequest<'_>,
        check: &dyn Fn(&CandidatePath<'_>) -> core::result::Result<(), PathRejection>,
    ) -> core::result::Result<AcceptedPath, Box<SearchFailure>> {
        let rejections = core::cell::RefCell::new(Vec::new());
        // The roots each anchor stands for, worked out once per anchor a
        // path ends at, not once per candidate.
        let groups = core::cell::RefCell::new(alloc::collections::BTreeMap::new());
        let roots_of = |anchor: &TrustAnchor<'_>| -> Vec<usize> {
            let position = anchors.iter().position(|a| core::ptr::eq(a, anchor));
            // webpki hands back one of the anchors it was given; were it to
            // hand back a copy, every candidate would compare every root.
            debug_assert!(position.is_some(), "webpki's anchor is not one of ours");
            match position {
                Some(index) => groups
                    .borrow_mut()
                    .entry(index)
                    .or_insert_with(|| anchor_roots(anchors, anchor))
                    .clone(),
                None => anchor_roots(anchors, anchor),
            }
        };
        let verify_path = |path: &webpki::VerifiedPath<'_>| {
            let candidate = CandidatePath {
                intermediates: path
                    .intermediate_certificates()
                    .map(|cert| cert.der())
                    .collect(),
                anchor_roots: roots_of(path.anchor()),
            };
            check(&candidate).map_err(|rejection| {
                let error = ranked(&rejection);
                rejections.borrow_mut().push(rejection);
                error
            })
        };
        // An absent EKU in a CA is unrestricted. The signer is required to
        // have the requested EKU before any search; any CA EKU that is
        // present must permit it.
        let path = signer.verify_for_usage(
            request.algorithms,
            anchors,
            candidates,
            UnixTime::since_unix_epoch(Duration::from_secs(request.time)),
            webpki::KeyUsage::required_if_present(request.usage),
            None,
            Some(&verify_path),
        );
        match path {
            Ok(path) => Ok(AcceptedPath {
                intermediates: path
                    .intermediate_certificates()
                    .map(|cert| cert.der().into_owned())
                    .collect(),
                anchor_roots: roots_of(path.anchor()),
            }),
            Err(error) => Err(Box::new(failure(error, rejections.into_inner()))),
        }
    }
}

/// The configured roots that are `anchor` to webpki: one name, key and name
/// constraints. Equal names and keys may carry different constraints, which
/// are other anchors.
fn anchor_roots(anchors: &[TrustAnchor<'_>], anchor: &TrustAnchor<'_>) -> Vec<usize> {
    anchors
        .iter()
        .enumerate()
        .filter(|(_, root)| same_anchor(root, anchor))
        .map(|(index, _)| index)
        .collect()
}

/// Whether two anchors are the same one to webpki: one key, name and
/// name constraints.
fn same_anchor(a: &TrustAnchor<'_>, b: &TrustAnchor<'_>) -> bool {
    a.subject == b.subject
        && a.subject_public_key_info == b.subject_public_key_info
        && a.name_constraints == b.name_constraints
}

/// The error webpki ranks a rejection as. webpki keeps the first error of
/// the highest rank across every candidate (`error.rs`, `rank`;
/// `verify_cert.rs`, `loop_while_non_fatal_error`), and an error of rank 0,
/// as `UnknownIssuer` is, never replaces its default `UnknownIssuer`.
fn ranked(rejection: &PathRejection) -> webpki::Error {
    let at = |seconds: u64| UnixTime::since_unix_epoch(Duration::from_secs(seconds));
    // webpki offers rssig's check no path with a date before 1970 (PATH-020).
    let from_1970 = |date: i64| u64::try_from(date).expect("a date webpki reads");
    match rejection {
        PathRejection::Unreadable => webpki::Error::BadDer,
        PathRejection::AnchorWithoutRoot
        | PathRejection::LacksCertSign(..)
        | PathRejection::UndecodableRoot => webpki::Error::UnknownIssuer,
        PathRejection::CertificateDefect(..) => MALFORMED_INTERMEDIATE,
        // Ranked like webpki's own validity errors.
        PathRejection::IssuedAfterSigning {
            certificate,
            at: time,
        } => webpki::Error::CertNotValidYet {
            time: at(*time),
            not_before: at(from_1970(not_before(certificate))),
        },
        PathRejection::ExpiredAtFraction {
            certificate,
            at: time,
        } => webpki::Error::CertExpired {
            time: at(*time),
            not_after: at(from_1970(not_after(certificate))),
        },
        PathRejection::Revoked => webpki::Error::CertRevoked,
        PathRejection::RevocationUnknown => webpki::Error::UnknownRevocationStatus,
        PathRejection::Policy(..) => POLICY_REJECTED,
        PathRejection::ChainCarriesEku(..) => CHAIN_CARRIES_EKU,
    }
}

/// webpki's final error, read back as the seam's failure. A rejection
/// decides when webpki kept the error it was ranked as: the first such one,
/// as webpki keeps the first of equal rank. An `UnknownIssuer` is webpki's
/// default, whatever rank-0 rejections there were.
fn failure(error: webpki::Error, rejections: Vec<PathRejection>) -> SearchFailure {
    let decisive = if search_limit(&error) {
        Decisive::SearchLimit
    } else if error == webpki::Error::UnknownIssuer {
        Decisive::UnknownIssuer
    } else if let Some(index) = rejections.iter().position(|r| ranked(r) == error) {
        Decisive::Rejection(index)
    } else {
        Decisive::Builder
    };
    // Only a rejection is ranked as MALFORMED_INTERMEDIATE: webpki builds
    // paths without revocation, so it never raises it itself.
    debug_assert!(
        error != MALFORMED_INTERMEDIATE || matches!(decisive, Decisive::Rejection(_)),
        "MALFORMED_INTERMEDIATE without a recorded intermediate"
    );
    SearchFailure {
        rejections,
        decisive,
        report: report(error),
        too_deep: false,
    }
}

/// webpki's report of its final error. MALFORMED_INTERMEDIATE always reads
/// back as the rejection it was ranked for, which `path_error` reports; were
/// webpki to raise it itself, a release build reports an unknown issuer,
/// never a CRL error.
fn report(error: webpki::Error) -> VerificationError {
    if error == MALFORMED_INTERMEDIATE || error == POLICY_REJECTED || error == CHAIN_CARRIES_EKU {
        webpki_error(webpki::Error::UnknownIssuer)
    } else {
        webpki_error(error)
    }
}

/// The error an intermediate that repeats an extension (PATH-014), whose
/// extension does not decode (PATH-013), that has a critical extension
/// rssig does not process (PATH-006) or whose issuer name is empty (PATH-050)
/// is ranked as. webpki returns trailing
/// data in a revoked-certificate entry only while parsing a CRL
/// (`crl/types.rs`), never while building a path, so it names only that
/// rejection. webpki ranks it (40) below its search limits, so an unfinished
/// search is still reported as one, and above `BadDer` and `UnknownIssuer`.
const MALFORMED_INTERMEDIATE: webpki::Error =
    webpki::Error::TrailingData(webpki::DerTypeId::RevokedCertEntry);

/// The error a path rejected for its certificate policies (PATH-027 to
/// PATH-029) is ranked as. webpki returns `IssuerNotCrlSigner` only while
/// verifying a CRL's signature (`crl/types.rs`), and rssig gives it no CRL
/// to verify, so it names only that rejection. webpki ranks it (200) below a
/// CA used as an end entity or the reverse (210), with the constraint
/// failures, and above every malformed or unsupported certificate (190 and
/// below). Its report is an unknown issuer's, as `MALFORMED_INTERMEDIATE`'s.
const POLICY_REJECTED: webpki::Error = webpki::Error::IssuerNotCrlSigner;

/// The error a path rejected for an EKU-free signer, because another
/// certificate on it carries an extKeyUsage (PATH-007), is ranked as.
/// webpki 0.103.16 declares `RequiredEkuNotFound` but never returns it: its
/// own EKU failure is `RequiredEkuNotFoundContext` (`verify_cert.rs`,
/// `check_eku`), so it names only that rejection. webpki ranks both 240
/// (`error.rs`, `rank`), the rank of a certificate without the usage. It is
/// deprecated for that reason, which is what makes it a sentinel.
#[allow(deprecated)]
const CHAIN_CARRIES_EKU: webpki::Error = webpki::Error::RequiredEkuNotFound;

/// Whether webpki stopped the path search at one of its own limits.
fn search_limit(e: &webpki::Error) -> bool {
    matches!(
        e,
        webpki::Error::MaximumPathBuildCallsExceeded
            | webpki::Error::MaximumSignatureChecksExceeded
            | webpki::Error::MaximumPathDepthExceeded
            | webpki::Error::MaximumNameConstraintComparisonsExceeded
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::CertificateDefect;

    fn certificate(der: &[u8]) -> crate::report::DecodedCertificate {
        crate::report::DecodedCertificate::decode(der).unwrap()
    }

    /// The signer and embedded certificates of a committed PE fixture.
    fn signed(pe: &[u8]) -> (CertificateDer<'static>, Vec<CertificateDer<'static>>) {
        let pe = crate::parse::Pe::parse(pe).unwrap();
        let sd = crate::parse::SignedData::parse(pe.signature().unwrap()).unwrap();
        let certificates: Vec<_> = sd
            .certificate_choices()
            .iter()
            .filter_map(|choice| choice.x509())
            .map(|cert| {
                CertificateDer::from(crate::universal_string::certificate_der(cert).unwrap())
            })
            .collect();
        // The signer comes first; the fixture also embeds the root.
        let signer = certificate(certificates[0].as_ref());
        assert_ne!(
            signer.tbs_certificate.subject, signer.tbs_certificate.issuer,
            "the first embedded certificate is the signer, not the root"
        );
        (certificates[0].clone(), certificates)
    }

    /// Search good-pe64.exe's signer to the test root with `check`.
    fn search(
        check: &dyn Fn(&CandidatePath<'_>) -> core::result::Result<(), PathRejection>,
    ) -> core::result::Result<AcceptedPath, Box<SearchFailure>> {
        let (signer, candidates) = signed(include_bytes!("../../../tests/fixtures/good-pe64.exe"));
        let roots = [CertificateDer::from(
            &include_bytes!("../../../tests/fixtures/root.der")[..],
        )];
        let tally = Tally::default();
        let request = PathRequest {
            time: 1_800_000_000,
            usage: crate::trust::CODE_SIGNING,
            tally: &tally,
            did: None,
            algorithms: crate::crypto::ALGORITHMS,
        };
        Webpki::search(
            &Webpki::signer(&signer).unwrap(),
            &Webpki::anchors(&roots).unwrap(),
            &Webpki::candidates(&candidates, &TrustCache::default()),
            &request,
            check,
        )
    }

    /// What webpki keeps when rssig's check rejects every candidate with
    /// `rejection`: a ranked rejection decides; a rank-0 one leaves webpki's
    /// default. A webpki that stopped calling the path callback, or gave a
    /// rejection rank 0, fails here; the relative ranks are pinned in
    /// `webpki_ranks_rejections_against_each_other`.
    #[test]
    fn webpki_keeps_a_ranked_rejection_and_its_default_otherwise() {
        let accepted = search(&|candidate| {
            assert_eq!(candidate.anchor_roots, [0]);
            Ok(())
        })
        .ok()
        .unwrap();
        assert_eq!(accepted.anchor_roots, [0]);
        // Any certificate will do: only its validity is read, for the error
        // a rejection is ranked as.
        let issuer = certificate(include_bytes!("../../../tests/fixtures/root.der"));
        for (rejection, decisive) in [
            (PathRejection::Unreadable, Decisive::Rejection(0)),
            (
                PathRejection::CertificateDefect(
                    Box::new(issuer.clone()),
                    CertificateDefect::Repeated(
                        ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.15").into(),
                    ),
                ),
                Decisive::Rejection(0),
            ),
            (
                PathRejection::IssuedAfterSigning {
                    certificate: Box::new(issuer.clone()),
                    at: 1,
                },
                Decisive::Rejection(0),
            ),
            (
                PathRejection::ExpiredAtFraction {
                    certificate: Box::new(issuer.clone()),
                    at: 1,
                },
                Decisive::Rejection(0),
            ),
            (PathRejection::Revoked, Decisive::Rejection(0)),
            (PathRejection::RevocationUnknown, Decisive::Rejection(0)),
            (
                PathRejection::ChainCarriesEku(Box::new(issuer.clone())),
                Decisive::Rejection(0),
            ),
            (
                PathRejection::LacksCertSign(Box::new(issuer.clone())),
                Decisive::UnknownIssuer,
            ),
            (PathRejection::AnchorWithoutRoot, Decisive::UnknownIssuer),
            (PathRejection::UndecodableRoot, Decisive::UnknownIssuer),
        ] {
            let failure = search(&|_| Err(rejection.clone())).err().unwrap();
            // Every candidate is rejected alike; the first decides.
            assert!(!failure.rejections.is_empty(), "{rejection:?}");
            assert_eq!(failure.decisive, decisive, "{rejection:?}");
        }
    }

    /// The order webpki ranks rejections in, which `path_error` and
    /// PATH-T011 rely on: good-pe64.exe's signer has two candidate paths
    /// (straight to the root, and through the embedded copy of the root), and
    /// each pair below rejects the first with one kind and the second with
    /// another. The higher-ranked one decides, whichever comes first: a
    /// validity failure (TIME-011) over a revocation, the intermediate
    /// sentinel over `Unreadable`, and any ranked rejection over a rank-0 one.
    #[test]
    fn webpki_ranks_rejections_against_each_other() {
        let issuer = certificate(include_bytes!("../../../tests/fixtures/root.der"));
        let defect = PathRejection::CertificateDefect(
            Box::new(issuer.clone()),
            CertificateDefect::Repeated(
                ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.15").into(),
            ),
        );
        let chain_carries_eku = PathRejection::ChainCarriesEku(Box::new(issuer.clone()));
        let lacks_cert_sign = PathRejection::LacksCertSign(Box::new(issuer.clone()));
        let not_yet_valid = PathRejection::IssuedAfterSigning {
            certificate: Box::new(issuer),
            at: 1,
        };
        for (higher, lower) in [
            // PATH-007's rejection ranks as a certificate without the
            // usage: below a revocation, above an intermediate's defect.
            (PathRejection::Revoked, chain_carries_eku.clone()),
            (chain_carries_eku, defect.clone()),
            (not_yet_valid, PathRejection::Revoked),
            (expired_at_fraction(), PathRejection::RevocationUnknown),
            (defect, PathRejection::Unreadable),
            (PathRejection::Unreadable, lacks_cert_sign),
        ] {
            for (first, second, decisive) in [
                (&higher, &lower, Decisive::Rejection(0)),
                (&lower, &higher, Decisive::Rejection(1)),
            ] {
                let calls = core::cell::Cell::new(0);
                let failure = search(&|_| {
                    calls.set(calls.get() + 1);
                    Err(if calls.get() == 1 { first } else { second }.clone())
                })
                .err()
                .unwrap();
                assert_eq!(failure.rejections.len(), 2, "{first:?} then {second:?}");
                assert_eq!(failure.decisive, decisive, "{first:?} then {second:?}");
            }
        }
    }

    fn expired_at_fraction() -> PathRejection {
        PathRejection::ExpiredAtFraction {
            certificate: Box::new(certificate(include_bytes!(
                "../../../tests/fixtures/root.der"
            ))),
            at: 1,
        }
    }

    /// webpki's own limits are never read as a rejection, and an
    /// `UnknownIssuer` is always webpki's default, even with a rank-0
    /// rejection ranked as one; the first of equal rejections decides.
    #[test]
    fn webpki_errors_read_back_as_the_seam_failure() {
        assert!(search_limit(&webpki::Error::MaximumPathBuildCallsExceeded));
        assert!(search_limit(&webpki::Error::MaximumSignatureChecksExceeded));
        assert!(!search_limit(&webpki::Error::CertExpired {
            time: UnixTime::since_unix_epoch(Duration::from_secs(2)),
            not_after: UnixTime::since_unix_epoch(Duration::from_secs(1)),
        }));
        assert!(!search_limit(&webpki::Error::UnknownIssuer));
        let limit = failure(
            webpki::Error::MaximumPathDepthExceeded,
            Vec::from([PathRejection::Revoked]),
        );
        assert_eq!(limit.decisive, Decisive::SearchLimit);
        let unknown = failure(
            webpki::Error::UnknownIssuer,
            Vec::from([PathRejection::LacksCertSign(Box::new(certificate(
                include_bytes!("../../../tests/fixtures/root.der"),
            )))]),
        );
        assert_eq!(unknown.decisive, Decisive::UnknownIssuer);
        let first = failure(
            webpki::Error::CertRevoked,
            Vec::from([
                PathRejection::Unreadable,
                PathRejection::Revoked,
                PathRejection::Revoked,
            ]),
        );
        assert_eq!(first.decisive, Decisive::Rejection(1));
        let own = failure(
            webpki::Error::NameConstraintViolation,
            Vec::from([PathRejection::Revoked]),
        );
        assert_eq!(own.decisive, Decisive::Builder);
        // webpki's own error equal to a rejection's reads as that rejection,
        // and is reported as webpki's either way.
        let own_bad_der = failure(webpki::Error::BadDer, Vec::new());
        let read_as_rejection = failure(
            webpki::Error::BadDer,
            Vec::from([PathRejection::Unreadable]),
        );
        assert_eq!(own_bad_der.decisive, Decisive::Builder);
        assert_eq!(read_as_rejection.decisive, Decisive::Rejection(0));
        assert_eq!(
            serde_json::to_value(&own_bad_der.report).unwrap(),
            serde_json::to_value(&read_as_rejection.report).unwrap()
        );
        // The sentinels webpki never raises are never reported as a CRL or
        // EKU error.
        for sentinel in [MALFORMED_INTERMEDIATE, POLICY_REJECTED, CHAIN_CARRIES_EKU] {
            let sentinel = report(sentinel);
            assert_eq!(sentinel.code, crate::domain::ErrorCode::UntrustedRoot);
            assert_eq!(sentinel.stage, crate::domain::Stage::CertificateChain);
        }
        assert_eq!(
            own.report.message,
            "certificate chain validation failed: a certificate's name violates a name constraint"
        );
    }
}
