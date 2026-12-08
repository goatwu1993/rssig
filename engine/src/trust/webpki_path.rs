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
//! [`Decisive`]: which rejection webpki kept, or which failure of its own.
//! No rule of rssig's is applied here.
use super::path::{
    AcceptedPath, CandidatePath, Decisive, PathBuilder, PathRejection, PathRequest, SearchFailure,
};
use crate::crypto::BudgetedAlgorithm;
use crate::domain::{ErrorCode, Stage, VerificationError};
use alloc::{boxed::Box, format, vec::Vec};
use anyhow::Result;
use core::time::Duration;
use rustls_pki_types::{CertificateDer, SignatureVerificationAlgorithm, TrustAnchor, UnixTime};
use serde_json::{Value, json};

/// The report webpki's error gets: the report every rssig path failure
/// matches (`rssig_path/error.rs`, PATH-026), that this builder gives, and
/// that each `RevocationFailure` matches (`error.rs`, CRL-T093).
pub(crate) fn webpki_error(error: webpki::Error) -> VerificationError {
    use webpki::Error as W;
    let (code, stage, details) = match &error {
        W::CertExpired { time, not_after } => (
            ErrorCode::CertificateExpired,
            Stage::CertificateChain,
            json!({"validation_time":time.as_secs(),"not_after":not_after.as_secs()}),
        ),
        W::CertNotValidYet { time, not_before } => (
            ErrorCode::CertificateNotYetValid,
            Stage::CertificateChain,
            json!({"validation_time":time.as_secs(),"not_before":not_before.as_secs()}),
        ),
        W::UnknownIssuer => (ErrorCode::UntrustedRoot, Stage::CertificateChain, json!({})),
        W::CertRevoked => (ErrorCode::CertificateRevoked, Stage::Revocation, json!({})),
        W::CrlExpired { time, next_update } => (
            ErrorCode::CrlExpired,
            Stage::Revocation,
            json!({"validation_time":time.as_secs(),"next_update":next_update.as_secs()}),
        ),
        W::InvalidCrlSignatureForPublicKey => {
            (ErrorCode::InvalidCrlSignature, Stage::Revocation, json!({}))
        }
        W::UnknownRevocationStatus => (ErrorCode::RevocationUnknown, Stage::Revocation, json!({})),
        W::RequiredEkuNotFoundContext(_) | W::EmptyEkuExtension => {
            (ErrorCode::InvalidEku, Stage::CertificateChain, json!({}))
        }
        W::IssuerNotCrlSigner => (ErrorCode::InvalidKeyUsage, Stage::Revocation, json!({})),
        _ => (
            ErrorCode::CertificateChainInvalid,
            Stage::CertificateChain,
            json!({}),
        ),
    };
    let mut result = VerificationError::new(
        code,
        stage,
        format!("certificate chain validation failed: {error:?}"),
    );
    if let Value::Object(map) = details {
        result.details.extend(map);
    }
    result
}

/// rustls-webpki, as pinned in the workspace `Cargo.toml`.
pub(super) struct Webpki;

impl PathBuilder for Webpki {
    type Signer<'a> = webpki::EndEntityCert<'a>;
    type Anchors<'a> = Vec<TrustAnchor<'a>>;

    /// webpki exposes no caller-owned search budget: its entire
    /// 200,000-call path-search allowance is reserved before each search.
    const SEARCH_WORK: usize = 200_000;

    fn signer<'a>(der: &'a CertificateDer<'a>) -> Result<Self::Signer<'a>> {
        webpki::EndEntityCert::try_from(der)
            .map_err(|e| anyhow::anyhow!("invalid signer certificate: {e:?}"))
    }

    fn anchors<'a>(roots: &'a [CertificateDer<'static>]) -> Result<Self::Anchors<'a>> {
        roots
            .iter()
            .map(|c| {
                webpki::anchor_from_trusted_cert(c)
                    .map_err(|e| anyhow::anyhow!("unsupported configured trust anchor: {e:?}"))
            })
            .collect()
    }

    fn search(
        signer: &Self::Signer<'_>,
        anchors: &Self::Anchors<'_>,
        request: &PathRequest<'_>,
        check: &dyn Fn(&CandidatePath<'_>) -> core::result::Result<(), PathRejection>,
    ) -> core::result::Result<AcceptedPath, Box<SearchFailure>> {
        let algorithms: Vec<_> = request
            .algorithms
            .iter()
            .map(|algorithm| BudgetedAlgorithm {
                algorithm: *algorithm,
                budget: request.budget,
            })
            .collect();
        let algorithm_refs: Vec<&dyn SignatureVerificationAlgorithm> = algorithms
            .iter()
            .map(|a| a as &dyn SignatureVerificationAlgorithm)
            .collect();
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
            &algorithm_refs,
            anchors,
            request.candidates,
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
    match rejection {
        PathRejection::Unreadable => webpki::Error::BadDer,
        PathRejection::AnchorWithoutRoot | PathRejection::LacksCertSign => {
            webpki::Error::UnknownIssuer
        }
        PathRejection::ExtensionDefect(..) => MALFORMED_INTERMEDIATE,
        // Ranked like webpki's own validity errors.
        PathRejection::IssuedAfterSigning {
            certificate,
            at: time,
        } => webpki::Error::CertNotValidYet {
            time: at(*time),
            not_before: UnixTime::since_unix_epoch(super::not_before(certificate)),
        },
        PathRejection::ExpiredAtFraction {
            certificate,
            at: time,
        } => webpki::Error::CertExpired {
            time: at(*time),
            not_after: UnixTime::since_unix_epoch(super::not_after(certificate)),
        },
        PathRejection::Revoked => webpki::Error::CertRevoked,
        PathRejection::RevocationUnknown => webpki::Error::UnknownRevocationStatus,
        PathRejection::Policy(..) => POLICY_REJECTED,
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
    }
}

/// webpki's report of its final error. MALFORMED_INTERMEDIATE always reads
/// back as the rejection it was ranked for, which `path_error` reports; were
/// webpki to raise it itself, a release build reports an unknown issuer,
/// never a CRL error.
fn report(error: webpki::Error) -> VerificationError {
    if error == MALFORMED_INTERMEDIATE || error == POLICY_REJECTED {
        webpki_error(webpki::Error::UnknownIssuer)
    } else {
        webpki_error(error)
    }
}

/// The error an intermediate that repeats an extension (PATH-014), whose
/// extension does not decode (PATH-013) or that has a critical extension
/// rssig does not process (PATH-006) is ranked as. webpki returns trailing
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
    use crate::trust::{Certificate, ExtensionDefect};
    use crate::verify::budget::Budget;
    use ::der::{Decode, Encode};

    fn certificate(der: &[u8]) -> Certificate {
        Certificate::from_der(der).unwrap()
    }

    /// The signer and embedded certificates of a committed PE fixture.
    fn signed(pe: &[u8]) -> (CertificateDer<'static>, Vec<CertificateDer<'static>>) {
        let pe = crate::parse::Pe::parse(pe).unwrap();
        let cms = pe.signatures().unwrap();
        let sd = crate::parse::SignedData::parse(cms[0]).unwrap();
        let certificates: Vec<_> = sd
            .certificate_choices()
            .iter()
            .filter_map(|choice| choice.x509())
            .map(|cert| CertificateDer::from(cert.to_der().unwrap()))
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
        let budget = Budget::default();
        let request = PathRequest {
            candidates: &candidates,
            time: 1_800_000_000,
            usage: crate::trust::CODE_SIGNING,
            budget: &budget,
            algorithms: crate::crypto::ALGORITHMS,
        };
        Webpki::search(
            &Webpki::signer(&signer).unwrap(),
            &Webpki::anchors(&roots).unwrap(),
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
                PathRejection::ExtensionDefect(
                    Box::new(issuer.clone()),
                    ExtensionDefect::Repeated(::der::asn1::ObjectIdentifier::new_unwrap(
                        "2.5.29.15",
                    )),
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
            (PathRejection::LacksCertSign, Decisive::UnknownIssuer),
            (PathRejection::AnchorWithoutRoot, Decisive::UnknownIssuer),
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
        let defect = PathRejection::ExtensionDefect(
            Box::new(issuer.clone()),
            ExtensionDefect::Repeated(::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.15")),
        );
        let not_yet_valid = PathRejection::IssuedAfterSigning {
            certificate: Box::new(issuer),
            at: 1,
        };
        for (higher, lower) in [
            (not_yet_valid, PathRejection::Revoked),
            (expired_at_fraction(), PathRejection::RevocationUnknown),
            (defect, PathRejection::Unreadable),
            (PathRejection::Unreadable, PathRejection::LacksCertSign),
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
            Vec::from([PathRejection::LacksCertSign]),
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
        // The sentinel webpki never raises is never reported as a CRL error.
        let sentinel = report(MALFORMED_INTERMEDIATE);
        assert_eq!(sentinel.code, crate::domain::ErrorCode::UntrustedRoot);
        assert_eq!(sentinel.stage, crate::domain::Stage::CertificateChain);
        assert_eq!(
            own.report.message,
            "certificate chain validation failed: NameConstraintViolation"
        );
    }
}
