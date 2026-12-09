//! The failures of rssig's path builder, typed, with the rank that decides
//! which one a search keeps and the report each gives.
//!
//! Each failure is reported exactly as webpki 0.103.16 reported the failure
//! it stands for before the switch (PATH-T029), so that the switch changed
//! no result: the same name in the message (`Debug`, which reads as webpki's
//! error does), the same code, stage and details as `webpki_error`
//! (`trust/webpki_path.rs`) gives (PATH-026), and the same rank (webpki
//! `error.rs`, `rank`; PATH-025). The reports are not improved here; that is
//! later work.
use crate::domain::{ErrorCode, Stage, VerificationError};
use alloc::{format, vec::Vec};
use core::fmt;
use rustls_pki_types::{AlgorithmIdentifier, UnixTime};
use serde_json::json;

/// Which DER structure had trailing data, or a tag or length that did not
/// read. The names are those webpki reports (`error.rs`, `DerTypeId`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Structure {
    BitString,
    Bool,
    Certificate,
    CertificateExtensions,
    CertificateTbsCertificate,
    Extension,
    GeneralName,
    SignedData,
    SubjectPublicKeyInfo,
    Time,
}

/// Why rssig's builder rejected a certificate, a candidate path or a search.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PathError {
    /// A tag, length or value that is not DER as the builder reads it.
    BadDer,
    /// A UTCTime or GeneralizedTime that is not a valid time.
    BadDerTime,
    /// A signer whose basicConstraints says cA.
    CaUsedAsEndEntity,
    /// A key on the distrusted list (`distrusted.rs`).
    CertDistrusted,
    CertExpired {
        time: UnixTime,
        not_after: UnixTime,
    },
    CertNotValidYet {
        time: UnixTime,
        not_before: UnixTime,
    },
    /// rssig's check found a certificate revoked (a rejection, never the
    /// builder's own).
    CertRevoked,
    /// An extKeyUsage with no purpose.
    EmptyEkuExtension,
    /// An issuer whose basicConstraints is absent or does not say cA.
    EndEntityUsedAsCa,
    /// One of the extensions the builder reads occurs twice.
    ExtensionValueInvalid,
    /// notBefore after notAfter.
    InvalidCertValidity,
    /// An iPAddress constraint whose mask is not a prefix.
    InvalidNetworkMaskConstraint,
    InvalidSignatureForPublicKey,
    /// A dNSName that is not a valid name.
    MalformedDnsIdentifier,
    /// A dNSName constraint that is not a valid name.
    MalformedNameConstraint,
    MaximumNameConstraintComparisonsExceeded,
    MaximumPathBuildCallsExceeded,
    MaximumPathDepthExceeded,
    MaximumSignatureChecksExceeded,
    NameConstraintViolation,
    PathLenConstraintViolated,
    /// A certificate whose extKeyUsage does not list the usage.
    RequiredEkuNotFoundContext(RequiredEkuNotFoundContext),
    /// The signatureAlgorithm outside the TBSCertificate differs from the one
    /// inside it.
    SignatureAlgorithmMismatch,
    TrailingData(Structure),
    /// No issuer was found, or no candidate failed for a ranked reason.
    UnknownIssuer,
    /// rssig's check found no usable CRL (a rejection, never the builder's
    /// own).
    UnknownRevocationStatus,
    /// A certificate that is not version 3.
    UnsupportedCertVersion,
    /// A critical extension the builder does not read.
    UnsupportedCriticalExtension,
    UnsupportedSignatureAlgorithmContext(UnsupportedSignatureAlgorithmContext),
    UnsupportedSignatureAlgorithmForPublicKeyContext(
        UnsupportedSignatureAlgorithmForPublicKeyContext,
    ),
    /// rssig's check rejected an intermediate's extensions (PATH-013,
    /// PATH-014, PATH-006). Ranked as webpki ranks the sentinel error rssig
    /// hands it for that rejection (`MALFORMED_INTERMEDIATE` in
    /// `webpki_path.rs`), and reported as `UnknownIssuer`, as that sentinel
    /// is; `path_error` reports the rejection itself.
    IntermediateExtensions,
    /// rssig's check rejected the path's certificate policies (PATH-027 to
    /// PATH-029). Ranked as webpki ranks the sentinel error rssig hands it
    /// for that rejection (`POLICY_REJECTED` in `webpki_path.rs`), and
    /// reported as `UnknownIssuer`, as that sentinel is; `path_error` reports
    /// the rejection itself.
    PolicyRejected,
}

/// The usage a certificate's extKeyUsage did not list, and what it listed.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RequiredEkuNotFoundContext {
    /// The required purpose's OID content octets.
    pub(crate) required: Vec<u8>,
    /// Each purpose listed, as OID content octets, in order.
    pub(crate) present: Vec<Vec<u8>>,
}

/// A signature algorithm no supported algorithm has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UnsupportedSignatureAlgorithmContext {
    pub(crate) signature_algorithm_id: Vec<u8>,
    pub(crate) supported_algorithms: Vec<AlgorithmIdentifier>,
}

/// A supported signature algorithm whose public-key algorithm is not the
/// issuer key's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UnsupportedSignatureAlgorithmForPublicKeyContext {
    pub(crate) signature_algorithm_id: Vec<u8>,
    pub(crate) public_key_algorithm_id: Vec<u8>,
}

impl PathError {
    /// How specific a failure is: a search keeps the first failure of the
    /// highest rank across every candidate. webpki 0.103.16 `error.rs`,
    /// `rank`, value for value.
    pub(crate) fn rank(&self) -> u32 {
        match self {
            Self::CertNotValidYet { .. } | Self::CertExpired { .. } => 290,
            Self::CertDistrusted | Self::CertRevoked | Self::UnknownRevocationStatus => 270,
            Self::InvalidSignatureForPublicKey => 260,
            Self::SignatureAlgorithmMismatch => 250,
            Self::EmptyEkuExtension => 245,
            Self::RequiredEkuNotFoundContext(_) => 240,
            Self::NameConstraintViolation => 230,
            Self::PathLenConstraintViolated => 220,
            Self::CaUsedAsEndEntity | Self::EndEntityUsedAsCa => 210,
            Self::PolicyRejected => 200,
            Self::InvalidCertValidity => 190,
            Self::InvalidNetworkMaskConstraint => 180,
            Self::UnsupportedSignatureAlgorithmForPublicKeyContext(_) => 150,
            Self::UnsupportedSignatureAlgorithmContext(_) => 140,
            Self::UnsupportedCriticalExtension | Self::UnsupportedCertVersion => 130,
            Self::MaximumPathDepthExceeded => 61,
            Self::MalformedDnsIdentifier => 60,
            Self::MalformedNameConstraint => 50,
            Self::TrailingData(_) | Self::IntermediateExtensions => 40,
            Self::ExtensionValueInvalid => 30,
            Self::BadDerTime => 20,
            Self::BadDer => 10,
            Self::MaximumSignatureChecksExceeded
            | Self::MaximumPathBuildCallsExceeded
            | Self::MaximumNameConstraintComparisonsExceeded
            | Self::UnknownIssuer => 0,
        }
    }

    /// Whether the failure ends the whole search: the limits that bound its
    /// work (webpki `error.rs`, `is_fatal`). The depth limit is not one of
    /// them: it rejects one candidate.
    pub(crate) fn is_fatal(&self) -> bool {
        matches!(
            self,
            Self::MaximumSignatureChecksExceeded
                | Self::MaximumPathBuildCallsExceeded
                | Self::MaximumNameConstraintComparisonsExceeded
        )
    }

    /// Whether the search stopped at, or was decided by, one of its limits.
    pub(crate) fn is_search_limit(&self) -> bool {
        self.is_fatal() || *self == Self::MaximumPathDepthExceeded
    }

    /// The more specific of two failures; the earlier one on a tie.
    pub(crate) fn most_specific(self, new: Self) -> Self {
        if self.rank() >= new.rank() { self } else { new }
    }

    /// The report of this failure: what `webpki_error` gives for the webpki
    /// error it stands for.
    pub(crate) fn report(&self) -> VerificationError {
        if matches!(self, Self::IntermediateExtensions | Self::PolicyRejected) {
            return Self::UnknownIssuer.report();
        }
        let (code, stage, details) = match self {
            Self::CertExpired { time, not_after } => (
                ErrorCode::CertificateExpired,
                Stage::CertificateChain,
                json!({"validation_time":time.as_secs(),"not_after":not_after.as_secs()}),
            ),
            Self::CertNotValidYet { time, not_before } => (
                ErrorCode::CertificateNotYetValid,
                Stage::CertificateChain,
                json!({"validation_time":time.as_secs(),"not_before":not_before.as_secs()}),
            ),
            Self::UnknownIssuer => (ErrorCode::UntrustedRoot, Stage::CertificateChain, json!({})),
            Self::CertRevoked => (ErrorCode::CertificateRevoked, Stage::Revocation, json!({})),
            Self::UnknownRevocationStatus => {
                (ErrorCode::RevocationUnknown, Stage::Revocation, json!({}))
            }
            Self::RequiredEkuNotFoundContext(_) | Self::EmptyEkuExtension => {
                (ErrorCode::InvalidEku, Stage::CertificateChain, json!({}))
            }
            _ => (
                ErrorCode::CertificateChainInvalid,
                Stage::CertificateChain,
                json!({}),
            ),
        };
        let mut report = VerificationError::new(
            code,
            stage,
            format!("certificate chain validation failed: {self:?}"),
        );
        if let serde_json::Value::Object(map) = details {
            report.details.extend(map);
        }
        report
    }
}

/// Written as webpki 0.103.16 writes its `RequiredEkuNotFoundContext`
/// (`verify_cert.rs`), each OID through [`decoded_oid`].
impl fmt::Debug for RequiredEkuNotFoundContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        struct Purpose<'a>(&'a [u8]);
        impl fmt::Debug for Purpose<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "KeyPurposeId(")?;
                for (i, arc) in decoded_oid(self.0).iter().enumerate() {
                    if i > 0 {
                        write!(f, ".")?;
                    }
                    write!(f, "{arc}")?;
                }
                write!(f, ")")
            }
        }
        struct Purposes<'a>(&'a [Vec<u8>]);
        impl fmt::Debug for Purposes<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "[")?;
                for (i, purpose) in self.0.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{:?}", Purpose(purpose))?;
                }
                write!(f, "]")
            }
        }
        f.debug_struct("RequiredEkuNotFoundContext")
            .field("required", &Purpose(&self.required))
            .field("present", &Purposes(&self.present))
            .finish()
    }
}

/// An OID's arcs as webpki 0.103.16 decodes them for its report
/// (`verify_cert.rs`, `OidDecoder`): each continuation octet shifts the arc
/// by eight bits, not seven, so an arc of two or more octets reads as webpki
/// prints it, not as its value. Only the report reads it.
pub(crate) fn decoded_oid(encoded: &[u8]) -> Vec<usize> {
    let mut arcs = Vec::new();
    let mut arc = 0usize;
    for &octet in encoded {
        arc = (arc << 8) + usize::from(octet & 0x7f);
        if octet & 0x80 != 0 {
            continue;
        }
        if arcs.is_empty() {
            let (first, second) = match arc {
                ..=39 => (0, arc),
                40..=79 => (1, arc - 40),
                _ => (2, arc - 80),
            };
            arcs.push(first);
            arcs.push(second);
        } else {
            arcs.push(arc);
        }
        arc = 0;
    }
    arcs
}
