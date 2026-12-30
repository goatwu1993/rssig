//! The failures of rssig's path builder, typed, with the rank that decides
//! which one a search keeps and the report each gives.
//!
//! Each failure has the rank webpki 0.103.16 gives the failure it stands for
//! (webpki `error.rs`, `rank`; PATH-025) and the code, stage and
//! `details.validation_time`, `not_after` and `not_before` that `webpki_error`
//! (`trust/webpki_path.rs`) gives it (PATH-026). Its message is written in
//! words, with the structured parts in `details` (`reason`, `structure`,
//! OIDs as dotted strings); `webpki_error` writes the same text from webpki's
//! error, independently, and the path differential compares the two reports
//! (LIB-T021).
use crate::domain::{ErrorCode, Stage, VerificationError};
use crate::oid::exact_oid;
use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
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

impl Structure {
    /// The structure's name in `details.structure`, snake case.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::BitString => "bit_string",
            Self::Bool => "bool",
            Self::Certificate => "certificate",
            Self::CertificateExtensions => "certificate_extensions",
            Self::CertificateTbsCertificate => "tbs_certificate",
            Self::Extension => "extension",
            Self::GeneralName => "general_name",
            Self::SignedData => "signed_data",
            Self::SubjectPublicKeyInfo => "subject_public_key_info",
            Self::Time => "time",
        }
    }

    /// The structure in a message: what the trailing data follows.
    fn description(self) -> &'static str {
        match self {
            Self::BitString => "a BIT STRING",
            Self::Bool => "a BOOLEAN",
            Self::Certificate => "a certificate",
            Self::CertificateExtensions => "a certificate's extensions",
            Self::CertificateTbsCertificate => "a certificate's TBSCertificate",
            Self::Extension => "an extension",
            Self::GeneralName => "a general name",
            Self::SignedData => "a certificate's signed part",
            Self::SubjectPublicKeyInfo => "a SubjectPublicKeyInfo",
            Self::Time => "a time",
        }
    }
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
        /// Seconds since the Unix epoch, negative before 1970.
        not_after: i64,
    },
    CertNotValidYet {
        time: UnixTime,
        /// Seconds since the Unix epoch, negative before 1970.
        not_before: i64,
    },
    /// rssig's check found a certificate revoked (a rejection, never the
    /// builder's own).
    CertRevoked,
    /// An extKeyUsage with no purpose.
    EmptyEkuExtension,
    /// A nameConstraints with neither subtree list, or with one that holds
    /// no subtree (PATH-023). rssig's own: webpki 0.103.16 reads either as
    /// no constraint.
    EmptyNameConstraints,
    /// A signer that carries nameConstraints (PATH-036). rssig's own:
    /// webpki 0.103.16 ignores a signer's constraints.
    EndEntityNameConstraints,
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
    /// A signer or intermediate below the path's root with no
    /// authorityKeyIdentifier, or one that names nothing (PATH-039).
    /// rssig's own: webpki 0.103.16 does not read the extension.
    MissingAuthorityKeyIdentifier,
    /// An intermediate with no subjectKeyIdentifier (PATH-039). rssig's own:
    /// webpki 0.103.16 does not read the extension.
    MissingSubjectKeyIdentifier,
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
    /// rssig's check rejected a path for an EKU-free signer because another
    /// certificate on it, the configured root included, carries an
    /// extKeyUsage (PATH-007). Ranked as webpki ranks the sentinel error
    /// rssig hands it for that rejection (`CHAIN_CARRIES_EKU` in
    /// `webpki_path.rs`), as a certificate without the required usage, and
    /// reported as `UnknownIssuer`, as that sentinel is; `path_error`
    /// reports the rejection itself.
    ChainCarriesEku,
}

/// The usage a certificate's extKeyUsage did not list, and what it listed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RequiredEkuNotFoundContext {
    /// The required purpose's OID content octets.
    pub(crate) required: Vec<u8>,
    /// Each purpose listed, in order.
    pub(crate) present: Purposes,
}

/// The purposes an extKeyUsage lists, in order, each as its OID content
/// octets. A search keeps the failure of each candidate whose extKeyUsage
/// lacks its usage and hands it out at every path-build call that meets the
/// candidate (LIMIT-T036), so the purposes are kept as the certificate
/// encodes them, one OBJECT IDENTIFIER after another, in no more octets than
/// the certificate spends on them, and shared: a copy of the failure copies
/// no purpose.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Purposes(alloc::sync::Arc<[u8]>);

impl Purposes {
    /// One more purpose, its OID content octets, after those in `encoded`.
    pub(crate) fn add(encoded: &mut Vec<u8>, purpose: &[u8]) {
        encoded.push(0x06);
        let length = purpose.len();
        if length < 0x80 {
            encoded.push(length as u8);
        } else {
            let octets = length.to_be_bytes();
            let skip = octets.iter().take_while(|octet| **octet == 0).count();
            encoded.push(0x80 | (octets.len() - skip) as u8);
            encoded.extend_from_slice(&octets[skip..]);
        }
        encoded.extend_from_slice(purpose);
    }

    /// The purposes [`Purposes::add`] wrote to `encoded`.
    pub(crate) fn of(encoded: Vec<u8>) -> Self {
        Self(encoded.into())
    }

    /// The first [`LISTED_PURPOSES`], which a report lists.
    fn listed(&self) -> impl Iterator<Item = &[u8]> {
        self.iter().take(LISTED_PURPOSES)
    }

    /// How many purposes a report leaves out and counts.
    fn omitted(&self) -> usize {
        self.iter().skip(LISTED_PURPOSES).count()
    }

    /// The details of the failure `name`: the purposes listed and, unless that
    /// is none, how many are not.
    fn reported(&self, name: &str) -> serde_json::Value {
        let listed: Vec<_> = self.listed().map(oid_value).collect();
        match self.omitted() {
            0 => json!({"failure": name, "present_ekus": listed}),
            more => json!({
                "failure": name,
                "present_ekus": listed,
                "present_ekus_omitted": more,
            }),
        }
    }

    /// Each purpose's OID content octets, in order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &[u8]> {
        let mut rest: &[u8] = &self.0;
        core::iter::from_fn(move || {
            // What `add` wrote: a tag, a length in one octet or in as many
            // as its first says, then the purpose.
            let (first, after) = rest.get(1..)?.split_first()?;
            let (length, after) = if *first < 0x80 {
                (usize::from(*first), after)
            } else {
                let (octets, after) = after.split_at_checked(usize::from(*first & 0x7f))?;
                let length = octets
                    .iter()
                    .fold(0usize, |length, octet| (length << 8) | usize::from(*octet));
                (length, after)
            };
            let (purpose, after) = after.split_at_checked(length)?;
            rest = after;
            Some(purpose)
        })
    }
}

#[cfg(test)]
impl Purposes {
    /// Whether the two are one allocation, and the octets it holds.
    pub(crate) fn shared_with(&self, other: &Self) -> Option<usize> {
        alloc::sync::Arc::ptr_eq(&self.0, &other.0).then_some(self.0.len())
    }
}

#[cfg(test)]
impl From<Vec<Vec<u8>>> for Purposes {
    fn from(purposes: Vec<Vec<u8>>) -> Self {
        let mut encoded = Vec::new();
        for purpose in &purposes {
            Self::add(&mut encoded, purpose);
        }
        Self::of(encoded)
    }
}

/// Purposes of an extKeyUsage a report lists, the first ones, as CRL-065
/// lists 16 of a CRL's entries (PATH-026): a certificate of 65,534 octets
/// lists 13,000, and as JSON values they take over a hundred times its octets.
pub(crate) const LISTED_PURPOSES: usize = 16;
/// Octets of a purpose a report writes; a longer one is given by its length
/// and SHA-256.
const WRITTEN_PURPOSE: usize = 64;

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
    /// Whether what follows a certificate's key is no `[3]` extensions: how
    /// webpki 0.103.16 refuses a unique identifier (PATH-045).
    #[cfg(feature = "path-differential")]
    pub(crate) fn is_no_extensions(&self) -> bool {
        *self == Self::TrailingData(Structure::CertificateExtensions)
    }

    /// How specific a failure is: a search keeps the first failure of the
    /// highest rank across every candidate. webpki 0.103.16 `error.rs`,
    /// `rank`, value for value, but for rssig's own failures, which webpki
    /// has no error for (`EmptyNameConstraints`, `EndEntityNameConstraints`,
    /// `MissingAuthorityKeyIdentifier`, `MissingSubjectKeyIdentifier`):
    /// each takes the rank of the failure it is akin to.
    pub(crate) fn rank(&self) -> u32 {
        match self {
            Self::CertNotValidYet { .. } | Self::CertExpired { .. } => 290,
            Self::CertDistrusted | Self::CertRevoked | Self::UnknownRevocationStatus => 270,
            Self::InvalidSignatureForPublicKey => 260,
            Self::SignatureAlgorithmMismatch => 250,
            Self::EmptyEkuExtension => 245,
            Self::RequiredEkuNotFoundContext(_) | Self::ChainCarriesEku => 240,
            Self::NameConstraintViolation => 230,
            Self::PathLenConstraintViolated => 220,
            // rssig's own, not webpki's: ranked as the role failures.
            Self::CaUsedAsEndEntity
            | Self::EndEntityUsedAsCa
            | Self::EndEntityNameConstraints
            | Self::MissingAuthorityKeyIdentifier
            | Self::MissingSubjectKeyIdentifier => 210,
            Self::PolicyRejected => 200,
            Self::InvalidCertValidity => 190,
            Self::InvalidNetworkMaskConstraint => 180,
            Self::UnsupportedSignatureAlgorithmForPublicKeyContext(_) => 150,
            Self::UnsupportedSignatureAlgorithmContext(_) => 140,
            Self::UnsupportedCriticalExtension | Self::UnsupportedCertVersion => 130,
            Self::MaximumPathDepthExceeded => 61,
            Self::MalformedDnsIdentifier => 60,
            // rssig's own, not webpki's: ranked as a malformed constraint.
            Self::MalformedNameConstraint | Self::EmptyNameConstraints => 50,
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

    /// The failure's name in `details.failure`, snake case: the vocabulary
    /// documented in docs/problems.md (`certificate_chain_invalid`,
    /// `invalid_eku`). A failure whose code names it alone (an expired
    /// certificate, an unknown issuer) carries none. Not `details.reason`:
    /// that names what rssig's own check rejected (PATH-006, PATH-013).
    pub(crate) fn failure(&self) -> &'static str {
        match self {
            Self::BadDer => "bad_der",
            Self::BadDerTime => "bad_der_time",
            Self::CaUsedAsEndEntity => "ca_used_as_end_entity",
            Self::CertDistrusted => "cert_distrusted",
            Self::CertExpired { .. } => "cert_expired",
            Self::CertNotValidYet { .. } => "cert_not_valid_yet",
            Self::CertRevoked => "cert_revoked",
            Self::EmptyEkuExtension => "empty_eku_extension",
            Self::EmptyNameConstraints => "empty_name_constraints",
            Self::EndEntityNameConstraints => "end_entity_name_constraints",
            Self::EndEntityUsedAsCa => "end_entity_used_as_ca",
            Self::ExtensionValueInvalid => "repeated_extension",
            Self::InvalidCertValidity => "invalid_cert_validity",
            Self::InvalidNetworkMaskConstraint => "invalid_network_mask_constraint",
            Self::InvalidSignatureForPublicKey => "invalid_signature",
            Self::MalformedDnsIdentifier => "malformed_dns_name",
            Self::MalformedNameConstraint => "malformed_name_constraint",
            Self::MaximumNameConstraintComparisonsExceeded => "name_constraint_comparison_limit",
            Self::MaximumPathBuildCallsExceeded => "path_build_limit",
            Self::MaximumPathDepthExceeded => "path_depth_limit",
            Self::MaximumSignatureChecksExceeded => "signature_check_limit",
            Self::MissingAuthorityKeyIdentifier => "missing_authority_key_identifier",
            Self::MissingSubjectKeyIdentifier => "missing_subject_key_identifier",
            Self::NameConstraintViolation => "name_constraint_violation",
            Self::PathLenConstraintViolated => "path_length_constraint_violated",
            Self::RequiredEkuNotFoundContext(_) => "required_eku_not_found",
            Self::SignatureAlgorithmMismatch => "signature_algorithm_mismatch",
            Self::TrailingData(_) => "trailing_data",
            Self::UnknownIssuer
            | Self::IntermediateExtensions
            | Self::PolicyRejected
            | Self::ChainCarriesEku => "unknown_issuer",
            Self::UnknownRevocationStatus => "unknown_revocation_status",
            Self::UnsupportedCertVersion => "unsupported_cert_version",
            Self::UnsupportedCriticalExtension => "unsupported_critical_extension",
            Self::UnsupportedSignatureAlgorithmContext(_) => "unsupported_signature_algorithm",
            Self::UnsupportedSignatureAlgorithmForPublicKeyContext(_) => {
                "signature_algorithm_key_mismatch"
            }
        }
    }

    /// The failure in words, for the message after `certificate chain
    /// validation failed: ` and for a signer or anchor that does not read.
    /// Everything that varies is in `details` as well.
    pub(crate) fn text(&self) -> String {
        match self {
            Self::BadDer => "a certificate is not valid DER".into(),
            Self::BadDerTime => "a certificate has a time that is not valid".into(),
            Self::CaUsedAsEndEntity => "the signer certificate is a CA certificate".into(),
            Self::CertDistrusted => "a certificate's key is on the list of distrusted keys".into(),
            Self::CertExpired { .. } => "a certificate in the path has expired".into(),
            Self::CertNotValidYet { .. } => "a certificate in the path is not yet valid".into(),
            Self::CertRevoked => "a certificate in the path is revoked".into(),
            Self::EmptyEkuExtension => "a certificate's extKeyUsage lists no purpose".into(),
            Self::EmptyNameConstraints => {
                "a nameConstraints extension has no subtree list, or an empty one".into()
            }
            Self::EndEntityNameConstraints => {
                "the signer certificate, which is not a CA certificate, carries name constraints"
                    .into()
            }
            Self::EndEntityUsedAsCa => "an issuing certificate is not a CA certificate".into(),
            Self::ExtensionValueInvalid => {
                "a certificate carries one of its extensions twice".into()
            }
            Self::InvalidCertValidity => "a certificate's notBefore is after its notAfter".into(),
            Self::InvalidNetworkMaskConstraint => {
                "an iPAddress name constraint has a mask that is not a prefix".into()
            }
            Self::InvalidSignatureForPublicKey => {
                "a certificate's signature does not verify under its issuer's public key".into()
            }
            Self::MalformedDnsIdentifier => "a dNSName in a certificate is not a valid name".into(),
            Self::MalformedNameConstraint => "a dNSName name constraint is not a valid name".into(),
            Self::MaximumNameConstraintComparisonsExceeded => {
                "the path search exceeded its limit of name constraint comparisons".into()
            }
            Self::MaximumPathBuildCallsExceeded => {
                "the path search exceeded its limit of path-building steps".into()
            }
            Self::MaximumPathDepthExceeded => "a path is deeper than the path search allows".into(),
            Self::MaximumSignatureChecksExceeded => {
                "the path search exceeded its limit of signature checks".into()
            }
            Self::MissingAuthorityKeyIdentifier => {
                "a certificate in the path below its root has no \
                 authorityKeyIdentifier, or an empty one"
                    .into()
            }
            Self::MissingSubjectKeyIdentifier => {
                "an issuing certificate has no subjectKeyIdentifier".into()
            }
            Self::NameConstraintViolation => {
                "a certificate's name violates a name constraint".into()
            }
            Self::PathLenConstraintViolated => {
                "a path is longer than a certificate's pathLenConstraint allows".into()
            }
            Self::RequiredEkuNotFoundContext(context) => required_eku_message(
                &oid_text(&context.required),
                &context
                    .present
                    .listed()
                    .map(listed_text)
                    .collect::<Vec<_>>(),
                context.present.omitted(),
            ),
            Self::SignatureAlgorithmMismatch => {
                "a certificate's two signature algorithms differ".into()
            }
            Self::TrailingData(structure) => {
                format!("trailing data after {}", structure.description())
            }
            Self::UnknownIssuer
            | Self::IntermediateExtensions
            | Self::PolicyRejected
            | Self::ChainCarriesEku => {
                "no issuer chains the signer certificate to a configured trust anchor".into()
            }
            Self::UnknownRevocationStatus => {
                "the revocation status of a certificate in the path is unknown".into()
            }
            Self::UnsupportedCertVersion => "a certificate is not version 3".into(),
            Self::UnsupportedCriticalExtension => {
                "a certificate has a critical extension that is not processed".into()
            }
            Self::UnsupportedSignatureAlgorithmContext(context) => format!(
                "unsupported signature algorithm {}",
                algorithm_text(&context.signature_algorithm_id)
            ),
            Self::UnsupportedSignatureAlgorithmForPublicKeyContext(context) => format!(
                "signature algorithm {} does not match the issuer's public key algorithm {}",
                algorithm_text(&context.signature_algorithm_id),
                algorithm_text(&context.public_key_algorithm_id)
            ),
        }
    }

    /// The error of a signer that does not read: untyped, with the failure in
    /// words, as before LIB-T021. The caller's tag gives its code and stage
    /// (`certificate_chain_invalid` for the file's signer, `invalid_timestamp`
    /// for a timestamp's), so it must not be a `VerificationError`
    /// (`a_signer_that_does_not_read_is_left_to_the_callers_tag`).
    pub(crate) fn signer_error(&self) -> anyhow::Error {
        anyhow::anyhow!("invalid signer certificate: {}", self.text())
    }

    /// The report of this failure: code and stage as `webpki_error` gives for
    /// the webpki error it stands for, the failure in words (`text`) and, in
    /// `details`, what varies (LIB-T021, PATH-026).
    pub(crate) fn report(&self) -> VerificationError {
        if matches!(
            self,
            Self::IntermediateExtensions | Self::PolicyRejected | Self::ChainCarriesEku
        ) {
            return Self::UnknownIssuer.report();
        }
        let (code, stage, details) = match self {
            Self::CertExpired { time, not_after } => (
                ErrorCode::CertificateExpired,
                Stage::CertificateChain,
                json!({"validation_time":time.as_secs(),"not_after":not_after}),
            ),
            Self::CertNotValidYet { time, not_before } => (
                ErrorCode::CertificateNotYetValid,
                Stage::CertificateChain,
                json!({"validation_time":time.as_secs(),"not_before":not_before}),
            ),
            Self::UnknownIssuer => (ErrorCode::UntrustedRoot, Stage::CertificateChain, json!({})),
            Self::CertRevoked => (ErrorCode::CertificateRevoked, Stage::Revocation, json!({})),
            Self::UnknownRevocationStatus => {
                (ErrorCode::RevocationUnknown, Stage::Revocation, json!({}))
            }
            Self::RequiredEkuNotFoundContext(context) => (
                ErrorCode::InvalidEku,
                Stage::CertificateChain,
                context.present.reported(self.failure()),
            ),
            Self::EmptyEkuExtension => (
                ErrorCode::InvalidEku,
                Stage::CertificateChain,
                json!({"failure": self.failure()}),
            ),
            Self::TrailingData(structure) => (
                ErrorCode::CertificateChainInvalid,
                Stage::CertificateChain,
                json!({"failure": self.failure(), "structure": structure.name()}),
            ),
            Self::UnsupportedSignatureAlgorithmContext(context) => (
                ErrorCode::CertificateChainInvalid,
                Stage::CertificateChain,
                json!({"failure": self.failure(), "signature_algorithm": algorithm_value(&context.signature_algorithm_id)}),
            ),
            Self::UnsupportedSignatureAlgorithmForPublicKeyContext(context) => (
                ErrorCode::CertificateChainInvalid,
                Stage::CertificateChain,
                json!({
                    "failure": self.failure(),
                    "signature_algorithm": algorithm_value(&context.signature_algorithm_id),
                    "public_key_algorithm": algorithm_value(&context.public_key_algorithm_id),
                }),
            ),
            _ => (
                ErrorCode::CertificateChainInvalid,
                Stage::CertificateChain,
                json!({"failure": self.failure()}),
            ),
        };
        let report = VerificationError::new(
            code,
            stage,
            format!("certificate chain validation failed: {}", self.text()),
        );
        let serde_json::Value::Object(map) = details else {
            return report;
        };
        map.into_iter()
            .fold(report, |report, (key, value)| report.detail(&key, value))
    }
}

/// A purpose in a message: its dotted OID, or a word that it is not one.
fn oid_text(content: &[u8]) -> String {
    exact_oid(content).unwrap_or_else(|| purpose_text(""))
}

/// A purpose a report lists, in its message.
fn listed_text(content: &[u8]) -> String {
    if content.len() > WRITTEN_PURPOSE {
        long_purpose_text(content.len())
    } else {
        oid_text(content)
    }
}

/// A purpose too long to write, in a message.
pub(crate) fn long_purpose_text(octets: usize) -> String {
    format!("a purpose of {octets} octets")
}

/// The message of a `required_eku_not_found` failure, from the texts of the
/// required purpose and of each purpose listed ([`purpose_text`] writes one)
/// and the number of the others; `webpki_error` writes the same.
pub(crate) fn required_eku_message(required: &str, present: &[String], omitted: usize) -> String {
    let listed = if present.is_empty() {
        "nothing".to_string()
    } else {
        present.join(", ")
    };
    let more = match omitted {
        0 => String::new(),
        more => format!(" and {more} more"),
    };
    format!(
        "a certificate's extKeyUsage does not list the required purpose {required} (it lists {listed}{more})"
    )
}

/// A listed purpose in a message (`webpki_error` writes the same).
pub(crate) fn purpose_text(entry: &str) -> String {
    if entry.is_empty() {
        "(not an OID)".into()
    } else {
        entry.into()
    }
}

/// The OID that opens an AlgorithmIdentifier's content octets (its OID, then
/// its parameters), dotted, when it is a well-formed OID.
pub(crate) fn algorithm_oid(content: &[u8]) -> Option<String> {
    let (&tag, rest) = content.split_first()?;
    let (&length, rest) = rest.split_first()?;
    let (length, rest) = match length {
        0..=0x7f => (usize::from(length), rest),
        0x81 => {
            let (&length, rest) = rest.split_first()?;
            (usize::from(length), rest)
        }
        _ => return None,
    };
    if tag != 0x06 {
        return None;
    }
    exact_oid(rest.get(..length)?)
}

/// An AlgorithmIdentifier in a message: its OID, or a word that it has none.
fn algorithm_text(content: &[u8]) -> String {
    algorithm_oid(content).unwrap_or_else(|| "with an unreadable identifier".into())
}

/// An AlgorithmIdentifier in `details`: its `oid` when it has one, and always
/// its content octets (the OID, then the parameters) as `hex`.
fn algorithm_value(content: &[u8]) -> serde_json::Value {
    match algorithm_oid(content) {
        Some(oid) => json!({"oid": oid, "hex": crate::domain::hex(content)}),
        None => json!({"hex": crate::domain::hex(content)}),
    }
}

/// A purpose in `details.present_ekus`: its `oid` when its octets are an OID
/// ([`exact_oid`]), and the octets as `hex`; one of more than
/// [`WRITTEN_PURPOSE`] octets by its `length` and `sha256` alone.
pub(super) fn oid_value(content: &[u8]) -> serde_json::Value {
    if content.len() > WRITTEN_PURPOSE {
        let sha256 = crate::domain::hex(&crate::crypto::Hash::Sha256.digest(content));
        return json!({"length": content.len(), "sha256": sha256});
    }
    match exact_oid(content) {
        Some(oid) => json!({"oid": oid, "hex": crate::domain::hex(content)}),
        None => json!({"hex": crate::domain::hex(content)}),
    }
}
