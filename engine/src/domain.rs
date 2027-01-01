//! Serializable public results. Machine consumers match codes, never error prose.
//! How these types and their JSON may change, and how to read them, is in
//! `docs/compatibility.md`.
// No `unwrap`, `expect`, `panic!` or `unreachable!` in the domain types'
// code (LIB-T023): building an error or report must not panic, so clippy
// rejects them in every build but tests', and a new one is a lint error or
// an `allow` that says why it cannot panic.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable
    )
)]
use crate::parse::CertificateError;
use crate::{
    asked::{AskedCertificate, ByGap, Gap},
    report::DecodedCertificate,
};
use alloc::collections::BTreeMap;
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use core::fmt;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ErrorCode {
    InvalidPe,
    InvalidMsi,
    InvalidCab,
    InvalidNavx,
    NavxDigestMismatch,
    InvalidPowershell,
    InvalidWsh,
    InvalidRdp,
    InvalidAppx,
    UnsupportedAppx,
    AppxDigestMismatch,
    BlockHashMismatch,
    AppxPublisherMismatch,
    UnsupportedRdpScope,
    ScriptDigestMismatch,
    CabDigestMismatch,
    PackageDigestMismatch,
    ExtendedDigestMismatch,
    UnsupportedFormat,
    FileNotInCatalog,
    Unsigned,
    InvalidCertificateTable,
    DuplicateCertificateEntry,
    MalformedCms,
    ResourceLimitExceeded,
    UnsupportedAlgorithm,
    WeakAlgorithm,
    ImageDigestMismatch,
    PageHashMismatch,
    InvalidSignature,
    AmbiguousSignerCertificate,
    ContentDigestMismatch,
    InvalidTimestamp,
    TimestampImprintMismatch,
    TimestampInFuture,
    CertificateExpired,
    CertificateNotYetValid,
    UntrustedRoot,
    InvalidEku,
    InvalidKeyUsage,
    CertificateRevoked,
    CrlExpired,
    CrlNotYetValid,
    InvalidCrlSignature,
    RevocationUnknown,
    CrlFetchFailed,
    CrlFetchDenied,
    CrlFetchAborted,
    InvalidCrl,
    InvalidCertificate,
    CertificateChainInvalid,
    ReadFailed,
    Configuration,
    InternalError,
}
impl ErrorCode {
    /// The name the JSON result writes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidPe => "invalid_pe",
            Self::InvalidMsi => "invalid_msi",
            Self::InvalidCab => "invalid_cab",
            Self::InvalidNavx => "invalid_navx",
            Self::NavxDigestMismatch => "navx_digest_mismatch",
            Self::InvalidPowershell => "invalid_powershell",
            Self::InvalidWsh => "invalid_wsh",
            Self::InvalidRdp => "invalid_rdp",
            Self::InvalidAppx => "invalid_appx",
            Self::UnsupportedAppx => "unsupported_appx",
            Self::AppxDigestMismatch => "appx_digest_mismatch",
            Self::BlockHashMismatch => "block_hash_mismatch",
            Self::AppxPublisherMismatch => "appx_publisher_mismatch",
            Self::UnsupportedRdpScope => "unsupported_rdp_scope",
            Self::ScriptDigestMismatch => "script_digest_mismatch",
            Self::CabDigestMismatch => "cab_digest_mismatch",
            Self::PackageDigestMismatch => "package_digest_mismatch",
            Self::ExtendedDigestMismatch => "extended_digest_mismatch",
            Self::UnsupportedFormat => "unsupported_format",
            Self::FileNotInCatalog => "file_not_in_catalog",
            Self::Unsigned => "unsigned",
            Self::InvalidCertificateTable => "invalid_certificate_table",
            Self::DuplicateCertificateEntry => "duplicate_certificate_entry",
            Self::MalformedCms => "malformed_cms",
            Self::ResourceLimitExceeded => "resource_limit_exceeded",
            Self::UnsupportedAlgorithm => "unsupported_algorithm",
            Self::WeakAlgorithm => "weak_algorithm",
            Self::ImageDigestMismatch => "image_digest_mismatch",
            Self::PageHashMismatch => "page_hash_mismatch",
            Self::InvalidSignature => "invalid_signature",
            Self::AmbiguousSignerCertificate => "ambiguous_signer_certificate",
            Self::ContentDigestMismatch => "content_digest_mismatch",
            Self::InvalidTimestamp => "invalid_timestamp",
            Self::TimestampImprintMismatch => "timestamp_imprint_mismatch",
            Self::TimestampInFuture => "timestamp_in_future",
            Self::CertificateExpired => "certificate_expired",
            Self::CertificateNotYetValid => "certificate_not_yet_valid",
            Self::UntrustedRoot => "untrusted_root",
            Self::InvalidEku => "invalid_eku",
            Self::InvalidKeyUsage => "invalid_key_usage",
            Self::CertificateRevoked => "certificate_revoked",
            Self::CrlExpired => "crl_expired",
            Self::CrlNotYetValid => "crl_not_yet_valid",
            Self::InvalidCrlSignature => "invalid_crl_signature",
            Self::RevocationUnknown => "revocation_unknown",
            Self::CrlFetchFailed => "crl_fetch_failed",
            Self::CrlFetchDenied => "crl_fetch_denied",
            Self::CrlFetchAborted => "crl_fetch_aborted",
            Self::InvalidCrl => "invalid_crl",
            Self::InvalidCertificate => "invalid_certificate",
            Self::CertificateChainInvalid => "certificate_chain_invalid",
            Self::ReadFailed => "read_failed",
            Self::Configuration => "configuration",
            Self::InternalError => "internal_error",
        }
    }
}
impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Stage {
    Input,
    Pe,
    CertificateTable,
    Cms,
    Catalog,
    ImageDigest,
    Msi,
    Cab,
    Navx,
    Powershell,
    Wsh,
    Rdp,
    Appx,
    BlockMap,
    ScriptDigest,
    PackageDigest,
    PageHashes,
    Timestamp,
    Certificate,
    CertificateChain,
    Revocation,
    Configuration,
}
impl Stage {
    /// The name the JSON result writes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Input => "input",
            Self::Pe => "pe",
            Self::CertificateTable => "certificate_table",
            Self::Cms => "cms",
            Self::Catalog => "catalog",
            Self::ImageDigest => "image_digest",
            Self::Msi => "msi",
            Self::Cab => "cab",
            Self::Navx => "navx",
            Self::Powershell => "powershell",
            Self::Wsh => "wsh",
            Self::Rdp => "rdp",
            Self::Appx => "appx",
            Self::BlockMap => "block_map",
            Self::ScriptDigest => "script_digest",
            Self::PackageDigest => "package_digest",
            Self::PageHashes => "page_hashes",
            Self::Timestamp => "timestamp",
            Self::Certificate => "certificate",
            Self::CertificateChain => "certificate_chain",
            Self::Revocation => "revocation",
            Self::Configuration => "configuration",
        }
    }
}
impl fmt::Display for Stage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// RFC 9457 members shared by error objects and failed command documents.
/// CLI output has no HTTP status or occurrence URI, so those optional members
/// are omitted. The type URI is the primary machine-readable identifier.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ProblemDetails {
    #[serde(rename = "type")]
    pub type_uri: String,
    pub title: String,
    pub detail: String,
}
impl ProblemDetails {
    pub fn new(code: ErrorCode, detail: impl Into<String>) -> Self {
        // A code whose name is not a string (none is) is reported as an
        // internal error throughout: anchor and title agree.
        let (anchor, code) = match problem_anchor(Value::from(code)) {
            Some(anchor) => (anchor, code),
            None => ("internal_error".into(), ErrorCode::InternalError),
        };
        Self {
            type_uri: format!(
                "https://github.com/goatwu1993/rssig/blob/main/docs/problems.md#{anchor}"
            ),
            title: code.title().into(),
            detail: detail.into(),
        }
    }
}
/// The problems.md anchor of a code's serialized name: its snake-case name,
/// or `None` were it ever another value, which `ProblemDetails::new` then
/// reports as `internal_error` rather than writing a fragment that is not an
/// anchor, or panicking.
fn problem_anchor(name: Value) -> Option<String> {
    match name {
        Value::String(name) => Some(name),
        _ => None,
    }
}
impl ErrorCode {
    pub fn title(self) -> &'static str {
        match self {
            Self::UnsupportedFormat => "Unsupported input format",
            Self::FileNotInCatalog => "File not listed in the catalog",
            Self::InvalidAppx => "Invalid MSIX/AppX package",
            Self::UnsupportedAppx => "Unsupported MSIX/AppX package",
            Self::AppxDigestMismatch => "MSIX/AppX package digest mismatch",
            Self::BlockHashMismatch => "Block-map hash mismatch",
            Self::AppxPublisherMismatch => "Package publisher mismatch",
            Self::InvalidRdp => "Invalid RDP file",
            Self::UnsupportedRdpScope => "Unsupported RDP signature scope",
            Self::InvalidWsh => "Invalid Windows Script Host file",
            Self::InvalidPowershell => "Invalid PowerShell script",
            Self::ScriptDigestMismatch => "Script digest mismatch",
            Self::InvalidNavx => "Invalid NAVX container",
            Self::NavxDigestMismatch => "NAVX digest mismatch",
            Self::InvalidCab => "Invalid CAB container",
            Self::CabDigestMismatch => "CAB digest mismatch",
            Self::InvalidMsi => "Invalid MSI container",
            Self::PackageDigestMismatch => "MSI package digest mismatch",
            Self::ExtendedDigestMismatch => "MSI extended digest mismatch",
            Self::InvalidPe => "Invalid PE image",
            Self::Unsigned => "Missing embedded signature",
            Self::InvalidCertificateTable => "Invalid certificate table",
            Self::DuplicateCertificateEntry => "Duplicate certificate table entry",
            Self::ResourceLimitExceeded => "Verification resource limit exceeded",
            Self::MalformedCms => "Malformed CMS data",
            Self::UnsupportedAlgorithm => "Unsupported algorithm",
            Self::WeakAlgorithm => "Weak algorithm disallowed",
            Self::ImageDigestMismatch => "PE image digest mismatch",
            Self::PageHashMismatch => "Page hash mismatch",
            Self::AmbiguousSignerCertificate => "Ambiguous signer certificate",
            Self::InvalidSignature => "Invalid signature",
            Self::ContentDigestMismatch => "Content digest mismatch",
            Self::InvalidTimestamp => "Invalid timestamp",
            Self::TimestampImprintMismatch => "Timestamp imprint mismatch",
            Self::TimestampInFuture => "Timestamp is in the future",
            Self::CertificateExpired => "Certificate expired",
            Self::CertificateNotYetValid => "Certificate not yet valid",
            Self::UntrustedRoot => "Untrusted root certificate",
            Self::InvalidEku => "Invalid extended key usage",
            Self::InvalidKeyUsage => "Invalid key usage",
            Self::CertificateRevoked => "Certificate revoked",
            Self::CrlExpired => "CRL expired",
            Self::CrlNotYetValid => "CRL not yet valid",
            Self::InvalidCrlSignature => "Invalid CRL signature",
            Self::CrlFetchFailed => "CRL retrieval failed",
            Self::CrlFetchDenied => "CRL retrieval denied",
            Self::CrlFetchAborted => "CRL retrieval aborted",
            Self::RevocationUnknown => "Revocation status unknown",
            Self::InvalidCrl => "Invalid CRL",
            Self::InvalidCertificate => "Invalid certificate",
            Self::CertificateChainInvalid => "Invalid certificate chain",
            Self::ReadFailed => "Input read failed",
            Self::Configuration => "Invalid configuration",
            Self::InternalError => "Internal error",
        }
    }
}

/// Which of a file's signatures must verify (POLICY-001).
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SignaturePolicy {
    /// Every signature, primary and nested, must verify. The default.
    #[default]
    All,
    /// A primary signature with its nested signatures verifies when at least
    /// one of them verifies completely. Fatal errors still fail the file. A
    /// bundle member binds to the bundle through any signing certificate
    /// verified on both sides, where `All` compares the one primary of each
    /// side (POLICY-002).
    Any,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct VerificationError {
    #[serde(flatten)]
    pub problem: Box<ProblemDetails>,
    pub code: ErrorCode,
    pub stage: Stage,
    pub message: String,
    /// Written here alone, so that what names a certificate and what holds it
    /// stay one ([`Self::about`], [`Self::affecting`], [`Self::ask_about`]).
    details: BTreeMap<String, Value>,
    pub causes: Vec<String>,
    /// Every signature checked before verification stopped, when this
    /// error is a signature's failure, a bundle's own when a package does
    /// not bind to it, or a catalog's when it does not list the file
    /// (POLICY-004), on its way to the
    /// [`crate::Rejection`] that gives them: never written, and absent from
    /// an error a caller holds.
    #[serde(skip)]
    pub(crate) signatures: Option<Vec<crate::result::Signature>>,
    /// What the engine reads of this error, never written and absent from
    /// one read back from JSON.
    #[serde(skip)]
    pub(crate) carried: Option<Arc<Carried>>,
}

/// The most octets of DER of a subject that is written in full where an error
/// names a certificate (PATH-042).
const NAMED_SUBJECT: u32 = 1024;

/// A certificate as an error names it in `details` (PATH-042) and as an
/// answer names a signer and each certificate of a `path` (CLI-T021): which
/// one it is, and nothing else of it. [`VerificationError::certificate`] and
/// the accessors beside it give the object of one an error names, and the
/// library's result that of one an answer names ([`crate::CertificatePath::certificates`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct NamedCertificate {
    /// SHA-256 of the bytes the certificate was decoded from, in lowercase hex
    /// (PATH-031).
    pub sha256: String,
    /// The subject, as `CertificateReport::subject.display` writes it; left
    /// out when its DER is over 1,024 octets, never cut. A name read back
    /// from JSON holds its own text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<Arc<str>>,
    /// How many octets of DER the subject's Name has, when `subject` is left
    /// out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_length: Option<u64>,
}
impl NamedCertificate {
    pub(crate) fn of(certificate: &DecodedCertificate) -> Self {
        Self::by(certificate, certificate.scope().sha256(certificate))
    }
    fn by(certificate: &DecodedCertificate, sha256: &str) -> Self {
        Self::named(certificate, sha256, || certificate.subject())
    }
    /// The name of `certificate`, whose octets `sha256` is of and whose
    /// subject `subject` writes when it is within the cut.
    pub(crate) fn named(
        certificate: &crate::x509_model::Certificate,
        sha256: &str,
        subject: impl FnOnce() -> Arc<str>,
    ) -> Self {
        use ::der::Encode;
        // A decoded Name encodes; one that did not would be left out.
        let length = certificate.tbs_certificate.subject.encoded_len();
        let length = length.map_or(u32::MAX, u32::from);
        let short = length <= NAMED_SUBJECT;
        Self {
            sha256: sha256.into(),
            subject: short.then(subject),
            subject_length: (!short).then_some(length.into()),
        }
    }
}

/// What an error carries for the engine's own use beside `details`, which no
/// code of the engine reads (LIMIT-T055,
/// `product_code_reads_nothing_out_of_details`). Shared by the error's clones.
#[derive(Clone, Default)]
pub(crate) struct Carried {
    /// The certificates a CRL source could be asked about.
    asked: ByGap<Vec<AskedCertificate>>,
    /// The certificate `details.certificate` names. It shares its octets with
    /// the lists' entry of it.
    certificate: Option<AskedCertificate>,
    /// The certificate `details.affected_certificate` names, likewise.
    affected: Option<AskedCertificate>,
    /// Whether the signer has the lifetime-signing EKU.
    lifetime_signing: bool,
    /// Whether the check before the first CRL request, without revocation,
    /// failed with it (CRL-011).
    before_requests: bool,
    /// Whether it says that a package does not bind to its bundle, so that the
    /// signatures beside it are the bundle's and it is none of theirs
    /// (POLICY-004).
    of_binding: bool,
}

/// Each list as its count: the octets are the certificates'.
impl fmt::Debug for Carried {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Carried")
            .field("asked", &self.asked.each_ref().map(Vec::len))
            .field("certificate", &self.certificate.is_some())
            .field("affected", &self.affected.is_some())
            .field("lifetime_signing", &self.lifetime_signing)
            .field("before_requests", &self.before_requests)
            .field("of_binding", &self.of_binding)
            .finish()
    }
}

impl VerificationError {
    pub fn new(code: ErrorCode, stage: Stage, message: impl Into<String>) -> Self {
        let message = message.into();
        Self {
            problem: Box::new(ProblemDetails::new(code, &message)),
            code,
            stage,
            message,
            details: BTreeMap::new(),
            causes: Vec::new(),
            signatures: None,
            carried: None,
        }
    }
    /// Name the certificates of each gap, for a caller by their names in
    /// `details` (PATH-042) and for the engine by what [`Self::asked`] gives, from the
    /// same certificates: the one place that writes either. A gap without any
    /// leaves what the error names already, but an unknown status always says
    /// which certificates have no CRL, none included.
    pub(crate) fn ask_about(&mut self, gaps: ByGap<Vec<DecodedCertificate>>) {
        for (index, (gap, certificates)) in Gap::ALL.into_iter().zip(gaps).enumerate() {
            let told = gap == Gap::WithoutCrl && self.code == ErrorCode::RevocationUnknown;
            if certificates.is_empty() && !told {
                continue;
            }
            let named: Vec<_> = certificates.iter().map(NamedCertificate::of).collect();
            crate::detail::record(&mut self.details, gap.key().into(), named.into());
            if let Some(list) = self.carry().asked.get_mut(index) {
                *list = certificates.iter().map(AskedCertificate::of).collect();
            }
        }
    }
    /// Name `certificate`, the one the failure is about, in
    /// `details.certificate` (PATH-042) and for [`Self::certificate`]: the
    /// one place that writes either.
    pub(crate) fn about(mut self, certificate: &DecodedCertificate) -> Self {
        self.carry().certificate = Some(AskedCertificate::of(certificate));
        self.detail("certificate", NamedCertificate::of(certificate))
    }
    /// Name `certificate`, one of the path that a revocation failure is of, in
    /// `details.affected_certificate` and for [`Self::affected_certificate`]:
    /// the one place that writes either. `details.certificate` is the signer
    /// whose path it is.
    pub(crate) fn affecting(mut self, certificate: &DecodedCertificate) -> Self {
        self.carry().affected = Some(AskedCertificate::of(certificate));
        self.detail("affected_certificate", NamedCertificate::of(certificate))
    }
    /// Say why the most specific CRL that could not be used could not, in
    /// `details.unusable_crl`, and hold the certificate that error affects.
    pub(crate) fn with_unusable_crl(mut self, unusable: Option<Self>) -> Self {
        let Some(unusable) = unusable else {
            return self;
        };
        let held = unusable.carried.as_ref();
        self.carry().affected = held.and_then(|carried| carried.affected.clone());
        self.detail("unusable_crl", unusable)
    }
    /// What the error says beside its message, by name: the JSON's `details`.
    pub fn details(&self) -> &BTreeMap<String, Value> {
        &self.details
    }
    /// The certificate `details.certificate` names, decoded from the bytes the
    /// file holds when this is called (PATH-031): untrusted, and no more than
    /// evidence of what was rejected.
    ///
    /// Like the others below it is of this error, not of another signature's,
    /// and gives nothing for an error read back from JSON, which holds no
    /// certificate.
    pub fn certificate(&self) -> Option<crate::x509::Certificate> {
        self.carried.as_ref()?.certificate.as_ref()?.object()
    }
    /// The certificate `details.affected_certificate` names, or that of its
    /// `unusable_crl`: the one of the signer's path, itself included, that is
    /// revoked or whose CRL failed.
    pub fn affected_certificate(&self) -> Option<crate::x509::Certificate> {
        self.carried.as_ref()?.affected.as_ref()?.object()
    }
    /// The certificates `details.certificates_without_crl` names, in its order.
    pub fn certificates_without_crl(&self) -> Vec<crate::x509::Certificate> {
        self.listed(Gap::WithoutCrl)
    }
    /// The certificates `details.certificates_with_expired_crl` names, in its
    /// order.
    pub fn certificates_with_expired_crl(&self) -> Vec<crate::x509::Certificate> {
        self.listed(Gap::Expired)
    }
    /// The certificates `details.certificates_with_replaceable_crl` names, in
    /// its order.
    pub fn certificates_with_replaceable_crl(&self) -> Vec<crate::x509::Certificate> {
        self.listed(Gap::Replaceable)
    }
    fn listed(&self, wanted: Gap) -> Vec<crate::x509::Certificate> {
        self.asked()
            .filter(|(gap, _)| *gap == wanted)
            .flat_map(|(_, certificates)| certificates)
            .filter_map(AskedCertificate::object)
            .collect()
    }
    /// Each certificate this error names and holds, the one it is about
    /// first, then the affected one, then those of each of its lists in turn, a
    /// list's in its own order. One that two of them name comes twice.
    pub(crate) fn held_certificates(&self) -> impl Iterator<Item = &AskedCertificate> {
        self.carried.iter().flat_map(|carried| {
            let listed = carried.asked.iter().flatten();
            carried
                .certificate
                .iter()
                .chain(&carried.affected)
                .chain(listed)
        })
    }
    /// Say that the signer has the lifetime-signing EKU (TIME-013), in
    /// `details` and for [`Self::is_of_a_lifetime_signer`]: the one place that
    /// writes either.
    pub(crate) fn of_a_lifetime_signer(mut self) -> Self {
        self.carry().lifetime_signing = true;
        self.detail("lifetime_signing", true)
    }
    /// This error with all that `other` says and holds beside its code and
    /// message: its details, its certificates and its signatures.
    #[cfg(feature = "retrieval")]
    pub(crate) fn with_evidence_of(mut self, other: Self) -> Self {
        self.details.extend(other.details);
        self.carried = other.carried;
        self.signatures = other.signatures;
        self
    }
    /// Say that the check before the first CRL request failed with this error.
    #[cfg(feature = "retrieval")]
    pub(crate) fn before_requests(mut self) -> Self {
        self.carry().before_requests = true;
        self
    }
    /// Whether the check before the first CRL request, which checks no
    /// revocation, failed with this error (CRL-011).
    pub(crate) fn is_before_requests(&self) -> bool {
        self.carried
            .as_ref()
            .is_some_and(|carried| carried.before_requests)
    }
    /// Say that a package does not bind to its bundle, whose checked
    /// `signatures` these are (POLICY-004).
    #[cfg(feature = "appx")]
    pub(crate) fn of_binding(mut self, signatures: Vec<crate::result::Signature>) -> Self {
        self.carry().of_binding = true;
        self.signatures = Some(signatures);
        self
    }
    /// The failures of the signatures listed beside this error, where it is
    /// one of theirs or a catalog's that does not list the file: what CRL
    /// retrieval reads of the list. None where a package does not bind to its
    /// bundle: no other signature of the bundle could change that.
    #[cfg(feature = "retrieval")]
    pub(crate) fn signature_failures(&self) -> impl Iterator<Item = &Self> {
        let binding = self.carried.as_ref().is_some_and(|c| c.of_binding);
        let listed = self.signatures.iter().flatten().filter(move |_| !binding);
        listed.filter_map(|signature| signature.result().err())
    }
    fn carry(&mut self) -> &mut Carried {
        Arc::make_mut(self.carried.get_or_insert_default())
    }
    /// The certificates this error asks a CRL source about, by gap, in the
    /// order it is asked.
    pub(crate) fn asked(&self) -> impl Iterator<Item = (Gap, &[AskedCertificate])> {
        self.carried.iter().flat_map(|carried| {
            let lists = carried.asked.iter().map(Vec::as_slice);
            Gap::ALL.into_iter().zip(lists)
        })
    }
    /// Whether this error names a certificate to ask about.
    pub(crate) fn asks(&self) -> bool {
        self.asked()
            .any(|(_, certificates)| !certificates.is_empty())
    }
    /// Whether this error is of a signer with the lifetime-signing EKU.
    pub(crate) fn is_of_a_lifetime_signer(&self) -> bool {
        self.carried
            .as_ref()
            .is_some_and(|carried| carried.lifetime_signing)
    }
    /// Record `value` under `key` in `details`, replacing any value there,
    /// unless it is `null`. JSON `null` is never recorded (LIB-T031): a
    /// `Value` that is `null` leaves `details` unchanged (a value already
    /// under `key` stays), and an object member or array element of the value
    /// that is `null` is dropped, at any depth. An array's later elements move
    /// up, and a container left empty stays (`[null]` is `[]`).
    ///
    /// The value is a [`Value`] or converts to one infallibly and, apart from
    /// the `null`s of a `Value` the caller built, never to `null` ([`DetailValue`](crate::detail::DetailValue)): a string
    /// (`&str`, `String`, `Cow<str>`), a bool, an integer of 64 bits or fewer
    /// taken by value (not a float: NaN and infinity convert to `null`), a
    /// `Vec` or slice of these, a [`serde_json::Map`], a [`serde_json::Number`], or one of rssig's domain
    /// types [`ErrorCode`], [`Stage`], [`NamedCertificate`],
    /// [`DigestReport`], [`CrlRetrievalReport`] and
    /// [`VerificationError`], owned or borrowed. A caller with any other
    /// `Serialize` type converts it first, where a failure is its to handle
    /// (LIB-T023); a value that may be absent goes through
    /// [`detail_if_some`](Self::detail_if_some), which leaves the member out
    /// (LIB-T028), and an `Option` is refused here:
    ///
    /// ```compile_fail,E0277
    /// use rssig_engine::domain::{ErrorCode, Stage, VerificationError};
    /// #[derive(serde::Serialize)]
    /// struct Other;
    /// VerificationError::new(ErrorCode::InternalError, Stage::Input, "x").detail("other", Other);
    /// ```
    ///
    /// ```compile_fail,E0277
    /// use rssig_engine::domain::{ErrorCode, Stage, VerificationError};
    /// VerificationError::new(ErrorCode::InternalError, Stage::Input, "x")
    ///     .detail("absent", None::<&str>);
    /// ```
    pub fn detail(mut self, key: &str, value: impl crate::detail::DetailValue) -> Self {
        crate::detail::record(&mut self.details, key.into(), value.into());
        self
    }
    /// Record `value` under `key` when it is present and leave `details`
    /// unchanged when it is `None`, so an absent value is never written as
    /// JSON `null` (LIB-T028).
    pub fn detail_if_some(self, key: &str, value: Option<impl crate::detail::DetailValue>) -> Self {
        match value {
            Some(value) => self.detail(key, value),
            None => self,
        }
    }
    /// Reword the error: `message` and `problem.detail` both become
    /// `message`, and so does a last cause with the old message's text. A
    /// conversion records the message there when the error has no causes of
    /// its own; a kept cause with that same text says what the message said,
    /// so it follows the message too (CRL-T060).
    #[cfg(feature = "retrieval")]
    pub(crate) fn with_message(mut self, message: impl Into<String>) -> Self {
        let message = message.into();
        if let Some(cause) = self.causes.last_mut().filter(|c| **c == self.message) {
            cause.clone_from(&message);
        }
        self.problem.detail.clone_from(&message);
        self.message = message;
        self
    }
    /// Convert an internal error, keeping the code of its typed chain entry
    /// and the messages of the contexts above it as causes.
    ///
    /// The outermost typed layer of the chain is the result: a
    /// `VerificationError` as it is, a certificate's limit as
    /// `resource_limit_exceeded` at `cms` (PATH-041), a `parse::Error` with the
    /// code and stage of its kind (CLI-006). A typed layer is a
    /// chain entry, the error itself or another error's `source()`. A parser
    /// error's kind is only the default for its own chain: a typed layer in it
    /// decides instead. A parser layer is found by `parse::Error::nested`,
    /// which `parse::Error::new` takes the nested kind from, so when a parser
    /// error decides, `kind()` names its code (CLI-T010). `code` and
    /// `stage` are used only when the chain has no typed layer. A typed value
    /// attached as an anyhow context or message is not a chain entry, so it
    /// is not seen here; every one the engine and the CLI attach is text,
    /// which the repository check
    /// `no_code_attaches_a_typed_error_as_an_anyhow_context` keeps true.
    pub(crate) fn from_internal(error: anyhow::Error, code: ErrorCode, stage: Stage) -> Self {
        Self::from_chain(&error, code, stage, Vec::new(), |result| result)
    }

    /// `causes` holds the messages of the entries above `error`. They come
    /// first, then the typed layer's causes: an earlier conversion's, or its
    /// message when none did (a `VerificationError` has no source, so it ends
    /// the chain), or a parser error's own. The summary of the parser error
    /// that decides is not a cause, as when it is converted directly.
    /// `detail` adds the `details` of a parser error's own kind, and runs only
    /// when that kind decides.
    fn from_chain(
        error: &anyhow::Error,
        code: ErrorCode,
        stage: Stage,
        mut causes: Vec<String>,
        detail: impl FnOnce(Self) -> Self,
    ) -> Self {
        // Apart from `causes`: `error` is not the source of the entry above it,
        // the parser error is, so nothing of that entry is cut for it.
        let mut own = Vec::new();
        let mut result = if let Some(typed) = Self::typed_chain(error, &mut own) {
            typed
        } else {
            // No typed layer: `typed_chain` left every entry's message in `own`.
            let mut result = Self::new(code, stage, own.join(": "));
            result.causes = own;
            detail(result)
        };
        causes.append(&mut result.causes);
        result.causes = causes;
        result
    }

    /// The typed layer of `error`, as `from_internal` reports it, or `None`
    /// when the chain has none. This is the one lookup: `from_internal` and
    /// the RDP usage search (`engine/src/rdp.rs`) read a failure's code from it, so a
    /// failure is judged under CRL-027 by the code `from_internal` then
    /// reports (CRL-T061). A parser error that is an entry decides, by its own
    /// kind or by a typed layer in its chain, so it is a layer too, and the
    /// result carries its code and stage, never the caller's.
    pub(crate) fn typed_layer(error: &anyhow::Error) -> Option<Self> {
        Self::typed_chain(error, &mut Vec::new())
    }

    /// `causes` collects the message of each entry above the typed layer. With
    /// a layer it is moved into the result's causes and left empty; with none
    /// (`None`) it holds every entry's message.
    fn typed_chain(error: &anyhow::Error, causes: &mut Vec<String>) -> Option<Self> {
        // The parser error `parse::Error::new` takes a kind from (CLI-T010).
        let parser = crate::parse::Error::nested(error);
        let above = parser.map_or(usize::MAX, |(above, _)| above);
        for cause in error.chain().take(above) {
            if let Some(typed) = cause.downcast_ref::<Self>() {
                let mut typed = typed.clone();
                if typed.causes.is_empty() {
                    Self::push_cause(causes, typed.message.clone());
                } else {
                    // Its causes need not give its message, which is then cut
                    // from nothing above it.
                    let recorded = typed.causes.join(": ");
                    if Self::without_source(&recorded, &typed.message).is_some() {
                        Self::cut_source(causes, &typed.message);
                    }
                    causes.append(&mut typed.causes);
                }
                typed.causes = core::mem::take(causes);
                return Some(typed);
            }
            // Over a limit, not malformed, whoever asked for the certificate:
            // a code no policy sets aside (PATH-041).
            if let Some(CertificateError::Limit(limit)) = cause.downcast_ref() {
                Self::push_cause(causes, limit.to_string());
                let (resource, most, used, requested) = limit.refusal();
                let mut typed = Self::new(
                    ErrorCode::ResourceLimitExceeded,
                    Stage::Cms,
                    limit.to_string(),
                )
                .detail("resource", resource)
                .detail("limit", most)
                .detail("used", used)
                .detail("requested", requested);
                typed.causes = core::mem::take(causes);
                return Some(typed);
            }
            Self::push_cause(causes, cause.to_string());
        }
        // Its source is its own chain, which converting it walks.
        parser.map(|(_, parser)| Self::from_parser(parser, core::mem::take(causes)))
    }

    /// Add the next entry's text below `causes`. An error may display its
    /// source, as `signature::Error` does with its `std` feature, so the entry
    /// above gives up that text (CLI-T006).
    fn push_cause(causes: &mut Vec<String>, text: String) {
        Self::cut_source(causes, &text);
        causes.push(text);
    }

    /// Cut `source` from the end of the last cause, or leave that cause out
    /// when it says nothing else.
    fn cut_source(causes: &mut Vec<String>, source: &str) {
        let Some(last) = causes.last_mut() else {
            return;
        };
        match Self::without_source(last, source).map(str::len) {
            Some(0) => {
                causes.pop();
            }
            Some(kept) => last.truncate(kept),
            None => {}
        }
    }

    /// `text` without `source` at its end, or `None` when it does not end with
    /// it as an error that displays its source writes it, after `: ` or alone.
    fn without_source<'a>(text: &'a str, source: &str) -> Option<&'a str> {
        let above = text.strip_suffix(source)?;
        if above.is_empty() {
            Some(above)
        } else {
            above.strip_suffix(": ")
        }
    }

    fn from_parser(error: &crate::parse::Error, causes: Vec<String>) -> Self {
        use crate::parse::ErrorKind;
        let (code, stage) = match error.kind() {
            ErrorKind::InvalidMsi => (ErrorCode::InvalidMsi, Stage::Msi),
            ErrorKind::UnsignedMsi => (ErrorCode::Unsigned, Stage::Msi),
            ErrorKind::InvalidAppx => (ErrorCode::InvalidAppx, Stage::Appx),
            ErrorKind::UnsupportedAppx => (ErrorCode::UnsupportedAppx, Stage::Appx),
            ErrorKind::UnsignedAppx => (ErrorCode::Unsigned, Stage::Appx),
            ErrorKind::InvalidPowershell => (ErrorCode::InvalidPowershell, Stage::Powershell),
            ErrorKind::UnsignedPowershell => (ErrorCode::Unsigned, Stage::Powershell),
            ErrorKind::InvalidWsh | ErrorKind::UnsupportedWsfXml => {
                (ErrorCode::InvalidWsh, Stage::Wsh)
            }
            ErrorKind::UnsignedWsh => (ErrorCode::Unsigned, Stage::Wsh),
            ErrorKind::InvalidRdp => (ErrorCode::InvalidRdp, Stage::Rdp),
            ErrorKind::UnsignedRdp => (ErrorCode::Unsigned, Stage::Rdp),
            ErrorKind::UnsupportedRdpScope => (ErrorCode::UnsupportedRdpScope, Stage::Rdp),
            ErrorKind::InvalidPe => (ErrorCode::InvalidPe, Stage::Pe),
            ErrorKind::Unsigned => (ErrorCode::Unsigned, Stage::Pe),
            ErrorKind::InvalidCab => (ErrorCode::InvalidCab, Stage::Cab),
            ErrorKind::UnsignedCab => (ErrorCode::Unsigned, Stage::Cab),
            ErrorKind::InvalidNavx => (ErrorCode::InvalidNavx, Stage::Navx),
            ErrorKind::UnsignedNavx => (ErrorCode::Unsigned, Stage::Navx),
            ErrorKind::InvalidCertificateTable => {
                (ErrorCode::InvalidCertificateTable, Stage::CertificateTable)
            }
            ErrorKind::DuplicateCertificateEntry => (
                ErrorCode::DuplicateCertificateEntry,
                Stage::CertificateTable,
            ),
            ErrorKind::MalformedCms => (ErrorCode::MalformedCms, Stage::Cms),
            ErrorKind::InspectionLimit => (ErrorCode::ResourceLimitExceeded, Stage::Cms),
        };
        Self::from_chain(&error.inner, code, stage, causes, |result| {
            match error.kind() {
                ErrorKind::UnsupportedRdpScope => {
                    result.detail_if_some("scope", error.rdp_scope_entry().map(crate::quoted::text))
                }
                // PE-008.
                ErrorKind::DuplicateCertificateEntry => {
                    result.detail_if_some("entry", error.duplicate_certificate_entry())
                }
                // LIMIT-008.
                ErrorKind::InspectionLimit => match error.inspection_stop() {
                    Some(stop) => result
                        .detail("resource", stop.resource)
                        .detail("limit", stop.limit)
                        .detail("used", stop.used)
                        .detail("requested", stop.requested),
                    None => result,
                },
                _ => result,
            }
        })
    }
}

impl fmt::Display for VerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}
impl core::error::Error for VerificationError {}

// Keep report construction at the verification boundary; the parser has no dependency
// on domain types or serialization. Preserve the existing CLI error contract.
impl From<crate::parse::Error> for VerificationError {
    fn from(error: crate::parse::Error) -> Self {
        Self::from_parser(&error, Vec::new())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct NameAttribute {
    pub oid: String,
    /// The short name (`CN`, `O`), left out for an attribute rssig has none for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<NameAttributeName>,
    /// The text, left out for a value rssig does not decode as text;
    /// `raw_value_hex` holds it either way, but in a `parse` result that was not
    /// asked for DER, which has it only without a `value` (INSPECT-008).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// The value's ASN.1 tag, named as `docs/compatibility.md`
    /// ("ASN.1 tags") defines: `utf8_string`, `printable_string`,
    /// `context_specific_0` and so on, never a library's `Debug` text.
    pub asn1_tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_value_hex: Option<String>,
}
/// The short name of a name attribute rssig knows (`NameAttribute::name`), as written in the JSON result (LIB-T016).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum NameAttributeName {
    /// commonName, 2.5.4.3.
    #[serde(rename = "CN")]
    Cn,
    /// organizationName, 2.5.4.10.
    #[serde(rename = "O")]
    O,
    /// organizationalUnitName, 2.5.4.11.
    #[serde(rename = "OU")]
    Ou,
    /// countryName, 2.5.4.6.
    #[serde(rename = "C")]
    C,
    /// localityName, 2.5.4.7.
    #[serde(rename = "L")]
    L,
    /// stateOrProvinceName, 2.5.4.8.
    #[serde(rename = "ST")]
    St,
    /// emailAddress, 1.2.840.113549.1.9.1.
    #[serde(rename = "emailAddress")]
    EmailAddress,
}
impl NameAttributeName {
    /// The name the JSON result writes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cn => "CN",
            Self::O => "O",
            Self::Ou => "OU",
            Self::C => "C",
            Self::L => "L",
            Self::St => "ST",
            Self::EmailAddress => "emailAddress",
        }
    }
}
impl fmt::Display for NameAttributeName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DistinguishedName {
    pub display: String,
    pub common_names: Vec<String>,
    pub organizations: Vec<String>,
    pub organizational_units: Vec<String>,
    pub countries: Vec<String>,
    /// Preserves RDN grouping, order, duplicate attributes, and unknown OIDs.
    pub rdns: Vec<Vec<NameAttribute>>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct OidReport {
    pub oid: String,
    /// Left out for an OID rssig has no name for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<OidName>,
}
/// The name rssig gives an OID in an [`OidReport`] (LIB-T016); an OID without one has no `name`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum OidName {
    /// id-kp-serverAuth, 1.3.6.1.5.5.7.3.1.
    #[serde(rename = "server_auth")]
    ServerAuth,
    /// id-kp-clientAuth, 1.3.6.1.5.5.7.3.2.
    #[serde(rename = "client_auth")]
    ClientAuth,
    /// id-kp-codeSigning, 1.3.6.1.5.5.7.3.3.
    #[serde(rename = "code_signing")]
    CodeSigning,
    /// id-kp-timeStamping, 1.3.6.1.5.5.7.3.8.
    #[serde(rename = "time_stamping")]
    TimeStamping,
    /// anyExtendedKeyUsage, 2.5.29.37.0.
    #[serde(rename = "any_extended_key_usage")]
    AnyExtendedKeyUsage,
    /// rsaEncryption, 1.2.840.113549.1.1.1.
    #[serde(rename = "rsa_encryption")]
    RsaEncryption,
    /// sha256WithRSAEncryption, 1.2.840.113549.1.1.11.
    #[serde(rename = "sha256_with_rsa")]
    Sha256WithRsa,
    /// sha384WithRSAEncryption, 1.2.840.113549.1.1.12.
    #[serde(rename = "sha384_with_rsa")]
    Sha384WithRsa,
    /// sha512WithRSAEncryption, 1.2.840.113549.1.1.13.
    #[serde(rename = "sha512_with_rsa")]
    Sha512WithRsa,
    /// id-ecPublicKey, 1.2.840.10045.2.1.
    #[serde(rename = "ec_public_key")]
    EcPublicKey,
    /// ecdsa-with-SHA256, 1.2.840.10045.4.3.2.
    #[serde(rename = "ecdsa_sha256")]
    EcdsaSha256,
    /// ecdsa-with-SHA384, 1.2.840.10045.4.3.3.
    #[serde(rename = "ecdsa_sha384")]
    EcdsaSha384,
}
impl OidName {
    /// The name the JSON result writes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ServerAuth => "server_auth",
            Self::ClientAuth => "client_auth",
            Self::CodeSigning => "code_signing",
            Self::TimeStamping => "time_stamping",
            Self::AnyExtendedKeyUsage => "any_extended_key_usage",
            Self::RsaEncryption => "rsa_encryption",
            Self::Sha256WithRsa => "sha256_with_rsa",
            Self::Sha384WithRsa => "sha384_with_rsa",
            Self::Sha512WithRsa => "sha512_with_rsa",
            Self::EcPublicKey => "ec_public_key",
            Self::EcdsaSha256 => "ecdsa_sha256",
            Self::EcdsaSha384 => "ecdsa_sha384",
        }
    }
}
impl fmt::Display for OidName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EkuReport {
    pub critical: bool,
    pub usages: Vec<OidReport>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct KeyUsageReport {
    pub critical: bool,
    pub usages: Vec<KeyUsageName>,
}
/// A keyUsage bit a certificate sets, as written in `key_usage.usages` (LIB-T016); RFC 5280 section 4.2.1.3 names the bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum KeyUsageName {
    #[serde(rename = "digital_signature")]
    DigitalSignature,
    /// Bit 1, `nonRepudiation` before RFC 5280's 2008 rename.
    #[serde(rename = "content_commitment")]
    ContentCommitment,
    #[serde(rename = "key_encipherment")]
    KeyEncipherment,
    #[serde(rename = "data_encipherment")]
    DataEncipherment,
    #[serde(rename = "key_agreement")]
    KeyAgreement,
    #[serde(rename = "key_cert_sign")]
    KeyCertSign,
    #[serde(rename = "crl_sign")]
    CrlSign,
    #[serde(rename = "encipher_only")]
    EncipherOnly,
    #[serde(rename = "decipher_only")]
    DecipherOnly,
}
impl KeyUsageName {
    /// The name the JSON result writes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DigitalSignature => "digital_signature",
            Self::ContentCommitment => "content_commitment",
            Self::KeyEncipherment => "key_encipherment",
            Self::DataEncipherment => "data_encipherment",
            Self::KeyAgreement => "key_agreement",
            Self::KeyCertSign => "key_cert_sign",
            Self::CrlSign => "crl_sign",
            Self::EncipherOnly => "encipher_only",
            Self::DecipherOnly => "decipher_only",
        }
    }
}
impl fmt::Display for KeyUsageName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct BasicConstraintsReport {
    pub critical: bool,
    pub ca: bool,
    /// Left out when the extension has no pathLenConstraint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_length: Option<u8>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ExtensionReport {
    pub oid: String,
    pub critical: bool,
    /// The value's DER; left out of a `parse` result that was not asked for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_der_hex: Option<String>,
}
/// An extension the certificate report decodes (basicConstraints, keyUsage or
/// extKeyUsage) and could not. The report's field for it is `None`, left out
/// of the JSON, and each instance stays in `extensions` as DER (PATH-015).
/// The report judges nothing: PATH-013 and PATH-014 fail a path certificate
/// that has one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct UndecodedExtension {
    pub oid: String,
    pub reason: UndecodedReason,
}
/// Why the report could not decode an extension. The names are those of
/// `details.reason` in a PATH-013 or PATH-014 failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum UndecodedReason {
    /// The value does not decode as the extension.
    MalformedExtension,
    /// The certificate carries the extension more than once, so no one
    /// instance is its value; none is decoded.
    RepeatedExtension,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CertificateReport {
    /// SHA-256 of the bytes the certificate was decoded from.
    pub sha256: String,
    /// The bytes the certificate was decoded from, as the input holds them
    /// (PATH-031), not the decoded certificate encoded again; left out of a
    /// `parse` result, whose choice has them as `der` when asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub der_hex: Option<String>,
    pub serial_number: String,
    pub version: u8,
    pub subject: DistinguishedName,
    pub issuer: DistinguishedName,
    /// notBefore, in seconds since the Unix epoch, negative before 1970
    /// (PATH-020).
    pub not_before: i64,
    /// notAfter, as `not_before`.
    pub not_after: i64,
    pub public_key_algorithm: OidReport,
    pub signature_algorithm: OidReport,
    /// extKeyUsage; left out when the certificate does not carry it or it
    /// could not be decoded (see `undecoded_extensions`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extended_key_usage: Option<EkuReport>,
    /// keyUsage; left out when the certificate does not carry it or it could
    /// not be decoded (see `undecoded_extensions`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_usage: Option<KeyUsageReport>,
    /// basicConstraints; left out when the certificate does not carry it or
    /// it could not be decoded (see `undecoded_extensions`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basic_constraints: Option<BasicConstraintsReport>,
    /// The extensions among the three above that are present and could not
    /// be decoded, basicConstraints first, then keyUsage, then extKeyUsage;
    /// left out when there is none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub undecoded_extensions: Vec<UndecodedExtension>,
    pub extensions: Vec<ExtensionReport>,
}
/// An extension of a CRL or of a CRL entry as a failure holds it (CRL-065): a
/// short value in full, as [`ExtensionReport`] has it, and a longer one by its
/// length and SHA-256, so that a failure does not grow with the CRL. An
/// entry's value is short up to 32 octets, its id up to 39.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FailureExtensionReport {
    /// The id; left out when it is not short.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oid: Option<String>,
    /// How many content octets the id has, when `oid` is left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oid_length: Option<u64>,
    /// SHA-256 of them, when `oid` is left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oid_sha256: Option<String>,
    pub critical: bool,
    /// The value; left out when it is not short.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_der_hex: Option<String>,
    /// How many octets the value has, when `value_der_hex` is left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_length: Option<u64>,
    /// SHA-256 of the value, when `value_der_hex` is left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_sha256: Option<String>,
}
/// One entry of a CRL: a `certificate_revoked` error's `details.crl_entries`
/// holds the first 16 that list the revoked certificate, and
/// `details.crl_entries_omitted` how many more there are (CRL-065).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RevokedCertificateReport {
    pub serial_number: String,
    /// The entry's revocationDate, in seconds since the Unix epoch, negative
    /// before 1970 (CRL-071).
    pub revocation_time: i64,
    /// The entry's first three extensions, in its order: as many as RFC 5280
    /// and RFC 3280 define for an entry of a CRL rssig reads (reasonCode,
    /// invalidityDate, holdInstructionCode).
    pub extensions: Vec<FailureExtensionReport>,
    /// How many more extensions the entry has; left out when there is none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions_omitted: Option<u64>,
}
/// A CRL as an error names it, in its `details.crl` or its `unusable_crl`'s
/// (CRL-065): which one it is, by its SHA-256 and issuer, and its dates. A
/// caller reads the rest from the CRL of that `sha256`: one it supplied, or one
/// its CRL source returned.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct NamedCrl {
    /// SHA-256 of the CRL's DER, in lowercase hex.
    pub sha256: String,
    /// The issuer, as `x509::Crl::issuer().display` writes it; left out when
    /// its DER is over 256 octets, never cut.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// How many octets of DER the issuer's Name has in the CRL, when `issuer`
    /// is left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_length: Option<u64>,
    /// SHA-256 of those octets, when `issuer` is left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_sha256: Option<String>,
    /// thisUpdate, in seconds since the Unix epoch, negative before 1970
    /// (CRL-071).
    pub this_update: i64,
    /// nextUpdate, likewise; left out for a CRL without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_update: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum RevocationStatus {
    Good,
    NotChecked,
}
impl RevocationStatus {
    /// The name the JSON result writes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Good => "good",
            Self::NotChecked => "not_checked",
        }
    }
}
impl fmt::Display for RevocationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
/// A reasonCode whose revocation counts only from its date: for a
/// timestamped signer, affiliationChanged, superseded and
/// cessationOfOperation (TIME-015); for a TSA's own certificate, unspecified
/// too (TIME-017).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DatedRevocationReason {
    /// unspecified (0): read by date for a TSA's own certificate only
    /// (TIME-017), as RFC 3161 section 4 item 1 keeps it.
    Unspecified,
    /// affiliationChanged (3).
    AffiliationChanged,
    /// superseded (4).
    Superseded,
    /// cessationOfOperation (5).
    CessationOfOperation,
}
impl DatedRevocationReason {
    /// The reason of a reasonCode value, if it is one of these.
    pub(crate) const fn of(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Unspecified),
            3 => Some(Self::AffiliationChanged),
            4 => Some(Self::Superseded),
            5 => Some(Self::CessationOfOperation),
            _ => None,
        }
    }
    /// Whether a listing for this reason dated after the time is
    /// discounted: unspecified only for a TSA's own certificate (TIME-017),
    /// every other reason of this type for a timestamped signer too
    /// (TIME-015).
    pub(crate) const fn discounted(self, tsa: bool) -> bool {
        tsa || !matches!(self, Self::Unspecified)
    }
    /// The name the JSON result writes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unspecified => "unspecified",
            Self::AffiliationChanged => "affiliation_changed",
            Self::Superseded => "superseded",
            Self::CessationOfOperation => "cessation_of_operation",
        }
    }
}
impl fmt::Display for DatedRevocationReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
/// How a revocation status was decided (LIB-T016).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum RevocationMethod {
    /// Against a certificate revocation list.
    #[serde(rename = "crl")]
    Crl,
}
impl RevocationMethod {
    /// The name the JSON result writes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Crl => "crl",
        }
    }
}
impl fmt::Display for RevocationMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
/// A certificate an answer holds whole because it was asked to
/// ([`crate::Include`], CLI-T021).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct IncludedCertificate {
    /// SHA-256 of the certificate's DER, the octets `pem` holds, in lowercase
    /// hex, as every report names it.
    pub sha256: String,
    /// The certificate as a PEM `CERTIFICATE` block: the base64 in lines of
    /// 64 characters, each line ended by a line feed.
    pub pem: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct UnverifiedCertificateChoice {
    /// The context-specific ASN.1 tag (160 through 163), including constructed bit.
    pub tag: u8,
    /// Complete original DER, hex encoded. Not authenticated or used for trust.
    pub der: String,
}
/// The form of a verified timestamp ([`crate::Timestamp::kind`], LIB-T016).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum TimestampKind {
    /// An RFC 3161 timestamp token.
    #[serde(rename = "rfc3161")]
    Rfc3161,
    /// A legacy PKCS#9 countersignature.
    #[serde(rename = "pkcs9_countersignature")]
    Pkcs9Countersignature,
}
impl TimestampKind {
    /// The name the JSON result writes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rfc3161 => "rfc3161",
            Self::Pkcs9Countersignature => "pkcs9_countersignature",
        }
    }
}
impl fmt::Display for TimestampKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
/// A digest algorithm, written as its lowercase OpenSSL name (LIB-T015).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum DigestAlgorithm {
    /// SHA-1, OID 1.3.14.3.2.26.
    #[serde(rename = "sha1")]
    Sha1,
    /// SHA-256, OID 2.16.840.1.101.3.4.2.1.
    #[serde(rename = "sha256")]
    Sha256,
    /// SHA-384, OID 2.16.840.1.101.3.4.2.2.
    #[serde(rename = "sha384")]
    Sha384,
    /// SHA-512, OID 2.16.840.1.101.3.4.2.3.
    #[serde(rename = "sha512")]
    Sha512,
}
impl DigestAlgorithm {
    /// The name the JSON result writes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
        }
    }
}
impl fmt::Display for DigestAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DigestReport {
    pub algorithm: DigestAlgorithm,
    pub expected: String,
    pub computed: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub enum RdpValueType {
    #[serde(rename = "s")]
    String,
    #[serde(rename = "i")]
    Integer,
    #[serde(rename = "b")]
    Binary,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RdpSetting {
    pub name: String,
    pub value_type: RdpValueType,
    pub value: String,
}
/// One name an RDP file's `signscope` lists (`RdpCoverage::signscope`,
/// LIB-T027). rssig rejects a name outside this list
/// (`unsupported_rdp_scope`), so a report holds these alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum RdpSignScope {
    #[serde(rename = "Full Address")]
    FullAddress,
    #[serde(rename = "Alternate Full Address")]
    AlternateFullAddress,
    #[serde(rename = "PCB")]
    Pcb,
    #[serde(rename = "Use Redirection Server Name")]
    UseRedirectionServerName,
    #[serde(rename = "Server Port")]
    ServerPort,
    #[serde(rename = "Negotiate Security Layer")]
    NegotiateSecurityLayer,
    #[serde(rename = "EnableCredSspSupport")]
    EnableCredSspSupport,
    #[serde(rename = "DisableConnectionSharing")]
    DisableConnectionSharing,
    #[serde(rename = "AutoReconnection Enabled")]
    AutoReconnectionEnabled,
    #[serde(rename = "GatewayHostname")]
    GatewayHostname,
    #[serde(rename = "GatewayUsageMethod")]
    GatewayUsageMethod,
    #[serde(rename = "GatewayProfileUsageMethod")]
    GatewayProfileUsageMethod,
    #[serde(rename = "GatewayCredentialsSource")]
    GatewayCredentialsSource,
    #[serde(rename = "Support URL")]
    SupportUrl,
    #[serde(rename = "PromptCredentialOnce")]
    PromptCredentialOnce,
    #[serde(rename = "Require pre-authentication")]
    RequirePreAuthentication,
    #[serde(rename = "Pre-authentication server address")]
    PreAuthenticationServerAddress,
    #[serde(rename = "Alternate Shell")]
    AlternateShell,
    #[serde(rename = "Shell Working Directory")]
    ShellWorkingDirectory,
    #[serde(rename = "RemoteApplicationProgram")]
    RemoteApplicationProgram,
    #[serde(rename = "RemoteApplicationExpandWorkingdir")]
    RemoteApplicationExpandWorkingdir,
    #[serde(rename = "RemoteApplicationMode")]
    RemoteApplicationMode,
    #[serde(rename = "RemoteApplicationGuid")]
    RemoteApplicationGuid,
    #[serde(rename = "RemoteApplicationName")]
    RemoteApplicationName,
    #[serde(rename = "RemoteApplicationIcon")]
    RemoteApplicationIcon,
    #[serde(rename = "RemoteApplicationFile")]
    RemoteApplicationFile,
    #[serde(rename = "RemoteApplicationFileExtensions")]
    RemoteApplicationFileExtensions,
    #[serde(rename = "RemoteApplicationCmdLine")]
    RemoteApplicationCmdLine,
    #[serde(rename = "RemoteApplicationExpandCmdLine")]
    RemoteApplicationExpandCmdLine,
    #[serde(rename = "Prompt For Credentials")]
    PromptForCredentials,
    #[serde(rename = "Authentication Level")]
    AuthenticationLevel,
    #[serde(rename = "AudioMode")]
    AudioMode,
    #[serde(rename = "RedirectDrives")]
    RedirectDrives,
    #[serde(rename = "RedirectPrinters")]
    RedirectPrinters,
    #[serde(rename = "RedirectCOMPorts")]
    RedirectComPorts,
    #[serde(rename = "RedirectSmartCards")]
    RedirectSmartCards,
    #[serde(rename = "RedirectPOSDevices")]
    RedirectPosDevices,
    #[serde(rename = "RedirectClipboard")]
    RedirectClipboard,
    #[serde(rename = "DevicesToRedirect")]
    DevicesToRedirect,
    #[serde(rename = "DrivesToRedirect")]
    DrivesToRedirect,
    #[serde(rename = "LoadBalanceInfo")]
    LoadBalanceInfo,
    #[serde(rename = "RedirectDirectX")]
    RedirectDirectX,
    #[serde(rename = "RDGIsKDCProxy")]
    RdgIsKdcProxy,
    #[serde(rename = "KDCProxyName")]
    KdcProxyName,
    #[serde(rename = "EventLogUploadAddress")]
    EventLogUploadAddress,
    #[serde(rename = "EnableRdsAadAuth")]
    EnableRdsAadAuth,
    #[serde(rename = "RedirectWebAuthn")]
    RedirectWebAuthn,
    #[serde(rename = "RedirectTextProcessing")]
    RedirectTextProcessing,
    #[serde(rename = "allowed security protocols")]
    AllowedSecurityProtocols,
    #[serde(rename = "RemoteDesktopName")]
    RemoteDesktopName,
    #[serde(rename = "ArmPath")]
    ArmPath,
    #[serde(rename = "Geo")]
    Geo,
    #[serde(rename = "AADTenantId")]
    AadTenantId,
    #[serde(rename = "GatewayBrokeringtype")]
    GatewayBrokeringType,
    #[serde(rename = "DiagnosticServiceUrl")]
    DiagnosticServiceUrl,
    #[serde(rename = "ResourceProvider")]
    ResourceProvider,
    #[serde(rename = "Wvd Endpoint Pool")]
    WvdEndpointPool,
    #[serde(rename = "Workspace Id")]
    WorkspaceId,
}
impl RdpSignScope {
    /// The name the JSON result writes, as `signscope` spells it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FullAddress => "Full Address",
            Self::AlternateFullAddress => "Alternate Full Address",
            Self::Pcb => "PCB",
            Self::UseRedirectionServerName => "Use Redirection Server Name",
            Self::ServerPort => "Server Port",
            Self::NegotiateSecurityLayer => "Negotiate Security Layer",
            Self::EnableCredSspSupport => "EnableCredSspSupport",
            Self::DisableConnectionSharing => "DisableConnectionSharing",
            Self::AutoReconnectionEnabled => "AutoReconnection Enabled",
            Self::GatewayHostname => "GatewayHostname",
            Self::GatewayUsageMethod => "GatewayUsageMethod",
            Self::GatewayProfileUsageMethod => "GatewayProfileUsageMethod",
            Self::GatewayCredentialsSource => "GatewayCredentialsSource",
            Self::SupportUrl => "Support URL",
            Self::PromptCredentialOnce => "PromptCredentialOnce",
            Self::RequirePreAuthentication => "Require pre-authentication",
            Self::PreAuthenticationServerAddress => "Pre-authentication server address",
            Self::AlternateShell => "Alternate Shell",
            Self::ShellWorkingDirectory => "Shell Working Directory",
            Self::RemoteApplicationProgram => "RemoteApplicationProgram",
            Self::RemoteApplicationExpandWorkingdir => "RemoteApplicationExpandWorkingdir",
            Self::RemoteApplicationMode => "RemoteApplicationMode",
            Self::RemoteApplicationGuid => "RemoteApplicationGuid",
            Self::RemoteApplicationName => "RemoteApplicationName",
            Self::RemoteApplicationIcon => "RemoteApplicationIcon",
            Self::RemoteApplicationFile => "RemoteApplicationFile",
            Self::RemoteApplicationFileExtensions => "RemoteApplicationFileExtensions",
            Self::RemoteApplicationCmdLine => "RemoteApplicationCmdLine",
            Self::RemoteApplicationExpandCmdLine => "RemoteApplicationExpandCmdLine",
            Self::PromptForCredentials => "Prompt For Credentials",
            Self::AuthenticationLevel => "Authentication Level",
            Self::AudioMode => "AudioMode",
            Self::RedirectDrives => "RedirectDrives",
            Self::RedirectPrinters => "RedirectPrinters",
            Self::RedirectComPorts => "RedirectCOMPorts",
            Self::RedirectSmartCards => "RedirectSmartCards",
            Self::RedirectPosDevices => "RedirectPOSDevices",
            Self::RedirectClipboard => "RedirectClipboard",
            Self::DevicesToRedirect => "DevicesToRedirect",
            Self::DrivesToRedirect => "DrivesToRedirect",
            Self::LoadBalanceInfo => "LoadBalanceInfo",
            Self::RedirectDirectX => "RedirectDirectX",
            Self::RdgIsKdcProxy => "RDGIsKDCProxy",
            Self::KdcProxyName => "KDCProxyName",
            Self::EventLogUploadAddress => "EventLogUploadAddress",
            Self::EnableRdsAadAuth => "EnableRdsAadAuth",
            Self::RedirectWebAuthn => "RedirectWebAuthn",
            Self::RedirectTextProcessing => "RedirectTextProcessing",
            Self::AllowedSecurityProtocols => "allowed security protocols",
            Self::RemoteDesktopName => "RemoteDesktopName",
            Self::ArmPath => "ArmPath",
            Self::Geo => "Geo",
            Self::AadTenantId => "AADTenantId",
            Self::GatewayBrokeringType => "GatewayBrokeringtype",
            Self::DiagnosticServiceUrl => "DiagnosticServiceUrl",
            Self::ResourceProvider => "ResourceProvider",
            Self::WvdEndpointPool => "Wvd Endpoint Pool",
            Self::WorkspaceId => "Workspace Id",
        }
    }
}
impl fmt::Display for RdpSignScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RdpCoverage {
    pub full_file_signed: bool,
    pub signscope: Vec<RdpSignScope>,
    pub signed_settings: Vec<RdpSetting>,
    pub unsigned_settings: Vec<RdpSetting>,
    pub canonical_sha256: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AppxKind {
    Package,
    Bundle,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AppxIdentity {
    pub name: String,
    pub publisher: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processor_architecture: Option<AppxArchitecture>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AppxBlockMapReport {
    pub algorithm: DigestAlgorithm,
    pub files_verified: usize,
    pub blocks_verified: usize,
    pub uncompressed_bytes: usize,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AppxComponentReport {
    pub component: AppxComponent,
    pub digest: DigestReport,
}
/// An AppX digest component, by its four-character tag (`AppxComponentReport::component`, LIB-T016).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum AppxComponent {
    /// The file contents.
    #[serde(rename = "AXPC")]
    Axpc,
    /// The central directory.
    #[serde(rename = "AXCD")]
    Axcd,
    /// `[Content_Types].xml`.
    #[serde(rename = "AXCT")]
    Axct,
    /// `AppxBlockMap.xml`.
    #[serde(rename = "AXBM")]
    Axbm,
    /// `AppxMetadata/CodeIntegrity.cat`.
    #[serde(rename = "AXCI")]
    Axci,
}
impl AppxComponent {
    /// The name the JSON result writes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Axpc => "AXPC",
            Self::Axcd => "AXCD",
            Self::Axct => "AXCT",
            Self::Axbm => "AXBM",
            Self::Axci => "AXCI",
        }
    }
}
impl fmt::Display for AppxComponent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AppxCatalogReport {
    pub sha256: String,
    pub signature_verified: bool,
}
/// A package's `ProcessorArchitecture` or a bundle entry's `Architecture`
/// (`AppxIdentity::processor_architecture`,
/// `AppxBundlePackageReport::architecture`, LIB-T027). Microsoft's schema also
/// lists `x86a64`, which rssig rejects, so no report carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum AppxArchitecture {
    #[serde(rename = "neutral")]
    Neutral,
    #[serde(rename = "x86")]
    X86,
    #[serde(rename = "x64")]
    X64,
    #[serde(rename = "arm")]
    Arm,
    #[serde(rename = "arm64")]
    Arm64,
}
impl AppxArchitecture {
    /// The name the JSON result writes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Neutral => "neutral",
            Self::X86 => "x86",
            Self::X64 => "x64",
            Self::Arm => "arm",
            Self::Arm64 => "arm64",
        }
    }
}
impl fmt::Display for AppxArchitecture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
/// A bundle package's `Type` (`AppxBundlePackageReport::package_type`, LIB-T016).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum AppxPackageType {
    #[serde(rename = "application")]
    Application,
    #[serde(rename = "resource")]
    Resource,
}
impl AppxPackageType {
    /// The name the JSON result writes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Application => "application",
            Self::Resource => "resource",
        }
    }
}
impl fmt::Display for AppxPackageType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AppxBundlePackageReport {
    pub file_name: String,
    pub package_type: AppxPackageType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<AppxArchitecture>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    pub version: String,
    pub offset: usize,
    pub size: usize,
    /// The member's answer, as the bundle's prints it. The member's result
    /// is [`crate::Verification::bundle_members`]'s, in this list's order.
    pub verification: Box<Answer>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AppxReport {
    pub kind: AppxKind,
    pub identity: AppxIdentity,
    pub block_map: AppxBlockMapReport,
    pub components: Vec<AppxComponentReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code_integrity_catalog: Option<AppxCatalogReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_packages: Option<Vec<AppxBundlePackageReport>>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CrlRetrievalArtifact {
    /// The certificate the source was asked about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_sha256: Option<String>,
    /// Where the source obtained it, when from a URL that normalizes to one
    /// of the request's points: as the source spelled it when that spelling
    /// passes screening, otherwise as the point is listed (`fetch_each`
    /// always spells it as listed); a URL outside the request is not
    /// recorded (CRL-055).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Where it actually came from: `url` unless a redirect, or the source's
    /// own choice such as a mirror, changed it. Absent when the source named
    /// no `url` (a mirror it chose for such a body too) or one outside the
    /// request (CRL-055), and when the target it reported fails screening
    /// (credentials, whitespace or control characters), unless it is a
    /// withheld spelling of `url`'s own point: then it is no redirect and is
    /// recorded as `url` (CRL-055).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_url: Option<String>,
    pub sha256: String,
    pub bytes: usize,
}
/// How a CRL source reports a request that produced no CRL. The source
/// chooses; the engine decides what each means for the run.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CrlSourceErrorKind {
    /// The source refused this URL by its policy (`crl_fetch_denied`).
    Denied,
    /// The request was made and did not produce a response
    /// (`crl_fetch_failed`).
    Failed,
    /// The source can do no more work in this verification, for example its
    /// time or byte budget is spent or it was cancelled (`crl_fetch_aborted`).
    /// No further URL is requested.
    Abort,
    /// Anything else the source cannot classify (`crl_fetch_failed`).
    Unknown,
}
impl CrlSourceErrorKind {
    /// The error code a failure of this kind is reported with.
    pub fn code(self) -> ErrorCode {
        match self {
            Self::Denied => ErrorCode::CrlFetchDenied,
            Self::Failed | Self::Unknown => ErrorCode::CrlFetchFailed,
            Self::Abort => ErrorCode::CrlFetchAborted,
        }
    }
}
/// A listed distribution point that yielded no evidence, with the error that
/// explains it. Usually `crl_fetch_denied` (not discovered, `url` absent, or
/// denied by transport policy), `crl_fetch_failed` or `crl_fetch_aborted`
/// (from the source; `source_error` then says which kind it reported), but
/// other codes are possible: `invalid_crl` for a response that is not a CRL,
/// `invalid_certificate` for a malformed cRLDistributionPoints extension, or
/// `resource_limit_exceeded` for one of the engine's own retrieval limits,
/// named by `details.resource`: a response body over its size cap or the
/// request's allowance (`crl_response_bytes`; with `fetch_each`, only the
/// first such body of a request reaches the engine, later ones are the
/// source's `failed`), a certificate not asked because the store holds all
/// the bytes it may retain (`retrieval_trust_bytes`), a response with more
/// entries than allowed (`crl_response_entries`), a body that would take the
/// retained CRLs past their cap or a certificate not asked because the store
/// already holds as many CRLs as it may (`retrieval_crl_artifacts`), or the entry
/// counting a certificate's further failures (`crl_failure_entries`). None of
/// these ends the run. A source's own limits (the built-in HTTP source's
/// response size, header size or redirect count) are that source's failures:
/// `crl_fetch_failed` with `details.resource` naming the limit. Verification
/// still decides whether the missing evidence mattered.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CrlRetrievalFailure {
    /// RFC 9457 `type`, `title` and `detail`, as on every serialized error.
    #[serde(flatten)]
    pub problem: Box<ProblemDetails>,
    /// SHA-256 of the certificate that lists the point.
    pub certificate_sha256: String,
    /// The point the entry is about: as the source spelled it when that
    /// spelling passes screening, otherwise the point as listed; absent for
    /// an entry about no point or about a URL outside the request (CRL-055).
    /// Left out of the JSON when absent, as `CrlRetrievalArtifact::url` is
    /// (CRL-T029); `Deserialize` reads a missing member or `null` as `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    pub code: ErrorCode,
    pub stage: Stage,
    pub message: String,
    pub details: BTreeMap<String, Value>,
    pub causes: Vec<String>,
    /// The kind a `CrlSource` reported, when the failure came from one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_error: Option<CrlSourceErrorKind>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CrlRetrievalReport {
    /// Retrieved artifacts are untrusted evidence; this is not per-CRL verification status.
    pub artifacts: Vec<CrlRetrievalArtifact>,
    /// Listed points that yielded no evidence, grouped by the certificate
    /// they were asked for, in request order. Within a request: points
    /// refused before asking, then the source's own failures in response
    /// order, then bodies rejected on load, then points it did not answer
    /// (after an abort, the points not tried, as `crl_fetch_aborted`). The
    /// first failure naming no URL, while a listed point is still unanswered,
    /// is the exception: it may answer those points, so it waits for the
    /// bodies and comes after those rejected on load, recorded for each point
    /// left or, when it answers none, as it is, before the points still
    /// unanswered (CRL-049). So is the last body naming no URL that is
    /// refused on load: it comes after the other bodies rejected on load,
    /// recorded for each point nothing else accounts for or, when it answers
    /// none, as it is. Beside a held failure naming no URL, or after an
    /// abort, it answers no point and keeps its place; CRL-049 gives the
    /// rest of its order. A whole-request
    /// error naming a listed point is recorded for every other point, in
    /// listed order, then for that one;
    /// naming no listed point (one outside the request among them,
    /// CRL-055),
    /// for every point in listed order, or once, without a URL, when the
    /// request lists none. A failure or body in a response naming a URL
    /// outside the request keeps its place, recorded without that URL (a
    /// body without its redirect target too), and answers no point; such a
    /// body is no answer by certificate (CRL-055). Last,
    /// for a failed retrieval, the points a source answering by certificate
    /// left unused for a certificate still without a usable CRL, in the
    /// order those certificates were asked about.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<CrlRetrievalFailure>,
}
/// The format a verification result is for ([`crate::Verification::format`], LIB-T016).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum VerifiedFormat {
    #[serde(rename = "pe_authenticode")]
    PeAuthenticode,
    /// An MSI or MSP.
    #[serde(rename = "msi_authenticode")]
    MsiAuthenticode,
    #[serde(rename = "cab_authenticode")]
    CabAuthenticode,
    #[serde(rename = "navx_authenticode")]
    NavxAuthenticode,
    #[serde(rename = "powershell_authenticode")]
    PowershellAuthenticode,
    #[serde(rename = "powershell_xml_authenticode")]
    PowershellXmlAuthenticode,
    #[serde(rename = "vbscript_authenticode")]
    VbscriptAuthenticode,
    #[serde(rename = "jscript_authenticode")]
    JscriptAuthenticode,
    #[serde(rename = "wsf_authenticode")]
    WsfAuthenticode,
    /// An MSIX or AppX package or bundle.
    #[serde(rename = "appx_authenticode")]
    AppxAuthenticode,
    #[serde(rename = "rdp_signed_settings")]
    RdpSignedSettings,
    /// A security catalog, verified by its own signature or through another.
    #[serde(rename = "catalog_authenticode")]
    CatalogAuthenticode,
}
impl VerifiedFormat {
    /// The name the JSON result writes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PeAuthenticode => "pe_authenticode",
            Self::MsiAuthenticode => "msi_authenticode",
            Self::CabAuthenticode => "cab_authenticode",
            Self::NavxAuthenticode => "navx_authenticode",
            Self::PowershellAuthenticode => "powershell_authenticode",
            Self::PowershellXmlAuthenticode => "powershell_xml_authenticode",
            Self::VbscriptAuthenticode => "vbscript_authenticode",
            Self::JscriptAuthenticode => "jscript_authenticode",
            Self::WsfAuthenticode => "wsf_authenticode",
            Self::AppxAuthenticode => "appx_authenticode",
            Self::RdpSignedSettings => "rdp_signed_settings",
            Self::CatalogAuthenticode => "catalog_authenticode",
        }
    }
}
impl fmt::Display for VerifiedFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
/// The mode one verification judged in, printed once for a result
/// (`policy`, LIMIT-T043): no signature repeats it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Policy {
    /// Which of the file's signatures had to verify (POLICY-001).
    pub signatures: SignaturePolicy,
    /// Whether a path to a configured root was required (POLICY-011).
    pub trust: PolicyTrust,
    /// Whether revocation was checked, and how (POLICY-008).
    pub revocation: PolicyRevocation,
    /// The validation time the verification was given, in seconds since the
    /// Unix epoch. A signature's `time` says what its path was judged at.
    pub validation_time: u64,
    /// Whether a TSA certificate's extKeyUsage had to be critical
    /// (TSA-003's critical-TSA-EKU policy, POLICY-005). False when no path
    /// was required, which judges no TSA certificate.
    pub require_critical_tsa_eku: bool,
    /// Whether a legacy Authenticode countersignature could carry
    /// contentType id-data (POLICY-006, CMS-006). False for an RDP
    /// signature, to which the allowance does not apply.
    pub allow_countersignature_content_type: bool,
}
/// Whether a verification required a path to a configured root
/// (`Policy::trust`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PolicyTrust {
    /// Every signer and TSA needs a path to a configured root.
    Roots,
    /// Integrity only: no path was built, and nothing says who signed.
    None,
}
/// Whether a verification checked revocation (`Policy::revocation`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PolicyRevocation {
    /// Every certificate of a path below its root needed a CRL that does
    /// not list it.
    Crl,
    /// Not checked: disabled, or no path was required, or the file failed the
    /// check before the first CRL request, which has no revocation (CRL-011).
    None,
}
/// Which path of a signature a warning is about (`Warning`'s `path`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum WarnedPath {
    /// The signer's path.
    Signer,
    /// The path of the signature's timestamp.
    Timestamp,
}
/// What qualifies an answer (`warnings`, LIMIT-T043): a fact about a file
/// or a signature that a reader of `verified` would otherwise not see. The
/// vocabulary is open: a reader ignores a `code` it does not know.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Warning {
    /// No path to a configured root was required (POLICY-011): the file's
    /// signatures say nothing about who signed.
    TrustNotChecked,
    /// Revocation was not checked (POLICY-008, POLICY-011).
    RevocationNotChecked,
    /// A CRL without nextUpdate decided a certificate's status. Such a CRL
    /// claims no expiry, so it is current however old it is (CRL-002), and is named (CRL-069).
    DecidedWithoutNextUpdate {
        /// The path the certificate is on, or whose status relied on
        /// `crl_signer_sha256`.
        path: WarnedPath,
        /// SHA-256 of the certificate's DER, as `path` names it.
        certificate_sha256: String,
        /// SHA-256 of the deciding CRL's DER.
        crl_sha256: String,
        /// For a certificate on the own path of a CRL signer whose CRL decided
        /// a status on `path` (CRL-007), whether or not it is on `path` too:
        /// SHA-256 of that signer's DER.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        crl_signer_sha256: Option<String>,
    },
    /// A CRL lists a certificate that was accepted: a timestamped signer
    /// listed after the signing time for a reason that states no compromise
    /// (TIME-015, TIME-016), or a TSA listed after its token's time
    /// (TIME-017).
    RevokedAfterSigning {
        /// The path the certificate is on.
        path: WarnedPath,
        /// SHA-256 of the certificate's DER, as `path` names it.
        certificate_sha256: String,
        /// SHA-256 of the DER of the CRL whose listing was discounted.
        crl_sha256: String,
        /// The listing's revocationDate, in seconds since the Unix epoch.
        revocation_time: u64,
        /// The listing's invalidityDate, in seconds since the Unix epoch,
        /// when it has one: later than the signing time too (TIME-015).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        invalidity_time: Option<u64>,
        /// The listing's reasonCode.
        reason: DatedRevocationReason,
    },
    /// An RDP file has settings its signature does not cover, which
    /// `rdp.unsigned_settings` lists.
    UnsignedSettings,
    /// A package's code-integrity catalog was not verified
    /// (`appx.code_integrity_catalog.signature_verified` is false).
    CatalogNotVerified,
    /// The file is a security catalog (CAT-001): its signature was verified,
    /// and no file was checked against its members. Not of one verified through
    /// another catalog.
    NoFileChecked,
}
/// One digest of a file that a signature signs (`digests`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Digest {
    pub algorithm: DigestAlgorithm,
    /// The digest in lowercase hex: the signed value, which the file's
    /// content was found to have.
    pub value: String,
}
impl Digest {
    pub(crate) fn new(algorithm: DigestAlgorithm, value: String) -> Self {
        Self { algorithm, value }
    }
}
/// The digests a verified signature signs, each left out when the format
/// or the signature has none.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Digests {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script: Option<Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extended: Option<Digest>,
    /// Left out when the signature carries no page hashes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_hashes: Option<Digest>,
    /// The whole file's: by it a catalog lists a file that is neither a PE
    /// nor a CAB (CAT-006).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<Digest>,
}
/// The security catalog a file was judged through (CAT-005).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ListingCatalog {
    /// SHA-256 of the catalog, in lowercase hex.
    pub sha256: String,
}
/// What gave the time a path was judged at (`time.from`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TimeSource {
    /// The signature's verified timestamp (TIME-005).
    Timestamp,
    /// The validation time: the signature has no timestamp, or its signer
    /// has the lifetime-signing EKU.
    ValidationTime,
}
/// The time a signer's path was judged at (`time`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SignatureTime {
    /// Whole seconds since the Unix epoch.
    pub at: u64,
    pub from: TimeSource,
}
/// A verified timestamp as an answer prints it (`timestamp`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TimestampAnswer {
    pub kind: TimestampKind,
    pub signing_time: u64,
    /// Exact decimal digits after the seconds, without a leading decimal point.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fractional_seconds: Option<String>,
    /// The TSA's certificate.
    pub signer: NamedCertificate,
    /// The TSA's path, the TSA first and the configured root last. Left out
    /// when no path was required.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path: Vec<NamedCertificate>,
}
/// One signature of a file as an answer prints it, in file order
/// (POLICY-003).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SignatureAnswer {
    /// Whether this signature verified completely.
    pub verified: bool,
    /// 0 for a primary signature, one more for each nesting level.
    pub nested_depth: usize,
    /// The position, in the same list, of the signature whose
    /// nested-signature attribute carries this one; absent for a primary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<usize>,
    /// Of a verified signature of an accepted file, as every member from
    /// here to `timestamp` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_algorithm: Option<DigestAlgorithm>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digests: Option<Digests>,
    /// The signer's certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<NamedCertificate>,
    /// The signer's path, the signer first and the configured root last
    /// (PATH-012). Left out when no path was required.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path: Vec<NamedCertificate>,
    /// The time the path was judged at. Left out when no path was required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<SignatureTime>,
    /// Left out for an untimestamped signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<TimestampAnswer>,
    /// Why this signature failed; absent when it verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<VerificationError>,
    /// What qualifies this entry, empty or not; absent only for a verified
    /// signature of a rejected file, of which an answer prints `verified`,
    /// `nested_depth` and `parent` alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warnings: Option<Vec<Warning>>,
}
/// A CRL a result holds whole because it was asked to
/// ([`crate::Include::crls`], CLI-T021).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct IncludedCrl {
    /// SHA-256 of the CRL's DER, the octets `pem` holds, in lowercase hex.
    pub sha256: String,
    /// The CRL as a PEM `X509 CRL` block.
    pub pem: String,
}
/// What `rssig verify` prints of an accepted file, beside its name
/// (LIMIT-T043): built by [`crate::Verification::answer`]. No member is a
/// certificate or a CRL but the two lists a caller asks for.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Answer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crl_retrieval: Option<CrlRetrievalReport>,
    pub format: VerifiedFormat,
    pub file_sha256: String,
    pub policy: Policy,
    /// Every signature, primary and nested, in file order, the failed ones
    /// too: read `verified` on each.
    pub signatures: Vec<SignatureAnswer>,
    /// What qualifies the file's answer, empty or not.
    pub warnings: Vec<Warning>,
    /// Every CRL the trust store held when revocation was checked, used or
    /// not, in the store's order, a retrieved one after the supplied
    /// (CRL-065). Written only when asked for, and never in the answer of
    /// an AppX bundle's member, whose bundle lists them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crls: Vec<IncludedCrl>,
    /// Each distinct certificate of the result, whole, once. Written only
    /// when asked for, and never in the answer of an AppX bundle's member.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certificates: Vec<IncludedCertificate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rdp: Option<RdpCoverage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub appx: Option<Box<AppxReport>>,
    /// The security catalog the file was judged through, when one was given
    /// (CAT-005): `signatures` are then the catalog's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog: Option<ListingCatalog>,
}
/// What `rssig verify` prints of a file a verification rejected, beside its
/// name: built by [`crate::Rejection::answer`]. It holds no certificate or
/// CRL, whatever was asked for.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RejectedAnswer {
    /// Why the file was rejected: the deciding signature's error, or the
    /// file's own (POLICY-003).
    pub error: VerificationError,
    pub policy: Policy,
    /// Every signature checked before verification stopped, a bundle's own
    /// when a package does not bind to it, or a catalog's when it does not
    /// list the file; absent when the error is another
    /// that is no signature's (POLICY-004).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signatures: Option<Vec<SignatureAnswer>>,
    /// What qualifies the file's answer, empty or not.
    pub warnings: Vec<Warning>,
    /// The security catalog the file was judged through, when one was given
    /// (CAT-005): `signatures` are then the catalog's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog: Option<ListingCatalog>,
}
#[cfg(feature = "std")]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FileSuccess {
    pub file: std::path::PathBuf,
    /// The input path's exact bytes in lowercase hex, present only when the
    /// path is not UTF-8 (`file` then has each invalid sequence replaced by
    /// U+FFFD); reopen the input from it (CLI-009, LIB-T024).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_hex: Option<String>,
    pub ok: bool,
    #[serde(flatten)]
    pub answer: Answer,
}
#[cfg(feature = "std")]
impl FileSuccess {
    /// A verified file: `ok` is `true`.
    pub fn new(file: std::path::PathBuf, answer: Answer) -> Self {
        Self {
            file,
            file_hex: None,
            ok: true,
            answer,
        }
    }

    /// Name the input by its exact path bytes (`file_hex`, LIB-T024): pass
    /// `Some` hex only for a path that is not UTF-8, as the CLI does.
    #[must_use]
    pub fn with_file_hex(mut self, file_hex: Option<String>) -> Self {
        self.file_hex = file_hex;
        self
    }
}
/// Inspection metadata only. No field in this report establishes integrity or trust.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ParseReport {
    /// `pe`, `cab` or `navx` for the envelope that container embeds, or `cms`
    /// for standalone DER SignedData.
    pub format: InspectedFormat,
    pub verification_performed: bool,
    pub signatures: Vec<ParsedCmsReport>,
}
/// The input a `parse` report inspected (`ParseReport::format`, LIB-T016).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum InspectedFormat {
    /// An embedded PE envelope.
    #[serde(rename = "pe")]
    Pe,
    /// Standalone DER SignedData.
    #[serde(rename = "cms")]
    Cms,
    /// A CAB.
    #[serde(rename = "cab")]
    Cab,
    /// A NAVX.
    #[serde(rename = "navx")]
    Navx,
}
impl InspectedFormat {
    /// The name the JSON result writes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pe => "pe",
            Self::Cms => "cms",
            Self::Cab => "cab",
            Self::Navx => "navx",
        }
    }
}
impl fmt::Display for InspectedFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ParsedCmsReport {
    /// The SignedData's version; left out when it is over 64 bits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u64>,
    /// The version's DER, when asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_der: Option<String>,
    pub content_type: String,
    /// Whether the SignedData holds no content of its own.
    pub detached: bool,
    /// The encapsulated content's DER, when asked for and there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_der: Option<String>,
    pub digest_algorithms: Vec<ParsedAlgorithmReport>,
    pub certificate_choices: Vec<ParsedCertificateChoice>,
    /// Untrusted revocation choices, not validated or configured CRLs.
    pub revocation_choices: Vec<ParsedRevocationChoice>,
    /// Bounded, unauthenticated recursive inspection.
    pub inspection: ParsedCmsInspection,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ParsedAlgorithmReport {
    pub oid: String,
    /// The parameters' DER, when asked for; left out too for an algorithm
    /// without parameters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameters_der: Option<String>,
}

/// One certificate choice of a SignedData. One whose octets another
/// certificate choice above has is its `tag` and `sha256` alone.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ParsedCertificateChoice {
    pub tag: u8,
    /// SHA-256 of the choice's octets.
    pub sha256: String,
    /// The choice's octets, when asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub der: Option<String>,
    /// Decoded metadata for X.509 choices; left out for opaque alternatives,
    /// which are not decoded. Its `der_hex` is left out, as `der` has it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<CertificateReport>,
}

/// One revocation choice of a SignedData, not decoded.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ParsedRevocationChoice {
    pub tag: u8,
    /// SHA-256 of the choice's octets.
    pub sha256: String,
    /// The choice's octets, when asked for; left out too when a revocation
    /// choice above has the same octets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub der: Option<String>,
}

#[cfg(feature = "std")]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ParseFileSuccess {
    pub file: std::path::PathBuf,
    /// The input path's exact bytes in lowercase hex, present only when the
    /// path is not UTF-8 (`file` then has each invalid sequence replaced by
    /// U+FFFD); reopen the input from it (CLI-009, LIB-T024).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_hex: Option<String>,
    pub ok: bool,
    #[serde(flatten)]
    pub parse: ParseReport,
}
#[cfg(feature = "std")]
impl ParseFileSuccess {
    /// A parsed file: `ok` is `true`.
    pub fn new(file: std::path::PathBuf, parse: ParseReport) -> Self {
        Self {
            file,
            file_hex: None,
            ok: true,
            parse,
        }
    }

    /// Name the input by its exact path bytes (`file_hex`, LIB-T024): pass
    /// `Some` hex only for a path that is not UTF-8, as the CLI does.
    #[must_use]
    pub fn with_file_hex(mut self, file_hex: Option<String>) -> Self {
        self.file_hex = file_hex;
        self
    }
}

#[cfg(feature = "std")]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FileFailure {
    pub file: std::path::PathBuf,
    /// The input path's exact bytes in lowercase hex, present only when the
    /// path is not UTF-8 (`file` then has each invalid sequence replaced by
    /// U+FFFD); reopen the input from it (CLI-009, LIB-T024).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_hex: Option<String>,
    pub ok: bool,
    pub error: VerificationError,
    /// The mode the verification judged in; absent, as the two members
    /// below are, when no verification is behind the failure: an
    /// unreadable file, a refused option, a host limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<Policy>,
    /// Every signature checked before verification stopped, a bundle's own
    /// when a package does not bind to it, or a catalog's when it does not
    /// list the file; absent when the error is another
    /// that is no signature's (POLICY-004).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signatures: Option<Vec<SignatureAnswer>>,
    /// What qualifies the file's answer, empty or not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warnings: Option<Vec<Warning>>,
    /// The security catalog the file was judged through, when one was given
    /// (CAT-005): `signatures` are then the catalog's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog: Option<ListingCatalog>,
}
#[cfg(feature = "std")]
impl FileFailure {
    /// A failed file with no verification behind it: `ok` is `false`.
    pub fn new(file: std::path::PathBuf, error: VerificationError) -> Self {
        Self {
            file,
            file_hex: None,
            ok: false,
            error,
            policy: None,
            signatures: None,
            warnings: None,
            catalog: None,
        }
    }

    /// A file a verification rejected: `ok` is `false`.
    pub fn rejected(file: std::path::PathBuf, answer: RejectedAnswer) -> Self {
        Self {
            file,
            file_hex: None,
            ok: false,
            error: answer.error,
            policy: Some(answer.policy),
            signatures: answer.signatures,
            warnings: Some(answer.warnings),
            catalog: answer.catalog,
        }
    }

    /// Name the input by its exact path bytes (`file_hex`, LIB-T024): pass
    /// `Some` hex only for a path that is not UTF-8, as the CLI does.
    #[must_use]
    pub fn with_file_hex(mut self, file_hex: Option<String>) -> Self {
        self.file_hex = file_hex;
        self
    }
}
#[cfg(feature = "std")]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum FileResult {
    Success(FileSuccess),
    Failure(FileFailure),
}
/// Per-file inspection outcome, separate from authenticated verification results.
#[cfg(feature = "std")]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ParseFileResult {
    Success(ParseFileSuccess),
    Failure(FileFailure),
}

/// The `schema_version` every report document writes.
pub const SCHEMA_VERSION: u32 = 2;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CommandReport<T> {
    #[serde(flatten)]
    pub problem: Option<ProblemDetails>,
    pub schema_version: u32,
    pub command: CommandName,
    pub ok: bool,
    pub results: Vec<T>,
}
impl<T> CommandReport<T> {
    /// A command document with per-file `results`; `problem` is the first
    /// failure's problem details. `ok` is `problem.is_none()`, so a document
    /// built with `new` is never ok with a problem or failed without one.
    pub fn new(command: CommandName, problem: Option<ProblemDetails>, results: Vec<T>) -> Self {
        Self {
            ok: problem.is_none(),
            problem,
            schema_version: SCHEMA_VERSION,
            command,
            results,
        }
    }
}
/// The command a report document is the output of (`CommandReport::command`, LIB-T016).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CommandName {
    #[serde(rename = "verify")]
    Verify,
    #[serde(rename = "parse")]
    Parse,
}
impl CommandName {
    /// The name the JSON result writes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verify => "verify",
            Self::Parse => "parse",
        }
    }
}
impl fmt::Display for CommandName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
/// `bytes` as lowercase hex, two digits a byte. Written from a table, not
/// a `format!` per byte, as a report holds the DER of every certificate it
/// names (RDP-T007's profile found the per-byte formatting a hot spot).
pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

/// Recursive structural metadata; no field establishes a verified signing time.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ParsedCmsInspection {
    pub signers: Vec<ParsedSignerInspection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tst_info: Option<ParsedTstInfo>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ParsedSignerInspection {
    /// The SignerInfo's DER, when asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub der: Option<String>,
    pub children: Vec<ParsedChildInspection>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ParsedChildInspection {
    pub kind: InspectionChildKind,
    /// The DER of the attribute's value, when asked for; left out too for a
    /// countersignature, whose `countersigner` has it as `der`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_der: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cms: Option<Box<ParsedCmsReport>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub countersigner: Option<ParsedSignerInspection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parsed_time: Option<ParsedTimeReport>,
}
/// The kind of unsigned attribute an inspection reads (`ParsedChildInspection::kind`, LIB-T016).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum InspectionChildKind {
    /// A nested signature.
    #[serde(rename = "nested")]
    Nested,
    /// An RFC 3161 timestamp token.
    #[serde(rename = "rfc3161")]
    Rfc3161,
    /// A legacy PKCS#9 countersignature.
    #[serde(rename = "pkcs9_countersignature")]
    Pkcs9Countersignature,
}
impl InspectionChildKind {
    /// The name the JSON result writes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nested => "nested",
            Self::Rfc3161 => "rfc3161",
            Self::Pkcs9Countersignature => "pkcs9_countersignature",
        }
    }
}
impl fmt::Display for InspectionChildKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ParsedTimeReport {
    /// The time's DER, when asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub der: Option<String>,
    pub unix_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fractional_seconds: Option<String>,
}
/// A token's TSTInfo, whose DER is the value of the token's content.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ParsedTstInfo {
    pub policy: String,
    pub imprint_algorithm: ParsedAlgorithmReport,
    pub imprint: String,
    /// The octets of the INTEGER, as a certificate's `serial_number`.
    pub serial_number: String,
    pub parsed_time: ParsedTimeReport,
    /// What follows genTime, in its order: accuracy, ordering, nonce, tsa and
    /// extensions, those the token holds.
    pub optional_fields: Vec<ParsedOptionalField>,
}
/// One optional field of a TSTInfo, by its ASN.1 tag, not decoded.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ParsedOptionalField {
    pub tag: u8,
    /// The field's DER, when asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub der: Option<String>,
}

/// A domain type as a detail value. These types derive `Serialize`
/// with string map keys and no number past 64 bits, which `serde_json`
/// converts without error; should one ever fail, the detail records
/// `{"serialization_error": <serde_json's message>}` in its place rather
/// than panicking (LIB-T023). A rejected path's `crl` detail records the same
/// marker (LIB-T025).
pub(crate) fn detail_value(value: &impl Serialize) -> Value {
    serde_json::to_value(value).unwrap_or_else(|error| {
        let mut marker = serde_json::Map::new();
        marker.insert(
            "serialization_error".into(),
            Value::String(error.to_string()),
        );
        Value::Object(marker)
    })
}

impl From<ErrorCode> for Value {
    fn from(value: ErrorCode) -> Self {
        detail_value(&value)
    }
}
impl From<&ErrorCode> for Value {
    fn from(value: &ErrorCode) -> Self {
        detail_value(value)
    }
}
impl From<Stage> for Value {
    fn from(value: Stage) -> Self {
        detail_value(&value)
    }
}
impl From<&Stage> for Value {
    fn from(value: &Stage) -> Self {
        detail_value(value)
    }
}
impl From<NamedCertificate> for Value {
    fn from(value: NamedCertificate) -> Self {
        detail_value(&value)
    }
}
impl From<&NamedCertificate> for Value {
    fn from(value: &NamedCertificate) -> Self {
        detail_value(value)
    }
}
impl From<DigestReport> for Value {
    fn from(value: DigestReport) -> Self {
        detail_value(&value)
    }
}
impl From<&DigestReport> for Value {
    fn from(value: &DigestReport) -> Self {
        detail_value(value)
    }
}
impl From<CrlRetrievalReport> for Value {
    fn from(value: CrlRetrievalReport) -> Self {
        detail_value(&value)
    }
}
impl From<&CrlRetrievalReport> for Value {
    fn from(value: &CrlRetrievalReport) -> Self {
        detail_value(value)
    }
}
impl From<VerificationError> for Value {
    fn from(value: VerificationError) -> Self {
        detail_value(&value)
    }
}
impl From<&VerificationError> for Value {
    fn from(value: &VerificationError) -> Self {
        detail_value(value)
    }
}

#[cfg(test)]
mod tests {
    use super::{ErrorCode, Stage, VerificationError};
    use crate::parse::{Error, ErrorKind, Outer};
    use alloc::{
        borrow::ToOwned,
        string::{String, ToString},
        vec,
    };

    /// CLI-T021: an error gives the certificate it is about before those it
    /// lists, a list's in its own order; one that two of them name comes
    /// twice, and an error that names none gives none.
    #[test]
    fn an_error_gives_the_certificate_it_is_about_before_those_it_lists() {
        use crate::report::DecodedCertificate;
        let decode = |der: &[u8]| DecodedCertificate::decode(der).unwrap();
        let root = decode(include_bytes!("../../tests/fixtures/root.der"));
        let other = decode(include_bytes!("../../tests/fixtures/path-issuer.der"));
        let digest = |certificate: &DecodedCertificate| {
            super::hex(&crate::crypto::Hash::Sha256.digest(certificate.der()))
        };
        let new = || VerificationError::new(ErrorCode::RevocationUnknown, Stage::Revocation, "x");
        assert_eq!(new().held_certificates().count(), 0);
        let mut error = new();
        error.ask_about([
            vec![other.clone()],
            vec![],
            vec![root.clone(), other.clone()],
        ]);
        let error = error.about(&root);
        let held: alloc::vec::Vec<_> = error
            .held_certificates()
            .map(|certificate| certificate.sha256().to_owned())
            .collect();
        let (root, other) = (digest(&root), digest(&other));
        assert_eq!(held, [&*root, &*other, &*root, &*other]);
        let listed = &error.details["certificates_with_replaceable_crl"];
        assert_eq!(listed[0]["sha256"], *root);
        assert_eq!(error.details["certificate"]["sha256"], *root);
    }

    /// RDP-T007: `hex` writes each byte as the two lowercase digits
    /// `format!("{:02x}")` gives, for every byte value and in order.
    #[test]
    fn hex_writes_two_lowercase_digits_a_byte() {
        let bytes: alloc::vec::Vec<u8> = (0..=255).collect();
        let expected: alloc::string::String =
            bytes.iter().map(|b| alloc::format!("{b:02x}")).collect();
        assert_eq!(super::hex(&bytes), expected);
        assert_eq!(super::hex(&[]), "");
    }

    /// LIB-T023: a code names its problems.md anchor; a name that is not a
    /// string has none, and `ProblemDetails::new` then reports
    /// `internal_error`'s anchor and title together.
    #[test]
    fn a_problem_type_names_the_codes_anchor_or_internal_error() {
        use super::{ProblemDetails, problem_anchor};
        assert!(
            ProblemDetails::new(ErrorCode::CrlExpired, "x")
                .type_uri
                .ends_with("/docs/problems.md#crl_expired")
        );
        assert_eq!(
            problem_anchor(serde_json::json!("crl_expired")).as_deref(),
            Some("crl_expired")
        );
        assert_eq!(
            problem_anchor(serde_json::json!({"serialization_error": "x"})),
            None
        );
    }

    /// LIB-T023: a value whose serialization fails is recorded as a typed
    /// marker carrying serde_json's message; nothing panics.
    #[test]
    fn a_domain_value_that_does_not_serialize_is_recorded_as_a_marker() {
        struct Fails;
        impl serde::Serialize for Fails {
            fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("refused"))
            }
        }
        assert_eq!(
            super::detail_value(&Fails),
            serde_json::json!({"serialization_error": "refused"})
        );
    }

    /// LIB-T023: every kind of value a caller records converts to exactly
    /// the `Value` that `serde_json::to_value` gave before, owned or borrowed,
    /// so the JSON of every detail is unchanged.
    #[cfg(feature = "verify-core")]
    #[test]
    fn detail_values_are_those_serde_json_wrote_before() {
        use super::{
            CrlRetrievalArtifact, CrlRetrievalFailure, CrlRetrievalReport, CrlSourceErrorKind,
            DigestAlgorithm, DigestReport, NamedCertificate, Policy, PolicyRevocation, PolicyTrust,
            ProblemDetails, SignaturePolicy,
        };
        use crate::result::{Rejection, Signature};
        use serde_json::{Value, to_value};
        fn same<T: serde::Serialize>(value: T, converted: impl Into<Value>) {
            assert_eq!(converted.into(), to_value(value).unwrap());
        }
        same(7usize, 7usize);
        same(2048u32, 2048u32);
        same(-3i64, -3i64);
        same(u64::MAX, u64::MAX);
        same(true, true);
        same(f64::NAN, f64::NAN);
        same("text", "text");
        same("text".to_owned(), "text".to_owned());
        same(Some("a"), Some("a"));
        same(None::<&str>, None::<&str>);
        same(vec![1usize, 2], vec![1usize, 2]);
        same(serde_json::json!({"a": [1]}), serde_json::json!({"a": [1]}));
        same(ErrorCode::CrlExpired, ErrorCode::CrlExpired);
        same(Stage::Revocation, Stage::Revocation);
        // Every field set, by struct literal, so a new field must be given a
        // value here and is serialized by this test.
        let named = NamedCertificate {
            sha256: "aa".to_owned(),
            subject: Some("CN=Leaf".into()),
            subject_length: Some(1025),
        };
        same(&named, &named);
        same(named.clone(), named.clone());
        same(vec![named.clone()], vec![named.clone()]);
        let digest = DigestReport {
            algorithm: DigestAlgorithm::Sha256,
            expected: "aa".to_owned(),
            computed: "bb".to_owned(),
        };
        same(&digest, &digest);
        same(digest.clone(), digest);
        // Every field set, by struct literal, so a new field must be given a
        // value here and is serialized by this test.
        let crls = CrlRetrievalReport {
            artifacts: vec![CrlRetrievalArtifact {
                certificate_sha256: Some("aa".to_owned()),
                url: Some("http://crl.test/a.crl".to_owned()),
                final_url: Some("http://crl.test/b.crl".to_owned()),
                sha256: "bb".to_owned(),
                bytes: 12,
            }],
            failures: vec![CrlRetrievalFailure {
                problem: alloc::boxed::Box::new(ProblemDetails::new(
                    ErrorCode::CrlFetchFailed,
                    "x",
                )),
                certificate_sha256: "aa".to_owned(),
                url: Some("http://crl.test/a.crl".to_owned()),
                code: ErrorCode::CrlFetchFailed,
                stage: Stage::Revocation,
                message: "x".to_owned(),
                details: [("limit".to_owned(), Value::from(3u64))].into(),
                causes: vec!["cause".to_owned()],
                source_error: Some(CrlSourceErrorKind::Denied),
            }],
        };
        same(&crls, &crls);
        same(crls.clone(), crls.clone());
        let nested = VerificationError::new(ErrorCode::CrlExpired, Stage::Revocation, "x")
            .detail("index", 0usize);
        let mut details = alloc::collections::BTreeMap::new();
        details.insert("unusable_crl".to_owned(), Value::from(&nested));
        details.insert("crl_retrieval".to_owned(), Value::from(crls));
        details.insert("certificate".to_owned(), Value::from(&named));
        let error = VerificationError {
            problem: alloc::boxed::Box::new(ProblemDetails::new(ErrorCode::RevocationUnknown, "y")),
            code: ErrorCode::RevocationUnknown,
            stage: Stage::Revocation,
            message: "y".to_owned(),
            details,
            causes: vec!["outer".to_owned(), "inner".to_owned()],
            signatures: Some(vec![Signature::failed(1, Some(0), nested.clone())]),
            carried: None,
        };
        same(&error, &error);
        same(error.clone(), error.clone());
        // The signatures an error carries are written beside it, by the
        // rejection that takes them, and never inside it.
        let written = to_value(&error).unwrap();
        assert!(written.get("signatures").is_none(), "{written}");
        let policy = Policy {
            signatures: SignaturePolicy::Any,
            trust: PolicyTrust::Roots,
            revocation: PolicyRevocation::Crl,
            validation_time: 1_800_000_000,
            require_critical_tsa_eku: false,
            allow_countersignature_content_type: false,
        };
        let answer = to_value(Rejection::new(error, policy).answer()).unwrap();
        assert_eq!(answer["error"], written);
        assert_eq!(answer["policy"]["signatures"], "any");
        assert_eq!(
            answer["signatures"],
            serde_json::json!([{
                "verified": false,
                "nested_depth": 1,
                "parent": 0,
                "error": to_value(&nested).unwrap(),
                "warnings": [],
            }])
        );
    }

    /// An error that displays its source, as `signature::Error` does with its
    /// `std` feature, holds what `text` gives and has `source` below it.
    #[derive(Debug)]
    struct Shows<E> {
        text: &'static str,
        source: E,
    }
    impl<E> core::fmt::Display for Shows<E> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str(self.text)
        }
    }
    impl<E: core::error::Error + 'static> core::error::Error for Shows<E> {
        fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
            Some(&self.source)
        }
    }

    /// A source's text that the entry above it ends with is given once in
    /// `causes` and in an untyped `message`, and text that only looks like a
    /// repeat is kept (CLI-007, CLI-T006). The errors are
    /// the test's own, so no dependency's feature decides what it sees.
    #[test]
    fn a_sources_text_is_given_once_in_causes_and_message() {
        fn shows<E>(text: &'static str, source: E) -> Shows<E> {
            Shows { text, source }
        }
        #[derive(Debug)]
        struct Leaf;
        impl core::fmt::Display for Leaf {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("leaf")
            }
        }
        impl core::error::Error for Leaf {}
        for (error, causes) in [
            (
                anyhow::Error::new(shows("top: leaf", Leaf)),
                vec!["top", "leaf"],
            ),
            (
                anyhow::Error::new(shows("top: outer: leaf", shows("outer: leaf", Leaf)))
                    .context("context"),
                vec!["context", "top", "outer", "leaf"],
            ),
            // The whole text is the source's: a transparent wrapper.
            (
                anyhow::Error::new(shows("leaf", Leaf)).context("context"),
                vec!["context", "leaf"],
            ),
            (
                anyhow::Error::new(shows("topleaf", Leaf)),
                vec!["topleaf", "leaf"],
            ),
            (
                anyhow::Error::new(shows("top (leaf)", Leaf)),
                vec!["top (leaf)", "leaf"],
            ),
            // Not its own source's text, but one further down.
            (
                anyhow::Error::new(shows("top: leaf", Outer(Leaf))),
                vec!["top: leaf", "outer", "leaf"],
            ),
        ] {
            let message = causes.join(": ");
            let error =
                VerificationError::from_internal(error, ErrorCode::InvalidSignature, Stage::Cms);
            assert_eq!(error.code, ErrorCode::InvalidSignature);
            assert_eq!(error.causes, causes);
            assert_eq!(error.message, message);
            assert_eq!(error.problem.detail, message);
        }
    }

    /// Above a typed layer only text that `causes` gives again is cut: a
    /// typed error's message when its causes end in it or join to it, and
    /// never a parser error's summary, which is no cause (CLI-T006).
    #[test]
    fn a_typed_layers_text_is_cut_only_when_causes_gives_it() {
        let convert =
            |error| VerificationError::from_internal(error, ErrorCode::InternalError, Stage::Input);
        let typed = |message: &str, causes: &[&str]| {
            let mut error =
                VerificationError::new(ErrorCode::InvalidSignature, Stage::Cms, message);
            error.causes = causes.iter().map(|c| (*c).to_owned()).collect();
            error
        };
        for (source, text, causes) in [
            (typed("m", &[]), "top: m", vec!["top", "m"]),
            (typed("m", &["a", "m"]), "top: m", vec!["top", "a", "m"]),
            (
                typed("a: b", &["a", "b"]),
                "top: a: b",
                vec!["top", "a", "b"],
            ),
            (typed("m", &["a", "b"]), "top: m", vec!["top: m", "a", "b"]),
            (typed("m", &["a", "b"]), "m", vec!["m", "a", "b"]),
        ] {
            let message = source.message.clone();
            let error = convert(anyhow::Error::new(Shows { text, source }));
            assert_eq!(error.code, ErrorCode::InvalidSignature);
            assert_eq!(error.message, message);
            assert_eq!(error.causes, causes);
        }
        let limit = crate::parse::CertificateLimit::Fields(1);
        let error = convert(anyhow::Error::new(Shows {
            text: "top: the names of a certificate of 1 fields cannot be located",
            source: crate::parse::CertificateError::Limit(limit),
        }));
        assert_eq!(error.code, ErrorCode::ResourceLimitExceeded);
        assert_eq!(error.causes, vec!["top".to_owned(), limit.to_string()]);
        for text in ["unsigned CAB", "top: unsigned CAB"] {
            let source = Error::new(ErrorKind::UnsignedCab, anyhow::anyhow!("leaf"));
            let error = convert(anyhow::Error::new(Shows { text, source }));
            assert_eq!(error.code, ErrorCode::Unsigned);
            assert_eq!(error.causes, vec![text, "leaf"]);
            assert_eq!(error.message, "leaf");
        }
        // The first cause of a parser error is not the source of the context
        // above that error, in an untyped chain and above a typed layer.
        for text in ["leaf", "top: leaf"] {
            for inner in [anyhow::anyhow!("leaf"), typed("leaf", &[]).into()] {
                let parser = Error::new(ErrorKind::UnsignedCab, inner);
                let error = convert(anyhow::Error::new(parser).context(String::from(text)));
                assert_eq!(error.causes, vec![text, "leaf"]);
                assert_eq!(error.message, "leaf");
            }
        }
    }

    /// A parser error under contexts reports those contexts in front of its own
    /// causes, whether the contexts were added to an `anyhow::Error` holding it or
    /// to a `Result` carrying it; its code, stage and message are unchanged
    /// (CLI-007, CLI-T005).
    #[test]
    fn the_contexts_above_a_parser_error_come_first_in_its_causes() {
        use anyhow::Context;
        let convert =
            |error| VerificationError::from_internal(error, ErrorCode::InternalError, Stage::Input);
        let parser = || {
            Error::new(
                ErrorKind::InvalidPe,
                anyhow::anyhow!("leaf").context("inner"),
            )
        };
        let alone = convert(anyhow::Error::new(parser()));
        assert_eq!(alone.causes, vec!["inner", "leaf"]);
        let held = convert(
            anyhow::Error::new(parser())
                .context("middle")
                .context("outer"),
        );
        let carried = convert(
            Err::<(), _>(parser())
                .context("middle")
                .context("outer")
                .unwrap_err(),
        );
        for error in [held, carried] {
            assert_eq!(error.code, ErrorCode::InvalidPe);
            assert_eq!(error.stage, Stage::Pe);
            assert_eq!(error.message, alone.message);
            assert_eq!(error.causes, vec!["outer", "middle", "inner", "leaf"]);
        }
    }

    /// The contexts above a parser error nested in another come first in its
    /// causes, outermost first, above any added to the outer error; code,
    /// stage, message and details stay the nested error's (CLI-007,
    /// CLI-T007).
    #[test]
    fn the_contexts_above_a_nested_parser_error_come_first_in_its_causes() {
        let nested = || {
            Error::new(
                ErrorKind::UnsupportedRdpScope,
                crate::parse::rdp::UnsupportedScope {
                    entry: "Bogus Setting".into(),
                }
                .into(),
            )
        };
        let direct = VerificationError::from(nested());
        let outer = || {
            Error::new(
                ErrorKind::InvalidRdp,
                anyhow::Error::from(nested())
                    .context("signscope")
                    .context("settings"),
            )
        };
        let converted = VerificationError::from(outer());
        let internal = VerificationError::from_internal(
            anyhow::Error::from(outer()).context("file"),
            ErrorCode::InternalError,
            Stage::Input,
        );
        for (error, above) in [
            (converted, vec!["settings", "signscope"]),
            (internal, vec!["file", "settings", "signscope"]),
        ] {
            assert_eq!(error.code, ErrorCode::UnsupportedRdpScope);
            assert_eq!(error.stage, Stage::Rdp);
            assert_eq!(error.message, direct.message);
            assert_eq!(error.details, direct.details);
            assert_eq!(error.details["scope"], "Bogus Setting");
            let mut causes: alloc::vec::Vec<_> = above.into_iter().map(ToOwned::to_owned).collect();
            causes.extend(direct.causes.clone());
            assert_eq!(error.causes, causes);
        }
    }

    /// A parser error that is another error's `source()` keeps the code and
    /// stage of its kind and its `scope` detail, instead of taking the caller's
    /// defaults; the outer error's message comes first in `causes`, then the
    /// parser error's own causes (CLI-006, CLI-T005).
    #[test]
    fn a_parser_error_that_is_another_errors_source_keeps_its_code_and_scope() {
        let scope = || {
            Error::new(
                ErrorKind::UnsupportedRdpScope,
                anyhow::Error::from(crate::parse::rdp::UnsupportedScope {
                    entry: "Bogus Setting".into(),
                })
                .context("signscope"),
            )
        };
        let direct = VerificationError::from(scope());
        let error = VerificationError::from_internal(
            anyhow::Error::new(Outer(scope())).context("usage"),
            ErrorCode::InternalError,
            Stage::Input,
        );
        assert_eq!(error.code, ErrorCode::UnsupportedRdpScope);
        assert_eq!(error.stage, Stage::Rdp);
        assert_eq!(error.message, direct.message);
        assert_eq!(error.details["scope"], "Bogus Setting");
        assert_eq!(error.details, direct.details);
        let mut causes = vec!["usage".to_owned(), "outer".to_owned()];
        causes.extend(direct.causes);
        assert_eq!(error.causes, causes);
    }

    /// PATH-041: a certificate over a limit is `resource_limit_exceeded` at
    /// `cms` with the limit's details, wherever its error is in the chain and
    /// whatever the caller's code, a parser error's kind included: any other
    /// code would let `any` set the signature that holds it aside. In every
    /// set of features, those without `std` too.
    #[test]
    fn a_certificate_limit_is_a_typed_layer_wherever_it_is() {
        use crate::parse::{CertificateError, CertificateLimit};
        let limit = |limit| anyhow::Error::from(CertificateError::Limit(limit));
        // A tbsCertificate of 16,385 fields, each an empty `[0]`: they are
        // counted before anything is decoded.
        let mut tbs = vec![0x30, 0x82, 0x80, 0x02];
        tbs.extend([0x80, 0].repeat(CertificateLimit::FIELDS + 1));
        let mut der = vec![0x30, 0x82, 0x80, 0x06];
        der.extend(tbs);
        let decoded = || {
            let refused = crate::report::DecodedCertificate::decode(&der);
            anyhow::Error::from(refused.expect_err("a certificate of 16,385 fields"))
        };
        let (name, fields) = (
            ("certificate_name_bytes", 1_048_576, 0, 1_048_577),
            ("certificate_fields", 16_384, 16_384, 1),
        );
        let long = || limit(CertificateLimit::Name(1_048_577));
        // The kind of a parser error above it does not name the code.
        let parsed = || Error::new(ErrorKind::MalformedCms, long().context("embedded"));
        assert_eq!(parsed().kind(), ErrorKind::MalformedCms);
        for (error, above, expected) in [
            (long(), vec![], name),
            (long().context("embedded"), vec!["embedded"], name),
            (parsed().into(), vec!["embedded"], name),
            (
                anyhow::Error::new(Outer(CertificateError::Limit(CertificateLimit::Name(
                    1_048_577,
                )))),
                vec!["outer"],
                name,
            ),
            (decoded(), vec![], fields),
            (decoded().context("a member's"), vec!["a member's"], fields),
        ] {
            let error =
                VerificationError::from_internal(error, ErrorCode::MalformedCms, Stage::Timestamp);
            assert_eq!(error.code, ErrorCode::ResourceLimitExceeded);
            assert_eq!(error.stage, Stage::Cms);
            let (resource, most, used, requested) = expected;
            assert_eq!(error.details["resource"], resource);
            assert_eq!(error.details["limit"], most);
            assert_eq!(error.details["used"], used);
            assert_eq!(error.details["requested"], requested);
            assert_eq!(error.details.len(), 4);
            let mut causes: alloc::vec::Vec<_> = above.into_iter().map(ToOwned::to_owned).collect();
            causes.push(error.message.clone());
            assert_eq!(error.causes, causes);
        }
        // What `der` says of a certificate stays the caller's to place.
        let refused = crate::report::DecodedCertificate::decode(&[0x30, 0]);
        let error = VerificationError::from_internal(
            refused.expect_err("no certificate").into(),
            ErrorCode::MalformedCms,
            Stage::Timestamp,
        );
        assert_eq!(
            (error.code, error.stage),
            (ErrorCode::MalformedCms, Stage::Timestamp)
        );
        assert!(error.details.is_empty());
    }

    /// An unsupported signscope entry that is another error's `source()`, not
    /// the root anyhow holds, still gives the error its `scope` detail, as
    /// converting the error with the entry at the root does (CLI-T014).
    #[test]
    fn an_unsupported_scope_that_is_another_errors_source_keeps_its_scope() {
        let entry = || crate::parse::rdp::UnsupportedScope {
            entry: "Bogus Setting".into(),
        };
        let direct = VerificationError::from(Error::new(
            ErrorKind::UnsupportedRdpScope,
            anyhow::Error::from(entry()),
        ));
        let error = Error::new(
            ErrorKind::UnsupportedRdpScope,
            anyhow::Error::new(Outer(entry())).context("signscope"),
        );
        let converted = VerificationError::from(error);
        let internal = VerificationError::from_internal(
            Error::new(
                ErrorKind::UnsupportedRdpScope,
                anyhow::Error::new(Outer(entry())).context("signscope"),
            )
            .into(),
            ErrorCode::InternalError,
            Stage::Input,
        );
        for error in [converted, internal] {
            assert_eq!(error.code, ErrorCode::UnsupportedRdpScope);
            assert_eq!(error.stage, Stage::Rdp);
            assert_eq!(error.details["scope"], "Bogus Setting");
            assert_eq!(error.details, direct.details);
        }
    }

    /// A duplicate WIN_CERTIFICATE (PE-008) below contexts or as another
    /// error's `source()` still gives the error its `entry` detail, through
    /// both conversions, as one at the root does; under a caller's default
    /// the parser error's code and stage decide (CLI-006).
    #[test]
    fn a_duplicate_entry_that_is_another_errors_source_keeps_its_entry() {
        let entry = || crate::parse::pe::DuplicateEntry { index: 1 };
        let direct = VerificationError::from(Error::new(
            ErrorKind::DuplicateCertificateEntry,
            anyhow::Error::from(entry()),
        ));
        assert_eq!(direct.details["entry"], 1);
        let deep = || {
            Error::new(
                ErrorKind::DuplicateCertificateEntry,
                anyhow::Error::new(Outer(entry())).context("table walk"),
            )
        };
        let converted = VerificationError::from(deep());
        let internal = VerificationError::from_internal(
            anyhow::Error::new(Outer(deep())).context("certificate table"),
            ErrorCode::InvalidCertificateTable,
            Stage::CertificateTable,
        );
        for error in [converted, internal] {
            assert_eq!(error.code, ErrorCode::DuplicateCertificateEntry);
            assert_eq!(error.stage, Stage::CertificateTable);
            assert_eq!(error.details, direct.details);
        }
    }

    /// A duplicate WIN_CERTIFICATE in the chain of a parser error of another
    /// kind, with no parser error of its own kind above it, gives no `entry`
    /// detail: only the kind that decides adds its detail (PE-008).
    #[test]
    fn a_duplicate_entry_under_another_kind_adds_no_entry() {
        let error = VerificationError::from(Error::new(
            ErrorKind::InvalidCertificateTable,
            anyhow::Error::new(Outer(crate::parse::pe::DuplicateEntry { index: 1 }))
                .context("table walk"),
        ));
        assert_eq!(error.code, ErrorCode::InvalidCertificateTable);
        assert!(!error.details.contains_key("entry"), "{:?}", error.details);
    }

    // One list generates an exhaustive match and the rows, so a new
    // `ErrorKind` does not compile until its code and stage are given here.
    macro_rules! conversions {
        ($($kind:ident => $code:ident, $stage:ident;)*) => {
            #[allow(dead_code)]
            fn every_kind(kind: ErrorKind) {
                match kind {
                    $(ErrorKind::$kind => {})*
                }
            }
            const CONVERSIONS: &[(ErrorKind, ErrorCode, Stage)] =
                &[$((ErrorKind::$kind, ErrorCode::$code, Stage::$stage)),*];
        };
    }
    conversions! {
        InvalidMsi => InvalidMsi, Msi;
        UnsignedMsi => Unsigned, Msi;
        InvalidAppx => InvalidAppx, Appx;
        UnsupportedAppx => UnsupportedAppx, Appx;
        UnsignedAppx => Unsigned, Appx;
        InvalidPe => InvalidPe, Pe;
        InvalidPowershell => InvalidPowershell, Powershell;
        UnsignedPowershell => Unsigned, Powershell;
        InvalidWsh => InvalidWsh, Wsh;
        UnsignedWsh => Unsigned, Wsh;
        UnsupportedWsfXml => InvalidWsh, Wsh;
        InvalidRdp => InvalidRdp, Rdp;
        UnsignedRdp => Unsigned, Rdp;
        UnsupportedRdpScope => UnsupportedRdpScope, Rdp;
        Unsigned => Unsigned, Pe;
        InvalidCab => InvalidCab, Cab;
        UnsignedCab => Unsigned, Cab;
        InvalidNavx => InvalidNavx, Navx;
        UnsignedNavx => Unsigned, Navx;
        InvalidCertificateTable => InvalidCertificateTable, CertificateTable;
        DuplicateCertificateEntry => DuplicateCertificateEntry, CertificateTable;
        MalformedCms => MalformedCms, Cms;
        InspectionLimit => ResourceLimitExceeded, Cms;
    }

    /// CLI-T002: every parser error kind's code and stage, converted directly
    /// and by a caller whose default is another code, with its causes kept.
    #[test]
    fn every_parser_error_kind_converts_to_its_code_and_stage() {
        for (kind, code, stage) in CONVERSIONS {
            let error = || Error::new(*kind, anyhow::anyhow!("leaf").context("above"));
            let internal = VerificationError::from_internal(
                anyhow::Error::from(error()),
                ErrorCode::ReadFailed,
                Stage::Input,
            );
            for converted in [VerificationError::from(error()), internal] {
                assert_eq!(
                    (converted.code, converted.stage),
                    (*code, *stage),
                    "{kind:?}"
                );
                assert_eq!(converted.causes, ["above", "leaf"], "{kind:?}");
                assert!(converted.details.is_empty(), "{kind:?}");
            }
        }
    }

    /// A parser error's `kind()` names the code it converts to, wherever the
    /// parser error that decides sits in its chain: the error itself, below
    /// contexts, another error's `source()`, or a source below contexts in a
    /// source. `parse::Error::new` and `from_internal` find it with the same
    /// walk (CLI-T010). Only another typed layer inside that parser error's
    /// chain decides a code that `kind()` need not name: a `VerificationError`
    /// here, a certificate's limit in
    /// `a_certificate_limit_is_a_typed_layer_wherever_it_is`.
    #[test]
    fn a_parser_errors_kind_names_the_code_it_converts_to() {
        let leaf = || Error::new(ErrorKind::UnsignedCab, anyhow::anyhow!("leaf"));
        let shapes: [fn(Error) -> anyhow::Error; 4] = [
            anyhow::Error::from,
            |nested| anyhow::Error::from(nested).context("context"),
            |nested| anyhow::Error::new(Outer(nested)),
            |nested| {
                let middle = Error::new(
                    ErrorKind::InvalidNavx,
                    anyhow::Error::new(Outer(nested)).context("inner context"),
                );
                anyhow::Error::new(Outer(middle)).context("context")
            },
        ];
        for shape in shapes {
            let error = Error::new(ErrorKind::InvalidMsi, shape(leaf()));
            let kind = error.kind();
            let alone = VerificationError::from(Error::new(kind, anyhow::anyhow!("alone")));
            let converted = VerificationError::from(error);
            assert_eq!(kind, ErrorKind::UnsignedCab);
            assert_eq!((converted.code, converted.stage), (alone.code, alone.stage));
            let internal = VerificationError::from_internal(
                Error::new(ErrorKind::InvalidMsi, shape(leaf())).into(),
                ErrorCode::InternalError,
                Stage::Input,
            );
            assert_eq!((internal.code, internal.stage), (alone.code, alone.stage));
        }
        // A `VerificationError` ends any chain it is in, so none sits above
        // the parser error whose kind decides.
        let typed = || VerificationError::new(ErrorCode::InvalidSignature, Stage::Cms, "typed");
        assert!(core::error::Error::source(&typed()).is_none());
        // One inside that parser error's own chain decides a code that the
        // kind need not name; the kind stays that parser error's.
        let nested = Error::new(ErrorKind::InvalidCab, anyhow::Error::new(typed()));
        let error = Error::new(ErrorKind::InvalidMsi, anyhow::Error::new(Outer(nested)));
        assert_eq!(error.kind(), ErrorKind::InvalidCab);
        let converted = VerificationError::from(error);
        assert_eq!(
            (converted.code, converted.stage),
            (ErrorCode::InvalidSignature, Stage::Cms)
        );
    }

    /// A parser error's kind is the default for its own chain: a typed layer in
    /// it, a `VerificationError` or a parser error that is a source there,
    /// decides instead, as `parse::Error::new` lets a nested parser error's
    /// kind stand (CLI-006).
    #[test]
    fn a_typed_layer_inside_a_parser_errors_chain_decides() {
        let nested = Error::new(ErrorKind::InvalidCab, anyhow::anyhow!("cab leaf"));
        let msi = Error::new(ErrorKind::InvalidMsi, anyhow::Error::new(Outer(nested)));
        assert_eq!(msi.kind(), ErrorKind::InvalidCab);
        let error = VerificationError::from(msi);
        assert_eq!(error.code, ErrorCode::InvalidCab);
        assert_eq!(error.stage, Stage::Cab);
        assert_eq!(error.causes, vec!["outer", "cab leaf"]);
        let typed = VerificationError::new(ErrorCode::InvalidSignature, Stage::Cms, "typed");
        let msi = Error::new(
            ErrorKind::InvalidMsi,
            anyhow::Error::new(typed).context("msi"),
        );
        let error = VerificationError::from(msi);
        assert_eq!(error.code, ErrorCode::InvalidSignature);
        assert_eq!(error.causes, vec!["msi", "typed"]);
        // `scope` belongs to an unsupported signscope, not to another kind,
        // though `rdp_scope_entry` finds the entry whatever the kind.
        let invalid = Error::new(
            ErrorKind::InvalidRdp,
            anyhow::Error::from(crate::parse::rdp::UnsupportedScope {
                entry: "Bogus Setting".into(),
            }),
        );
        assert_eq!(invalid.rdp_scope_entry(), Some("Bogus Setting"));
        let error = VerificationError::from(invalid);
        assert_eq!(error.code, ErrorCode::InvalidRdp);
        assert!(error.details.is_empty());
        // No typed layer can sit in an unsupported signscope's chain, so its
        // `scope` never meets one: `rdp_scope_entry` finds the entry as a
        // chain entry, which has no source and so ends the chain: the root,
        // below contexts or not, or another error's source (CLI-T014,
        // `an_unsupported_scope_that_is_another_errors_source_keeps_its_scope`).
        // Through a nested parser error below contexts or as another error's
        // source (CLI-T007, CLI-T010) it reads that error's entry, and that
        // error decides and supplies `scope` itself
        // (`the_contexts_above_a_nested_parser_error_come_first_in_its_causes`,
        // `a_parser_error_that_is_another_errors_source_keeps_its_code_and_scope`).
        let entry = crate::parse::rdp::UnsupportedScope {
            entry: "Bogus Setting".into(),
        };
        assert!(core::error::Error::source(&entry).is_none());
    }
}
