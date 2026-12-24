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

/// One signature's own result, in file order (POLICY-003).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SignatureOutcome {
    /// 0 for a primary signature, one more for each nesting level.
    pub nested_depth: usize,
    /// The position, in the same outcome list, of the signature whose
    /// nested-signature attribute carries this one; absent for a primary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<usize>,
    /// Whether this signature verified completely. The verified outcomes are,
    /// in order, the entries of `VerificationBundle::signatures`.
    pub verified: bool,
    /// Why this signature failed; absent when it verified. It never carries
    /// outcomes of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<VerificationError>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct VerificationError {
    #[serde(flatten)]
    pub problem: Box<ProblemDetails>,
    pub code: ErrorCode,
    pub stage: Stage,
    pub message: String,
    pub details: BTreeMap<String, Value>,
    pub causes: Vec<String>,
    /// The signature policy, when this error is a signature's failure
    /// (POLICY-004); absent for a fatal error or one before any signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_policy: Option<SignaturePolicy>,
    /// Every signature checked before verification stopped, with its own
    /// outcome; present exactly when `signature_policy` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_outcomes: Option<Vec<SignatureOutcome>>,
    /// What the engine reads of this error, never written and absent from
    /// one read back from JSON.
    #[serde(skip)]
    pub(crate) carried: Option<Arc<Carried>>,
}

/// The most octets of DER of a subject that is written in full where an error
/// names a certificate (PATH-042).
const NAMED_SUBJECT: u32 = 1024;

/// A certificate as an error names it in `details` (PATH-042) and as a
/// `path` names each certificate of a path (CLI-T021): which one it is, and
/// nothing else of it. [`VerificationError::certificate_der`] gives the
/// bytes of one an error names, and the report beside a `path`
/// (`trust.chain`) those of one it names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct NamedCertificate {
    /// SHA-256 of the bytes the certificate was decoded from, in lowercase hex
    /// (PATH-031).
    pub sha256: String,
    /// The subject, as `CertificateReport::subject.display` writes it; left
    /// out when its DER is over 1,024 octets, never cut. The paths of one
    /// verification share the text of a root they end at and of a
    /// certificate of one SignedData they pass through, as they share its
    /// report (LIMIT-T039); a name read back from JSON holds its own.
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
    /// `certificate` by the digest `report`, its own, gives, which is of the
    /// same bytes: a configured root's, which no check has hashed.
    pub(crate) fn of_reported(
        certificate: &DecodedCertificate,
        report: &CertificateReport,
    ) -> Self {
        Self::by(certificate, &report.sha256)
    }
    fn by(certificate: &DecodedCertificate, sha256: &str) -> Self {
        use ::der::Encode;
        // A decoded Name encodes; one that did not would be left out.
        let length = certificate.tbs_certificate.subject.encoded_len();
        let length = length.map_or(u32::MAX, u32::from);
        let short = length <= NAMED_SUBJECT;
        Self {
            sha256: sha256.into(),
            subject: short.then(|| certificate.subject()),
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
    /// Whether the signer has the lifetime-signing EKU.
    lifetime_signing: bool,
}

/// Each list as its count: the octets are the certificates'.
impl fmt::Debug for Carried {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Carried")
            .field("asked", &self.asked.each_ref().map(Vec::len))
            .field("certificate", &self.certificate.is_some())
            .field("lifetime_signing", &self.lifetime_signing)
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
            signature_policy: None,
            signature_outcomes: None,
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
    /// `details.certificate` (PATH-042) and for [`Self::certificate_der`]: the
    /// one place that writes either.
    pub(crate) fn about(mut self, certificate: &DecodedCertificate) -> Self {
        self.carry().certificate = Some(AskedCertificate::of(certificate));
        self.detail("certificate", NamedCertificate::of(certificate))
    }
    /// The DER of the certificate whose SHA-256 is `sha256`, 64 lowercase hex
    /// digits, when `details.certificate` or one of the lists
    /// `certificates_without_crl`, `certificates_with_expired_crl` and
    /// `certificates_with_replaceable_crl` names it by that digest.
    /// [`x509::Certificate::from_der`](crate::x509::Certificate::from_der)
    /// reads its fields.
    ///
    /// The bytes are the file's, as it holds them (PATH-031): untrusted, and no
    /// more than evidence of what was rejected. `None` for any other digest,
    /// one that only `certificate_sha256` or `affected_certificate` gives
    /// included, and for every digest when the error was read back from JSON,
    /// which holds no certificate. An error does not look into another:
    /// each of `signature_outcomes` has its own.
    pub fn certificate_der(&self, sha256: &str) -> Option<&[u8]> {
        let carried = self.carried.as_ref()?;
        let listed = carried.asked.iter().flatten();
        listed
            .chain(&carried.certificate)
            .find(|certificate| certificate.sha256() == sha256)
            .map(|certificate| &**certificate.der())
    }
    /// Each certificate this error names and holds, the one it is about
    /// first, then those of each of its lists in turn, a list's in its own
    /// order. One that two of them name comes twice.
    pub(crate) fn held_certificates(&self) -> impl Iterator<Item = &AskedCertificate> {
        self.carried.iter().flat_map(|carried| {
            let listed = carried.asked.iter().flatten();
            carried.certificate.iter().chain(listed)
        })
    }
    /// Say that the signer has the lifetime-signing EKU (TIME-013), in
    /// `details` and for [`Self::is_of_a_lifetime_signer`]: the one place that
    /// writes either.
    pub(crate) fn of_a_lifetime_signer(mut self) -> Self {
        self.carry().lifetime_signing = true;
        self.detail("lifetime_signing", true)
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
    /// code and stage of its kind (CLI candidate rule `typed-layer`). A typed layer is a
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
        Self::from_chain(&error, code, stage, Vec::new(), None, None)
    }

    /// `causes` holds the messages of the entries above `error`. They come
    /// first, then the typed layer's causes: an earlier conversion's, or its
    /// message when none did (a `VerificationError` has no source, so it ends
    /// the chain), or a parser error's own. The summary of the parser error
    /// that decides is not a cause, as when it is converted directly.
    /// `scope` is an unsupported RDP signscope parser error's `details.scope`,
    /// and `entry` a duplicate WIN_CERTIFICATE's `details.entry` (PE-008),
    /// each added only when its own kind decides.
    fn from_chain(
        error: &anyhow::Error,
        code: ErrorCode,
        stage: Stage,
        mut causes: Vec<String>,
        scope: Option<&str>,
        entry: Option<usize>,
    ) -> Self {
        if let Some(typed) = Self::typed_chain(error, &mut causes) {
            return typed;
        }
        // No typed layer: `typed_chain` left every entry's message in `causes`.
        let mut result = Self::new(code, stage, format!("{error:#}"));
        result.causes = causes;
        if let Some(scope) = scope {
            result = result.detail("scope", scope);
        }
        result.detail_if_some("entry", entry)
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
                    causes.push(typed.message.clone());
                } else {
                    causes.append(&mut typed.causes);
                }
                typed.causes = core::mem::take(causes);
                return Some(typed);
            }
            // Over a limit, not malformed, whoever asked for the certificate:
            // a code no policy sets aside (PATH-041).
            if let Some(CertificateError::Limit(limit)) = cause.downcast_ref() {
                causes.push(limit.to_string());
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
            causes.push(cause.to_string());
        }
        // Its source is its own chain, which converting it walks.
        parser.map(|(_, parser)| Self::from_parser(parser, core::mem::take(causes)))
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
            ErrorKind::MalformedCms | ErrorKind::InspectionLimit => {
                (ErrorCode::MalformedCms, Stage::Cms)
            }
        };
        let scope = (error.kind() == ErrorKind::UnsupportedRdpScope)
            .then(|| error.rdp_scope_entry())
            .flatten();
        let entry = (error.kind() == ErrorKind::DuplicateCertificateEntry)
            .then(|| error.duplicate_certificate_entry())
            .flatten();
        Self::from_chain(&error.inner, code, stage, causes, scope, entry)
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
    /// `raw_value_hex` holds it either way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// The value's ASN.1 tag, named as `docs/compatibility.md`
    /// ("ASN.1 tags") defines: `utf8_string`, `printable_string`,
    /// `context_specific_0` and so on, never a library's `Debug` text.
    pub asn1_tag: String,
    pub raw_value_hex: String,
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
    pub value_der_hex: String,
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
    /// SHA-256 of `der_hex`'s bytes.
    pub sha256: String,
    /// The bytes the certificate was decoded from, as the input holds them
    /// (PATH-031), not the decoded certificate encoded again.
    pub der_hex: String,
    pub serial_number: String,
    pub version: u8,
    pub subject: DistinguishedName,
    pub issuer: DistinguishedName,
    pub not_before: u64,
    pub not_after: u64,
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
/// length and SHA-256, so that a failure does not grow with the CRL. A CRL's
/// extension is short up to 256 octets, an entry's up to 32.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FailureExtensionReport {
    pub oid: String,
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
    /// The entry's revocationDate, in seconds since the Unix epoch.
    pub revocation_time: u64,
    /// The entry's first three extensions, in its order: as many as RFC 5280
    /// and RFC 3280 define for an entry of a CRL rssig reads (reasonCode,
    /// invalidityDate, holdInstructionCode).
    pub extensions: Vec<FailureExtensionReport>,
    /// How many more extensions the entry has; left out when there is none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions_omitted: Option<u64>,
}
/// A CRL as a failure names it, in an error's `details.crl` or its
/// `unusable_crl`'s (CRL-065): [`CrlReport`] with every part that grows with
/// the CRL bounded. One with nothing over a bound is the same JSON as the
/// `CrlReport` of the CRL without its `pem`, which a failure never holds;
/// the CRL is the one of that `sha256` in a result's `crls`, which are never
/// cut.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FailureCrlReport {
    /// SHA-256 of the CRL's DER.
    pub sha256: String,
    /// Left out when its DER is over 256 octets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<DistinguishedName>,
    /// How many octets of DER the issuer's Name has in the CRL, when `issuer`
    /// is left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_length: Option<u64>,
    /// SHA-256 of those octets, when `issuer` is left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_sha256: Option<String>,
    pub this_update: u64,
    /// Left out for a CRL without nextUpdate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_update: Option<u64>,
    pub signature_algorithm: OidReport,
    pub role: CrlRole,
    /// The CRL's own first eight extensions, in its order.
    pub extensions: Vec<FailureExtensionReport>,
    /// How many more extensions the CRL has; left out when there is none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions_omitted: Option<u64>,
}
/// A CRL in a result's `crls`, by its digest and header (CRL-065): which CRL
/// it is, without its entries, and with its octets only as the `pem`
/// [`VerificationBundle::include_crls`] adds. A failure names one as a
/// [`FailureCrlReport`].
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CrlReport {
    /// SHA-256 of the CRL's DER.
    pub sha256: String,
    pub issuer: DistinguishedName,
    pub this_update: u64,
    /// Left out for a CRL without nextUpdate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_update: Option<u64>,
    pub signature_algorithm: OidReport,
    /// A supplied artifact is not necessarily selected by path validation.
    pub role: CrlRole,
    /// The CRL's own extensions, not its entries'.
    pub extensions: Vec<ExtensionReport>,
    /// The CRL as a PEM `X509 CRL` block, written only when asked for
    /// ([`VerificationBundle::include_crls`], CLI-T021).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pem: Option<String>,
    /// The CRL's DER, shared with the trust store that held it: what
    /// [`VerificationBundle::include_crls`] writes. A report read back from
    /// JSON has none.
    #[serde(skip)]
    pub(crate) der: HeldDer,
}
/// Encodings a report holds for [`VerificationBundle::include_certificates`]
/// and [`VerificationBundle::include_crls`], shared with what decoded them
/// and never written. A report read back from JSON holds none.
#[derive(Clone, Default)]
pub(crate) struct HeldDer(pub(crate) Vec<Arc<[u8]>>);

/// How many encodings: the octets are a certificate's or a CRL's.
impl fmt::Debug for HeldDer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HeldDer({})", self.0.len())
    }
}
/// What a CRL in a result's `crls` is for (LIB-T016).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CrlRole {
    /// Held by the trust store; not necessarily selected by path validation.
    #[serde(rename = "supplied")]
    Supplied,
}
impl CrlRole {
    /// The name the JSON result writes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Supplied => "supplied",
        }
    }
}
impl fmt::Display for CrlRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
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
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RevocationReport {
    pub status: RevocationStatus,
    /// How the status was decided (`crl`); left out when revocation was not
    /// checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<RevocationMethod>,
    /// Each certificate on the selected chain whose status a CRL without
    /// nextUpdate decided, in chain order, signer first (CRL-002); left out
    /// when there is none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decided_without_next_update: Vec<DecidedWithoutNextUpdate>,
    /// Each certificate of the selected chain, the timestamped signer only
    /// (in a timestamp's report, the TSA, against its token's time,
    /// TIME-017), whose CRL listing did not revoke it because it is dated
    /// after the signing time for a reason that states no compromise (for a
    /// TSA, RFC 3161's four, unspecified included) (TIME-015, TIME-016); left
    /// out when there is none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked_after_signing: Vec<RevokedAfterSigning>,
}
/// A certificate whose revocation status a CRL without nextUpdate decided.
/// Such a CRL claims no expiry, so it is current however old it is (CRL-002);
/// this names where the result relied on one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DecidedWithoutNextUpdate {
    /// SHA-256 of the certificate's DER, as its report's `sha256`: the bytes
    /// it was decoded from (PATH-031, CRL-T109).
    pub certificate_sha256: String,
    /// SHA-256 of the deciding CRL's DER, as its report's `sha256`.
    pub crl_sha256: String,
}
/// A CRL listing that did not revoke a timestamped signer because it is
/// dated after the signing time, for a reason that states the key was not
/// compromised (TIME-015), or a TSA's own certificate because it is dated
/// after its token's time (TIME-017, in a timestamp's trust report). The
/// result names it so that accepting a listed certificate is never silent
/// (TIME-016).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RevokedAfterSigning {
    /// SHA-256 of the certificate's DER, as its report's `sha256`.
    pub certificate_sha256: String,
    /// SHA-256 of the DER of the CRL whose listing was discounted, as its
    /// report's `sha256`.
    pub crl_sha256: String,
    /// The listing's revocationDate, in seconds since the Unix epoch.
    pub revocation_time: u64,
    /// The listing's invalidityDate, in seconds since the Unix epoch, when
    /// it has one: later than the signing time too (TIME-015).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalidity_time: Option<u64>,
    /// The listing's reasonCode.
    pub reason: DatedRevocationReason,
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
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TrustReport {
    /// Whole-second time at which the selected chain was validated.
    pub validation_time: u64,
    /// The signer has the lifetime-signing EKU, so its chain was validated at
    /// the validation time rather than at the timestamp.
    pub lifetime_signing: bool,
    pub required_eku: OidReport,
    /// The path, the signer or TSA first and the configured root last. The
    /// first is the report `certificate` holds, and the paths of one
    /// verification share the report of a root they end at and of a
    /// certificate of one SignedData they pass through (LIMIT-T039); a
    /// deserialized report holds its own.
    pub chain: Vec<Arc<CertificateReport>>,
    pub revocation: RevocationReport,
}
/// A certificate a result holds whole because it was asked to
/// ([`VerificationBundle::include_certificates`], CLI-T021).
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
/// The form of a verified timestamp (`TimestampReport::kind`, LIB-T016).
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
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TimestampReport {
    /// Exact decimal digits after the seconds, without a leading decimal point.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fractional_seconds: Option<String>,
    pub kind: TimestampKind,
    pub signing_time: u64,
    /// The TSA's certificate, shared with `trust.chain`, whose first it is.
    /// Several signers of an RDP signature may be timestamped with one
    /// certificate of its SignedData; they share its report (LIMIT-T039). A
    /// deserialized report holds its own.
    pub certificate: Arc<CertificateReport>,
    /// The TSA certificate's trust; left out in integrity-only verification,
    /// which validates no chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<TrustReport>,
    /// The TSA's path by subject and SHA-256, the TSA first and the
    /// configured root last: the certificates of `trust.chain`, in its
    /// order, each named as an error names one (PATH-042). Left out in
    /// integrity-only verification (CLI-T021).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path: Vec<NamedCertificate>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unverified_certificate_choices: Vec<UnverifiedCertificateChoice>,
    /// The DER of each certificate an RFC 3161 token carries, shared with
    /// the decoded certificates: what
    /// [`VerificationBundle::include_certificates`] lists of a token beyond
    /// the TSA and its path. Empty for a countersignature, whose
    /// certificates are the signature's own.
    #[serde(skip)]
    pub(crate) token_certificates: HeldDer,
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
pub struct SignatureReport {
    /// The signer certificate's subject, as `certificate.subject.display`
    /// writes it; shared as `certificate` is.
    pub subject: Arc<str>,
    pub digest_algorithm: DigestAlgorithm,
    pub certificate_sha256: String,
    /// The verified timestamp's signing time; left out for an untimestamped
    /// signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<u64>,
    pub chain_trusted: bool,
    pub revocation_checked: bool,
    pub nested_depth: usize,
    /// The signer's certificate, shared with `trust.chain`, whose first it
    /// is. The signers of one SignedData (an RDP signature's) that name one
    /// certificate share its report (LIMIT-T039); a deserialized report holds
    /// its own.
    pub certificate: Arc<CertificateReport>,
    /// Every certificate the signature's SignedData carries, untrusted chain
    /// candidates. `certificate` and those of `trust.chain` but its last are
    /// among these reports (LIMIT-T049); the last is the configured root's
    /// own, even when the SignedData carries that root. The signers of one
    /// SignedData (an RDP signature's) share one list (LIMIT-T037); each lists
    /// it when serialized, and a deserialized report holds its own.
    pub embedded_certificates: Arc<[Arc<CertificateReport>]>,
    /// The SignedData's certificates of other forms, shared as
    /// `embedded_certificates` is.
    #[serde(default, skip_serializing_if = "<[_]>::is_empty")]
    pub unverified_certificate_choices: Arc<[UnverifiedCertificateChoice]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_digest: Option<DigestReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_digest: Option<DigestReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script_digest: Option<DigestReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extended_digest: Option<DigestReport>,
    /// Left out when the signature carries no page hashes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_hashes: Option<DigestReport>,
    /// Left out in integrity-only verification, which validates no chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<TrustReport>,
    /// The signer's path by subject and SHA-256, the signer first and the
    /// configured root last: the certificates of `trust.chain`, in its
    /// order, each named as an error names one (PATH-042). Left out in
    /// integrity-only verification (CLI-T021).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path: Vec<NamedCertificate>,
    /// Left out for an untimestamped signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_verification: Option<TimestampReport>,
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
    pub verification: Box<VerificationBundle>,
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
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct VerificationBundle {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crl_retrieval: Option<CrlRetrievalReport>,
    pub format: VerifiedFormat,
    pub validation_time: u64,
    pub file_sha256: String,
    /// The signature policy this result was verified under (POLICY-001).
    pub signature_policy: SignaturePolicy,
    /// Whether a TSA certificate's extKeyUsage had to be critical
    /// (TSA-003's critical-TSA-EKU policy, POLICY-005). False in integrity-only verification, which
    /// judges no TSA certificate.
    pub require_critical_tsa_eku: bool,
    /// Whether a legacy Authenticode countersignature could carry contentType
    /// id-data (POLICY-006, CMS-006). False for an RDP signature, to which
    /// the allowance does not apply.
    pub allow_countersignature_content_type: bool,
    /// Every signature, primary and nested, in file order, with its own
    /// outcome (POLICY-003).
    pub signature_outcomes: Vec<SignatureOutcome>,
    /// The verified signatures, in file order.
    pub signatures: Vec<SignatureReport>,
    /// Every CRL the trust store held when revocation was checked, used or
    /// not, once for the result and in the store's order, a retrieved one
    /// after the supplied; each by digest and header, with `role`
    /// `supplied` until CRL-T002 (CRL-065), and with its `pem` once
    /// [`VerificationBundle::include_crls`] was called (CLI-T021). Left out when revocation was not
    /// checked or the store held none, and always in the result of an AppX
    /// bundle's member (`appx.bundle_packages[].verification`), which was
    /// verified under the bundle's store: the bundle's result lists it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crls: Vec<CrlReport>,
    /// Each distinct certificate of the verified signatures, and of the
    /// errors of those that failed, whole, once for the result; empty, and
    /// left out, unless
    /// [`Self::include_certificates`] filled it (CLI-T021).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certificates: Vec<IncludedCertificate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rdp: Option<RdpCoverage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub appx: Option<Box<AppxReport>>,
}
/// The format a verification result is for (`VerificationBundle::format`, LIB-T016).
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
        }
    }
}
impl fmt::Display for VerifiedFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
impl VerificationBundle {
    /// List in `certificates` each distinct certificate of the result, by
    /// SHA-256 and as PEM, in the order first met: of each entry of
    /// `signatures` in turn the signer, the certificates its SignedData
    /// carries, its path with the configured root, its timestamp's signer,
    /// that path and the certificates an RFC 3161 token carries; then, of
    /// each entry of `signature_outcomes` that failed, the certificates its
    /// error names, the one it is about first; then the same of each AppX
    /// bundle member's result, whose own `certificates` stays empty.
    /// Certificates of other forms (`unverified_certificate_choices`) are
    /// not listed.
    ///
    /// A certificate is read from its report's `der_hex`, and a token's and
    /// an error's from what the verification held
    /// ([`VerificationError::certificate_der`]); a result read back from
    /// JSON holds neither. An entry `certificates` already has stays where
    /// it is, and only a certificate it lacks is added after it, the report
    /// of one already listed not being read: a second call changes nothing,
    /// and one on a result read back keeps the certificates of tokens and
    /// of errors that the result was written with.
    ///
    /// # Errors
    ///
    /// `internal_error` when the `der_hex` of a report that is read is not
    /// hexadecimal, or is not the octets its `sha256` names, which no
    /// report a verification makes is; `certificates` is then left as it
    /// was.
    pub fn include_certificates(&mut self) -> Result<(), VerificationError> {
        let kept = self.certificates.len();
        let mut listed = core::mem::take(&mut self.certificates);
        let mut seen = listed.iter().map(|held| held.sha256.clone()).collect();
        let done = self.list_certificates(&mut seen, &mut listed);
        if done.is_err() {
            listed.truncate(kept);
        }
        self.certificates = listed;
        done
    }

    fn list_certificates(
        &self,
        seen: &mut alloc::collections::BTreeSet<String>,
        listed: &mut Vec<IncludedCertificate>,
    ) -> Result<(), VerificationError> {
        for signature in &self.signatures {
            list_report(seen, listed, &signature.certificate)?;
            for certificate in signature.embedded_certificates.iter() {
                list_report(seen, listed, certificate)?;
            }
            for certificate in signature.trust.iter().flat_map(|trust| &trust.chain) {
                list_report(seen, listed, certificate)?;
            }
            if let Some(timestamp) = &signature.timestamp_verification {
                list_report(seen, listed, &timestamp.certificate)?;
                for certificate in timestamp.trust.iter().flat_map(|trust| &trust.chain) {
                    list_report(seen, listed, certificate)?;
                }
                for der in &timestamp.token_certificates.0 {
                    let sha256 = hex(&crate::crypto::Hash::Sha256.digest(der));
                    list_der(seen, listed, &sha256, der);
                }
            }
        }
        // What the error of each entry that failed names: only it holds them.
        let failed = self.signature_outcomes.iter();
        for error in failed.filter_map(|outcome| outcome.error.as_ref()) {
            for certificate in error.held_certificates() {
                list_der(seen, listed, certificate.sha256(), certificate.der());
            }
        }
        for package in self
            .appx
            .iter()
            .flat_map(|appx| appx.bundle_packages.iter().flatten())
        {
            package.verification.list_certificates(seen, listed)?;
        }
        Ok(())
    }

    /// Give each entry of `crls` that has none its CRL as PEM in `pem`. An
    /// entry that has a `pem` keeps it, so a second call writes nothing,
    /// and an entry of a result read back from JSON keeps what it has: it
    /// holds no DER. A result with no `crls` (revocation not checked, or no
    /// CRL held) gains nothing.
    pub fn include_crls(&mut self) {
        for crl in &mut self.crls {
            // Not written again: the old text would be held with the new.
            if crl.pem.is_none()
                && let Some(der) = crl.der.0.first()
            {
                crl.pem = Some(crate::x509::pem("X509 CRL", der));
            }
        }
    }
}
// Preserve convenient library indexing while returning a named domain bundle.
impl core::ops::Deref for VerificationBundle {
    type Target = [SignatureReport];
    fn deref(&self) -> &Self::Target {
        &self.signatures
    }
}
#[cfg(feature = "std")]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FileSuccess {
    pub file: std::path::PathBuf,
    /// The input path's exact bytes in lowercase hex, present only when the
    /// path is not UTF-8 (`file` then has each invalid sequence replaced by
    /// U+FFFD); reopen the input from it (CLI rule `input-names`, LIB-T024).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_hex: Option<String>,
    pub ok: bool,
    #[serde(flatten)]
    pub verification: VerificationBundle,
}
#[cfg(feature = "std")]
impl FileSuccess {
    /// A verified file: `ok` is `true`.
    pub fn new(file: std::path::PathBuf, verification: VerificationBundle) -> Self {
        Self {
            file,
            file_hex: None,
            ok: true,
            verification,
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
    pub version_der: String,
    pub content_type: String,
    /// Left out for a detached CMS (no encapsulated content).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_der: Option<String>,
    pub digest_algorithms: Vec<ParsedAlgorithmReport>,
    pub certificate_choices: Vec<ParsedCertificateChoice>,
    /// Raw, untrusted revocation choices, not validated or configured CRLs.
    pub revocation_choices_der: Vec<String>,
    /// Raw SignerInfo bodies; recursive metadata is separate in `inspection`.
    pub signer_infos_der: Vec<String>,
    /// Bounded, unauthenticated recursive inspection.
    pub inspection: ParsedCmsInspection,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ParsedAlgorithmReport {
    pub oid: String,
    pub der: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameters_der: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ParsedCertificateChoice {
    pub tag: u8,
    pub der: String,
    /// Decoded metadata for X.509 choices; left out for opaque alternatives,
    /// which remain raw DER.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<CertificateReport>,
}

#[cfg(feature = "std")]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ParseFileSuccess {
    pub file: std::path::PathBuf,
    /// The input path's exact bytes in lowercase hex, present only when the
    /// path is not UTF-8 (`file` then has each invalid sequence replaced by
    /// U+FFFD); reopen the input from it (CLI rule `input-names`, LIB-T024).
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
    /// U+FFFD); reopen the input from it (CLI rule `input-names`, LIB-T024).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_hex: Option<String>,
    pub ok: bool,
    pub error: VerificationError,
}
#[cfg(feature = "std")]
impl FileFailure {
    /// A failed file: `ok` is `false`.
    pub fn new(file: std::path::PathBuf, error: VerificationError) -> Self {
        Self {
            file,
            file_hex: None,
            ok: false,
            error,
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
pub const SCHEMA_VERSION: u32 = 1;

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
/// List the certificate `der`, whose SHA-256 is `sha256`, unless `seen` has
/// it.
fn list_der(
    seen: &mut alloc::collections::BTreeSet<String>,
    listed: &mut Vec<IncludedCertificate>,
    sha256: &str,
    der: &[u8],
) {
    if seen.insert(sha256.into()) {
        listed.push(IncludedCertificate {
            sha256: sha256.into(),
            pem: crate::x509::pem("CERTIFICATE", der),
        });
    }
}
/// List the certificate of `report` unless `seen` has its SHA-256.
fn list_report(
    seen: &mut alloc::collections::BTreeSet<String>,
    listed: &mut Vec<IncludedCertificate>,
    report: &CertificateReport,
) -> Result<(), VerificationError> {
    if seen.contains(&report.sha256) {
        return Ok(());
    }
    let refused = |message: &'static str| {
        VerificationError::new(ErrorCode::InternalError, Stage::Certificate, message)
            .detail("sha256", report.sha256.as_str())
    };
    let der = unhex(&report.der_hex)
        .ok_or_else(|| refused("a certificate report's der_hex is not hexadecimal"))?;
    // An entry's `sha256` is of the octets its `pem` holds.
    if hex(&crate::crypto::Hash::Sha256.digest(&der)) != report.sha256 {
        return Err(refused(
            "a certificate report's der_hex is not the certificate its sha256 names",
        ));
    }
    list_der(seen, listed, &report.sha256, &der);
    Ok(())
}
/// The octets `text` writes in hex, two digits a byte in either case, or
/// `None` when it is anything else. They are held in exactly their room:
/// collected through an `Option`, a vector grows by doubling.
pub(crate) fn unhex(text: &str) -> Option<Vec<u8>> {
    let digit = |byte: u8| {
        char::from(byte)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    let (pairs, odd) = text.as_bytes().as_chunks::<2>();
    if !odd.is_empty() {
        return None;
    }
    let mut octets = Vec::with_capacity(pairs.len());
    for [high, low] in pairs {
        octets.push(digit(*high)? << 4 | digit(*low)?);
    }
    Some(octets)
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
    pub der: String,
    pub children: Vec<ParsedChildInspection>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ParsedChildInspection {
    pub kind: InspectionChildKind,
    pub value_der: String,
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
    pub der: String,
    pub unix_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fractional_seconds: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ParsedTstInfo {
    pub der: String,
    pub policy: String,
    pub imprint_algorithm: ParsedAlgorithmReport,
    pub imprint: String,
    pub serial_number_der: String,
    pub parsed_time: ParsedTimeReport,
    pub optional_fields_der: Vec<String>,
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
    use alloc::{borrow::ToOwned, vec};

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
            DigestAlgorithm, DigestReport, NamedCertificate, ProblemDetails, SignatureOutcome,
            SignaturePolicy,
        };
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
            signature_policy: Some(SignaturePolicy::Any),
            signature_outcomes: Some(vec![SignatureOutcome {
                nested_depth: 1,
                parent: Some(0),
                verified: false,
                error: Some(nested),
            }]),
            carried: None,
        };
        same(&error, &error);
        same(error.clone(), error);
    }

    /// A parser error under contexts reports those contexts in front of its own
    /// causes, whether the contexts were added to an `anyhow::Error` holding it or
    /// to a `Result` carrying it; its code, stage and message are unchanged
    /// (CLI candidate rule `causes`, CLI-T005).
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
    /// stage, message and details stay the nested error's (CLI candidate rule
    /// `causes`, CLI-T007).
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
    /// parser error's own causes (CLI candidate rule `typed-layer`, CLI-T005).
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
    /// the parser error's code and stage decide (CLI candidate rule
    /// `typed-layer`).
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
    /// kind stand (CLI candidate rule `typed-layer`).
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
