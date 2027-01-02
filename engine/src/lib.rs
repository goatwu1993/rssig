//! The rssig verification engine: untrusted container, script, RDP and CMS
//! parsing, and explicit Authenticode and RDP signature verification.
//!
//! The engine is pure logic over what its caller supplies: input bytes, a
//! `TrustStore`, a validation time and a `VerifyOptions` policy. It reads no
//! files, clock, environment or network and enumerates no OS roots.
//! Collaborators are injected: a `retrieval::CrlSource` for CRLs (feature
//! `retrieval`) and a `log::Logger` for diagnostics (`verify-core`). The
//! `rssig` application package supplies the defaults (the CLI, its HTTP CRL
//! source and OS root enumeration).
//!
//! Disable default features for a `no_std + alloc` parser. Enable `verify` for
//! all format verifiers, `verify-core` for the `no_std + alloc` shared verifier
//! and `retrieval` for CRL retrieval through an injected source. The `msi` and
//! `appx` features expose structural adapters requiring `std`, without
//! verification.
#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;
#[cfg(all(test, not(feature = "std")))]
extern crate std;

/// Error formatting contract: `{}` is the summary, `source()` walks the causes,
/// and `{:#}` is exactly the summary followed by each cause once. A parser
/// error that is another error's `source()` is itself a cause, with its summary.
#[cfg(test)]
pub(crate) fn assert_causes_once(error: &dyn core::error::Error, alternate: &str) {
    use alloc::string::ToString;
    let mut walked = error.to_string();
    let mut cause = error.source();
    while let Some(next) = cause {
        walked.push_str(&alloc::format!(": {next}"));
        cause = next.source();
    }
    assert_eq!(walked, alternate);
}

#[cfg(all(feature = "verify-core", feature = "appx"))]
mod appx;
#[cfg(feature = "verify-core")]
mod asked;
#[cfg(feature = "verify-core")]
mod cab;
#[cfg(feature = "verify-core")]
mod cms;
#[cfg(feature = "verify-core")]
mod crypto;
mod der;
#[cfg(feature = "verify-core")]
pub mod detail;
#[cfg(feature = "verify-core")]
pub mod domain;
mod early_time;
#[cfg(feature = "verify-core")]
pub mod format;
/// Testing only (TEST-T028, PATH-T038): chain validation for the x509-limbo
/// and NIST PKITS harnesses.
/// Exists only with the test-only `chain-harness` feature, so product builds
/// never export it. Not a supported interface.
#[cfg(all(feature = "chain-harness", feature = "verify-core"))]
#[doc(hidden)]
pub mod harness;
#[cfg(feature = "verify-core")]
pub mod inspect;
#[cfg(feature = "verify-core")]
pub mod log;
#[cfg(all(feature = "verify-core", feature = "msi"))]
mod msi;
#[cfg(feature = "verify-core")]
mod navx;
mod oid;
pub mod parse;
#[cfg(feature = "verify-core")]
mod pe;
#[cfg(feature = "verify-core")]
mod powershell;
mod quoted;
#[cfg(feature = "verify-core")]
mod rdp;
#[cfg(feature = "verify-core")]
mod report;
#[cfg(feature = "verify-core")]
mod result;
#[cfg(feature = "retrieval")]
pub mod retrieval;
mod set_order;
#[cfg(feature = "verify-core")]
mod trust;
mod universal_string;
#[cfg(feature = "verify-core")]
pub mod verify;
#[cfg(feature = "verify-core")]
mod wsh;
#[cfg(feature = "verify-core")]
pub mod x509;
mod x509_model;
#[cfg(feature = "verify-core")]
pub use domain::VerificationError;
#[cfg(feature = "verify-core")]
pub use result::{
    CertificatePath, Include, Rejection, Revocation, Signature, Timestamp, Verification,
    VerifiedSignature,
};
#[cfg(feature = "verify-core")]
pub use trust::{TrustLoadError, TrustLoadErrorCode, TrustLoadErrorKind, TrustStore};
#[cfg(feature = "verify-core")]
pub use verify::{
    RevocationPolicy, SignaturePolicy, Verifier, VerifyOptions, verify, verify_cab, verify_navx,
    verify_parsed_cab, verify_parsed_navx, verify_parsed_pe, verify_pe, verify_powershell,
    verify_powershell_xml, verify_rdp, verify_wsh,
};
#[cfg(all(test, feature = "verify"))]
mod tests;
// With `verify-core` alone the unit tests already evaluate CRLs, so the guard
// is declared here and not inside `tests`, which needs `verify`.
#[cfg(all(test, feature = "verify-core"))]
#[path = "tests/crosscheck_active.rs"]
mod crosscheck_active;
// The Rust examples of README.md, docs/library.md and docs/logging.md, run as
// doc tests (TEST-T050). Under `tests/`, so not packaged: the documents are not.
#[cfg(doctest)]
#[path = "tests/doc_examples.rs"]
mod doc_examples;

/// Whether this build runs the test-only revocation cross-check (CRL-T011).
/// Exists only with the test-only `revocation-crosscheck` feature, so product
/// builds never export it; both packages' tests assert it, and fail to
/// compile without it. Not a supported interface.
#[cfg(feature = "revocation-crosscheck")]
#[doc(hidden)]
pub const REVOCATION_CROSSCHECK: bool = cfg!(debug_assertions);

/// What the test-only revocation cross-check (CRL-T011, CRL-T100) compared.
/// Exists only with the test-only `revocation-crosscheck` feature. Not a
/// supported interface.
#[cfg(all(feature = "revocation-crosscheck", feature = "verify-core"))]
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RevocationCrosscheckCounts {
    /// Paths the cross-check compared: accepted paths, and paths rssig
    /// rejects for ambiguous issuer keys.
    pub paths: usize,
    /// Certificates webpki judged as rssig did, an unknown status denied.
    pub confirmed: usize,
    /// Certificates decided by a CRL without nextUpdate (CRL-002), which
    /// webpki cannot parse, read by webpki exactly as predicted.
    pub without_next_update: usize,
    /// Certificates decided by a CRL that names its point relative to its
    /// issuer (CRL-089), which webpki cannot parse, read by webpki exactly as
    /// predicted, its scope proved apart (CRL-010).
    pub issuer_relative_point: usize,
    /// Certificates decided by a CRL that names no point and is scoped by its
    /// role flag alone (CRL-006), which webpki cannot parse, read by webpki
    /// exactly as predicted, its scope proved apart.
    pub role_without_point: usize,
    /// Certificates decided by a CRL with a date before 1970 (CRL-071), which
    /// webpki cannot parse, read by webpki exactly as predicted.
    pub early_crl_date: usize,
    /// Certificates decided by a CRL with a value longer than webpki takes
    /// (CRL-076), read by webpki exactly as predicted.
    pub long_crl_value: usize,
    /// Certificates decided by a v1 CRL or one without extensions (CRL-077),
    /// read by webpki exactly as predicted.
    pub without_crl_extensions: usize,
    /// Certificates decided by a CRL whose issuer matches theirs only under
    /// CRL-041's comparison, where webpki found no CRL, as
    /// predicted.
    pub issuer_encoding: usize,
    /// Certificates a removeFromCRL listing releases (CRL-016), which webpki
    /// revoked, as predicted.
    pub remove_from_crl: usize,
    /// Certificates at or above one whose issuer is spelled otherwise than
    /// the subject of the certificate above it (PATH-037), where webpki,
    /// which finds an issuer by its exact bytes, found none, as predicted.
    pub issuer_name_spelling: usize,
    /// Certificates at or above an issuer whose pathLenConstraint webpki finds
    /// exceeded by self-issued issuers, which rssig exempts (PATH-004), as
    /// predicted.
    pub path_length: usize,
    /// Certificates of a path whose signer is a CA (PATH-003), which webpki
    /// refused, as predicted.
    pub ca_signer: usize,
    /// Certificates decided by a partition whose scope rssig matches by a
    /// name webpki does not compare (CRL-010, CRL-009), where webpki found no
    /// authoritative CRL, as predicted.
    pub scope_name: usize,
    /// Certificates decided by a CRL that another certified key of their
    /// issuer signed (CRL-007), whose signature webpki, which has the path
    /// issuer's key alone, refused, as predicted.
    pub another_key: usize,
    /// Timestamped signers whose listings are dated after the signing time,
    /// and TSAs whose listings are dated after their token's time, for a
    /// reason that states no compromise (for a TSA, RFC 3161's four,
    /// unspecified included) (TIME-015, TIME-017), which webpki
    /// revoked, as predicted.
    pub revoked_after_signing: usize,
    /// Paths not compared because webpki cannot read one of their
    /// certificates (PATH-020, PATH-027, PATH-045: predicted differences of the path
    /// differential).
    pub unreadable_paths: usize,
    /// Of `paths`, those rssig rejects for issuers of one name with keys their
    /// CRLs do not tell apart, where webpki cannot pair the CRLs (a predicted
    /// difference, a scoped CRL, or no two such issuers written in the same
    /// bytes) and so shows no failure, or ends in a failure of another path
    /// that outranks the CRL's.
    pub unconfirmed_rejections: usize,
}

/// What the test-only revocation cross-check has compared in this process;
/// all zero where it is compiled out (without debug assertions). Exists only
/// with the test-only `revocation-crosscheck` feature. Not a supported
/// interface.
#[cfg(all(feature = "revocation-crosscheck", feature = "verify-core"))]
#[doc(hidden)]
pub fn revocation_crosscheck_counts() -> RevocationCrosscheckCounts {
    #[cfg(debug_assertions)]
    return trust::crosscheck_counts();
    #[cfg(not(debug_assertions))]
    RevocationCrosscheckCounts::default()
}

/// What the test-only revocation cross-check has compared on this thread;
/// all zero where it is compiled out (without debug assertions). Exists only
/// with the test-only `revocation-crosscheck` feature and `std`. Not a
/// supported interface.
#[cfg(all(
    feature = "revocation-crosscheck",
    feature = "verify-core",
    feature = "std"
))]
#[doc(hidden)]
pub fn revocation_crosscheck_thread_counts() -> RevocationCrosscheckCounts {
    #[cfg(debug_assertions)]
    return trust::crosscheck_thread_counts();
    #[cfg(not(debug_assertions))]
    RevocationCrosscheckCounts::default()
}

/// Whether this build runs the test-only path differential (PATH-T028):
/// webpki beside rssig's own path builder, the one production uses
/// (PATH-T029), on every search and every root loaded, panicking on any
/// difference. Exists only with the test-only `path-differential` feature, so
/// product builds never export it; both packages' tests assert it, and fail
/// to compile without it. Not a supported interface.
#[cfg(feature = "path-differential")]
#[doc(hidden)]
pub const PATH_DIFFERENTIAL: bool = true;

/// What the test-only path differential (PATH-T028) counts: roots as they
/// were loaded, signers, root sets, and searches accepted or rejected. Exists only with the test-only `path-differential` feature. Not a
/// supported interface.
#[cfg(all(feature = "path-differential", feature = "verify-core"))]
#[doc(hidden)]
pub use trust::differential::Counts as PathDifferentialCounts;

/// What the test-only path differential (PATH-T028) has compared in this
/// process. Exists only with the test-only `path-differential` feature. Not
/// a supported interface.
#[cfg(all(feature = "path-differential", feature = "verify-core"))]
#[doc(hidden)]
pub fn path_differential_counts() -> PathDifferentialCounts {
    trust::differential::counts()
}

/// What the test-only path differential (PATH-T028) has compared on this
/// thread: a caller that verifies on its own thread reads what its own
/// verifications compared. Exists only with the test-only
/// `path-differential` feature and `std`. Not a supported interface.
#[cfg(all(
    feature = "path-differential",
    feature = "verify-core",
    feature = "std"
))]
#[doc(hidden)]
pub fn path_differential_thread_counts() -> PathDifferentialCounts {
    trust::differential::thread_counts()
}

/// Whether this build runs the test-only CRL differential (CRL-T093): webpki
/// beside rssig's own CRL reader on every CRL it reads, panicking on any
/// difference. Exists only with the test-only `crl-differential` feature, so
/// product builds never export it. Not a supported interface.
#[cfg(feature = "crl-differential")]
#[doc(hidden)]
pub const CRL_DIFFERENTIAL: bool = true;

/// What the test-only CRL differential (CRL-T093) counts: CRLs both readers
/// admitted, and CRLs both rejected alike. Exists only with the test-only
/// `crl-differential` feature. Not a supported interface.
#[cfg(all(feature = "crl-differential", feature = "verify-core"))]
#[doc(hidden)]
pub use trust::CrlDifferentialCounts;

/// What the test-only CRL differential (CRL-T093) has compared in this
/// process. Exists only with the test-only `crl-differential` feature. Not a
/// supported interface.
#[cfg(all(feature = "crl-differential", feature = "verify-core"))]
#[doc(hidden)]
pub fn crl_differential_counts() -> CrlDifferentialCounts {
    trust::crl_differential_counts()
}

/// What the test-only CRL differential (CRL-T093) has compared on this
/// thread. Exists only with the test-only `crl-differential` feature and
/// `std`. Not a supported interface.
#[cfg(all(feature = "crl-differential", feature = "verify-core", feature = "std"))]
#[doc(hidden)]
pub fn crl_differential_thread_counts() -> CrlDifferentialCounts {
    trust::crl_differential_thread_counts()
}

/// Reads `der` with rssig's CRL reader and webpki's, as it is and, when it
/// decodes as a CRL without nextUpdate, as the reader judges it (its stand-in
/// copy), and panics on any difference but the CRL differential's one
/// predicted difference. Exists only with the test-only
/// `crl-differential` feature, for the `compare_crls` fuzz target. Not a
/// supported interface.
#[cfg(all(feature = "crl-differential", feature = "verify-core"))]
#[doc(hidden)]
pub fn fuzz_compare_crls(der: &[u8]) {
    trust::compare_crls(der);
}

/// Reads `publisher` as an MSIX/AppX manifest Publisher under each schema's
/// keywords and panics if a reading disagrees with the comparison's, or if
/// what reads holds a backslash or passes 8192 characters. Exists only with the fuzzing-only
/// `fuzzing` feature, for the `parse_appx_publisher` fuzz target. Not a
/// supported interface.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_appx_publisher(publisher: &str) {
    parse::appx::check_publisher(publisher);
}

/// Panics unless format detection's single-pass marker scan finds what the
/// per-marker scans it replaced found, and detection without a filename
/// classifies as they did (LIMIT-T014). Exists only with the fuzzing-only
/// `fuzzing` feature, for the `detect_markers` fuzz target. Not a supported
/// interface.
#[cfg(all(feature = "fuzzing", feature = "verify-core"))]
#[doc(hidden)]
pub fn fuzz_detect_markers(bytes: &[u8]) {
    format::oracle::check(bytes);
}

/// Panics unless the steps rssig counts before it lets the XML parser read
/// `text` (APPX-015, WSH-010) are, under any limit, all of them or more than the
/// limit, and at least what the parser compared; for text over the limit, or that the
/// parser refuses, the first alone. Exists only with the fuzzing-only `fuzzing` feature, for the
/// `xml_steps` fuzz target. Not a supported interface.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_xml_steps(text: &str) {
    parse::xml::oracle::check(text);
}

/// TSA-006's matcher of a TSTInfo `tsa` name (`check_tsa_name`) on a `tsa`
/// field and a TSA certificate built around `subject` (a DER Name) and one
/// subjectAltName extension per entry of `alt_names`, each its extension
/// value, decodable or not: `None` when no certificate can carry them
/// (`subject` does not decode as a Name, or an entry is longer than the `der`
/// crate encodes, 256 MiB), otherwise the matcher's result as the verifier
/// reports it. Exists only with the fuzzing-only `fuzzing` feature, for the
/// `match_tsa_name` fuzz target (TSA-T005), which reaches the matcher without
/// a signed token. Not a supported interface.
#[cfg(all(feature = "fuzzing", feature = "verify-core"))]
#[doc(hidden)]
pub fn fuzz_tsa_name(
    field: &[u8],
    subject: &[u8],
    alt_names: &[&[u8]],
) -> Option<Result<(), VerificationError>> {
    verify::timestamp::fuzz_tsa_name(field, subject, alt_names)
}

/// CMS-023's reader of a cmsAlgorithmProtect value, on a digest and a
/// signature AlgorithmIdentifier and then the value: panics unless the value
/// that RFC 6211 makes of the two algorithms names them. Exists only with the
/// fuzzing-only `fuzzing` feature, for the `match_algorithm_protect` fuzz target,
/// which reaches the reader without a signature. Not a supported interface.
#[cfg(all(feature = "fuzzing", feature = "verify-core"))]
#[doc(hidden)]
pub fn fuzz_algorithm_protection(input: &[u8]) {
    let _ = cms::fuzz_algorithm_protection(input);
}

/// TSA-011's reader of a signingCertificate or signingCertificateV2 value, on a
/// Name and then the value: panics unless the value that RFC 5035 makes of a
/// certificate of that subject and issuer names it. Exists only with the
/// fuzzing-only `fuzzing` feature, for the `match_signing_certificate` fuzz
/// target, which reaches the reader without a signature. Not a supported
/// interface.
#[cfg(all(feature = "fuzzing", feature = "verify-core"))]
#[doc(hidden)]
pub fn fuzz_signing_certificate(input: &[u8]) {
    let _ = verify::timestamp::fuzz_signing_certificate(input);
}

/// Panics unless the engine reads `der`, taken for each kind of encoding that
/// holds a distinguished name (a certificate, a CRL, a Name, a GeneralName and
/// the extensions that hold names), the same with the attributes of each RDN
/// put in DER order as it was written, one value or one error at one octet, and
/// is given each RDN in that order; and unless each such extension, and a
/// policyMappings, is judged one element at a time as it is decoded whole
/// (LIMIT-T061); and unless an issuingDistributionPoint and an
/// authorityKeyIdentifier read one name at a time are as decoded whole
/// (LIMIT-T054); and unless x509-cert reads the same but for an OID (PATH-033).
/// An extension that holds a UniversalString is compared with what
/// its copy of stand-in tags decodes as, and a GeneralName or an
/// authorityKeyIdentifier that does is not compared (PATH-034).
/// Over 8 KiB nothing is read, as x509-cert's own sort is the oracle and is
/// quadratic. Exists only with the fuzzing-only `fuzzing` feature, for the
/// `order_names` fuzz target (LIMIT-T051). Not a supported interface.
#[cfg(all(feature = "fuzzing", feature = "verify-core"))]
#[doc(hidden)]
pub fn fuzz_order_names(der: &[u8]) {
    let _ = set_order::check(der);
}

/// Panics unless rssig's own reader of an issuingDistributionPoint's, an
/// issuerAltName's and a CRL entry's certificateIssuer's names gives what
/// decoding the extension gives, for a value both read: `der` taken as each, and each
/// extension of the certificate, or of the CRL and its entries, it decodes as. Exists only with the fuzzing-only `fuzzing` feature, for the
/// `written_names` fuzz target (CRL-T130). Not a supported interface.
#[cfg(all(feature = "fuzzing", feature = "verify-core"))]
#[doc(hidden)]
pub fn fuzz_written_names(der: &[u8]) {
    let _ = trust::written_names::check(der);
}

#[cfg(all(feature = "verify-core", feature = "appx"))]
pub use verify::{verify_appx, verify_parsed_appx};
#[cfg(all(feature = "verify-core", feature = "msi"))]
pub use verify::{verify_msi, verify_parsed_msi};

// Older RustCrypto errors implement Error only with std. Keep host causal
// diagnostics; preserve their Display diagnostic at the alloc-only boundary.
#[cfg(all(feature = "verify-core", feature = "std"))]
fn compat_error<E: Into<anyhow::Error>>(error: E) -> anyhow::Error {
    error.into()
}
#[cfg(all(feature = "verify-core", not(feature = "std")))]
fn compat_error<E: core::fmt::Display>(error: E) -> anyhow::Error {
    anyhow::anyhow!("{error}")
}
