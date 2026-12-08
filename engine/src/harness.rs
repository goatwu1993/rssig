//! Testing only, never for a product build: certificate-path validation
//! without a signature, for the x509-limbo harness (`limbo/`, TEST-T028) and
//! the NIST PKITS harness (`pkits/`, PATH-T038).
//!
//! Compiled only with the `chain-harness` feature, which no product build
//! enables: the detached `limbo/` and `pkits/` crates, the `verify_chain`
//! fuzz target and the engine's own tests do. Not a supported interface; it may change or go
//! away with the harness.
//!
//! [`verify_chain`] is the trust step every format runs on a signer after its
//! signature verifies (`TrustStore::verify`), with no signature, timestamp or
//! file around it: the signer checks (PATH-013, PATH-014 and PATH-006, the
//! required extended key usage, digitalSignature when KeyUsage is present),
//! path building over the given intermediates to a configured root, and, when
//! asked, revocation with the store's CRLs. It decodes the certificates as
//! `x509-cert` DER, as the CMS parser does for embedded certificates.
use crate::TrustStore;
use crate::domain::{ErrorCode, Stage, TrustReport, VerificationError};
use crate::verify::budget::Budget;
use ::der::Decode;
use alloc::vec::Vec;
use rustls_pki_types::SignatureVerificationAlgorithm;
use x509_cert::Certificate;

/// The extended key usage the signer must list.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Usage {
    /// codeSigning, 1.3.6.1.5.5.7.3.3: every Authenticode format.
    CodeSigning,
    /// serverAuth, 1.3.6.1.5.5.7.3.1: one of the usages RDP accepts.
    ServerAuth,
    /// clientAuth, 1.3.6.1.5.5.7.3.2: no format asks for it; the path checks
    /// read no usage, so it differs from the others only in the signer's EKU
    /// and in the path builder's EKU check of the path.
    ClientAuth,
}

impl Usage {
    fn oid(self) -> &'static [u8] {
        match self {
            Self::CodeSigning => crate::trust::CODE_SIGNING,
            Self::ServerAuth => &[43, 6, 1, 5, 5, 7, 3, 1],
            Self::ClientAuth => &[43, 6, 1, 5, 5, 7, 3, 2],
        }
    }
}

/// Validate `leaf`'s path through `intermediates` (untrusted candidates, in
/// any order) to a root in `store` at `now`, for `usage`, with revocation
/// against the store's CRLs when `revocation` is set. The trust step fails
/// with the error a signer with this chain gets from it; a certificate that
/// does not decode is the harness's own `invalid_certificate`, where a signed
/// file would fail earlier, in parsing its CMS.
pub fn verify_chain(
    store: &TrustStore,
    leaf: &[u8],
    intermediates: &[&[u8]],
    usage: Usage,
    now: u64,
    revocation: bool,
) -> Result<TrustReport, VerificationError> {
    verify_chain_for(store, leaf, intermediates, usage.oid(), now, revocation)
}

/// The usage [`verify_chain_without_signer_usage`] asks the trust step for:
/// anyExtendedKeyUsage, 2.5.29.37.0, which no format asks for. With the
/// `chain-harness` feature, and only for this usage, the trust step does not
/// require the signer to carry an extended key usage (PATH-007).
pub(crate) const NO_SIGNER_USAGE: &[u8] = &[85, 29, 37, 0];

/// Testing only (PATH-T038): [`verify_chain`] without PATH-007, for a corpus
/// whose end-entity certificates carry no extended key usage (NIST PKITS),
/// where the requirement would reject every path before any other rule is
/// asked. The signer's extended key usage is not read at all, so the report
/// never says lifetime signing. Every other rule of the trust step is as in
/// `verify_chain`: the signer's extension checks, digitalSignature when it has a KeyUsage
/// (PATH-008), the path and, when asked, revocation. The path is searched
/// for anyExtendedKeyUsage, so a certificate on it that carries an extended
/// key usage must list that; the report names it in `required_eku`.
pub fn verify_chain_without_signer_usage(
    store: &TrustStore,
    leaf: &[u8],
    intermediates: &[&[u8]],
    now: u64,
    revocation: bool,
) -> Result<TrustReport, VerificationError> {
    verify_chain_for(store, leaf, intermediates, NO_SIGNER_USAGE, now, revocation)
}

fn verify_chain_for(
    store: &TrustStore,
    leaf: &[u8],
    intermediates: &[&[u8]],
    eku: &'static [u8],
    now: u64,
    revocation: bool,
) -> Result<TrustReport, VerificationError> {
    let decode = |der: &[u8]| {
        Certificate::from_der(der).map_err(|e| {
            VerificationError::from_internal(
                crate::compat_error(e),
                ErrorCode::InvalidCertificate,
                Stage::Certificate,
            )
        })
    };
    let leaf = decode(leaf)?;
    let certificates = intermediates
        .iter()
        .map(|der| decode(der))
        .collect::<Result<Vec<_>, _>>()?;
    store
        .verify(
            crate::trust::ChainRequest {
                leaf: &leaf,
                certificates: &certificates,
                eku,
                signing_time: None,
                now,
                revocation,
                // Ignored for any usage but timeStamping, which no `Usage`
                // asks; a signer's chain is verified with it off.
                critical_tsa_eku: false,
            },
            &Budget::default(),
        )
        // An untyped failure is tagged as the Authenticode verifier tags its
        // trust step (`verify/authenticode.rs`), so the code matches a
        // signed file's.
        .map_err(|e| {
            VerificationError::from_internal(
                e,
                ErrorCode::CertificateChainInvalid,
                Stage::CertificateChain,
            )
        })
}

/// The signature algorithms rssig's path builder uses, and gave webpki before
/// PATH-T029: RustCrypto
/// RSA PKCS#1 v1.5 with SHA-256, -384 and -512, and ECDSA P-256 and P-384.
/// A webpki baseline run with these differs from rssig in path rules only.
pub fn algorithms() -> &'static [&'static dyn SignatureVerificationAlgorithm] {
    crate::crypto::ALGORITHMS
}

/// What one [`compare_paths`] compared besides the readings.
#[cfg(feature = "path-differential")]
pub use crate::trust::differential::Compared as PathsCompared;

/// The signature verification [`compare_paths`] gives both path builders.
#[cfg(feature = "path-differential")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Signatures {
    /// rssig's algorithms, as in production.
    Verified,
    /// The same algorithms accepting any signature, so a mutated certificate
    /// reaches the checks behind its signature. Fuzzing only.
    #[cfg(any(test, feature = "fuzzing"))]
    AnyAccepted,
}

/// Testing only (PATH-T028): run rssig's own path builder and webpki on raw
/// DER, as given, and panic on any difference: `leaf` as the signer,
/// `candidates` as the untrusted issuers in order, `roots` as the configured
/// roots in order, at `now`, for `usage`. rssig's check is not run: the i-th
/// candidate either builder offers is answered by `verdicts[i % len]`: `0`
/// passes it, and `1` to `8` (or any other value, modulo 9) reject it, each
/// with another of rssig's rejections, so that their ranking is exercised;
/// every candidate passes when `verdicts` is empty. The three that carry a
/// certificate (`6` to `8`) take the first given certificate x509-cert
/// decodes, and are `Unreadable` when none does. What was compared is
/// returned. For the `compare_paths` fuzz target.
#[cfg(feature = "path-differential")]
pub fn compare_paths(
    leaf: &[u8],
    candidates: &[&[u8]],
    roots: &[&[u8]],
    now: u64,
    usage: Usage,
    signatures: Signatures,
    verdicts: &[u8],
) -> PathsCompared {
    compare_paths_reported(leaf, candidates, roots, now, usage, signatures, verdicts).0
}

/// Testing only (PATH-T038): [`compare_paths`], with the failure the two
/// builders report alike when they accept no path: a search's report, or the
/// error reading the signer or a root (`certificate_chain_invalid`, with the
/// builder's own text). `None` when both accept. For the PKITS harness
/// (`pkits/`), which must know why a path was rejected.
#[cfg(feature = "path-differential")]
pub fn compare_paths_reported(
    leaf: &[u8],
    candidates: &[&[u8]],
    roots: &[&[u8]],
    now: u64,
    usage: Usage,
    signatures: Signatures,
    verdicts: &[u8],
) -> (PathsCompared, Option<VerificationError>) {
    let algorithms = match signatures {
        Signatures::Verified => crate::crypto::ALGORITHMS,
        #[cfg(any(test, feature = "fuzzing"))]
        Signatures::AnyAccepted => crate::crypto::ANY_SIGNATURE,
    };
    crate::trust::differential::compare_raw(
        leaf,
        candidates,
        roots,
        now,
        usage.oid(),
        algorithms,
        verdicts,
    )
}

/// What a `compare_paths` fuzz input holds, split by [`fuzz_input`].
#[cfg(all(feature = "path-differential", any(test, feature = "fuzzing")))]
#[derive(Debug, Default, PartialEq, Eq)]
struct FuzzInput<'a> {
    /// Every SEQUENCE, whole: the signer, then the candidates.
    certificates: Vec<&'a [u8]>,
    /// The content of every `[0]`: the configured roots.
    roots: Vec<&'a [u8]>,
    /// The content of the last OCTET STRING: the control octets.
    control: &'a [u8],
}

/// At most this many objects are split off a fuzz input; the rest is one
/// more object.
#[cfg(all(feature = "path-differential", any(test, feature = "fuzzing")))]
const FUZZ_OBJECTS: usize = 24;

/// Split a `compare_paths` fuzz input into DER objects by their outer length
/// (the short form, or the long form in one or two octets): at most
/// [`FUZZ_OBJECTS`], each cut short at the end of the input. What is left
/// after them, or from where a length does not read, is one more object,
/// taken whole: its tag is its first octet and its content is all of it.
/// A SEQUENCE (0x30) is a certificate, the first the signer; a `[0]` (0xa0)
/// holds a root; an OCTET STRING (0x04) holds the control octets, the last
/// one counting; any other object is ignored.
#[cfg(all(feature = "path-differential", any(test, feature = "fuzzing")))]
fn fuzz_input(mut data: &[u8]) -> FuzzInput<'_> {
    let mut objects = Vec::new();
    while data.len() >= 2 && objects.len() < FUZZ_OBJECTS {
        let (header, len) = match data[1] {
            n if n < 0x80 => (2, usize::from(n)),
            0x81 if data.len() >= 3 => (3, usize::from(data[2])),
            0x82 if data.len() >= 4 => (4, usize::from(u16::from_be_bytes([data[2], data[3]]))),
            _ => break,
        };
        let end = (header + len).min(data.len());
        objects.push((data[0], &data[..end], &data[header.min(end)..end]));
        data = &data[end..];
    }
    if let Some(&tag) = data.first() {
        objects.push((tag, data, data));
    }
    let mut input = FuzzInput::default();
    for (tag, whole, content) in objects {
        match tag {
            0x30 => input.certificates.push(whole),
            0xa0 => input.roots.push(content),
            0x04 => input.control = content,
            _ => {}
        }
    }
    input
}

/// Fuzzing only (PATH-T028): [`compare_paths`] on one fuzz input, split by
/// `fuzz_input`, at `now`. `candidates` and `roots` follow the input's own.
/// The first control octet chooses the signatures (bit 0: accept any) and
/// the usage (bits 1 and 2: 1 serverAuth, 2 clientAuth, else codeSigning);
/// the rest are the verdicts. An input with no certificate is not compared
/// (`None`).
#[cfg(all(feature = "path-differential", any(test, feature = "fuzzing")))]
pub fn compare_paths_input(
    data: &[u8],
    candidates: &[&[u8]],
    roots: &[&[u8]],
    now: u64,
) -> Option<PathsCompared> {
    let input = fuzz_input(data);
    let (signer, own) = input.certificates.split_first()?;
    let mut all_candidates = own.to_vec();
    all_candidates.extend(candidates);
    let mut all_roots = input.roots.clone();
    all_roots.extend(roots);
    let flags = input.control.first().copied().unwrap_or(0);
    let signatures = if flags & 1 == 0 {
        Signatures::Verified
    } else {
        Signatures::AnyAccepted
    };
    let usage = match (flags >> 1) & 3 {
        1 => Usage::ServerAuth,
        2 => Usage::ClientAuth,
        _ => Usage::CodeSigning,
    };
    let verdicts = input.control.get(1..).unwrap_or(&[]);
    Some(compare_paths(
        signer,
        &all_candidates,
        &all_roots,
        now,
        usage,
        signatures,
        verdicts,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// The `compare_paths` fuzz input format, as docs/fuzzing.md states it.
    #[test]
    fn a_fuzz_input_splits_into_certificates_roots_and_control() {
        let certificate = |n: u8| [0x30, 0x02, 0x02, n];
        let mut data = Vec::new();
        data.extend(certificate(1));
        data.extend([0x31, 0x00]); // ignored
        data.extend(certificate(2));
        data.extend([0xa0, 0x03, 0x30, 0x01, 0x07]); // a root
        data.extend([0x04, 0x01, 0x09]); // control, replaced below
        data.extend([0x04, 0x02, 0x01, 0x05]);
        let input = fuzz_input(&data);
        assert_eq!(
            input.certificates,
            [&certificate(1)[..], &certificate(2)[..]]
        );
        assert_eq!(input.roots, [&[0x30, 0x01, 0x07][..]]);
        assert_eq!(input.control, [0x01, 0x05]);
        // A length in one or two long-form octets.
        let mut long = vec![0x30, 0x81, 0x80];
        long.extend([0; 0x80]);
        let mut longer = vec![0x30, 0x82, 0x01, 0x00];
        longer.extend([0; 0x100]);
        let both = [long.clone(), longer.clone()].concat();
        assert_eq!(fuzz_input(&both).certificates, [&long[..], &longer[..]]);
        // An object longer than the input is cut short.
        assert_eq!(
            fuzz_input(&[0x30, 0x05, 0x01]).certificates,
            [&[0x30, 0x05, 0x01][..]]
        );
        // A length that does not read leaves the rest as one object.
        let rest = [0x30, 0x83, 0x00, 0x00, 0x01, 0x00];
        assert_eq!(fuzz_input(&rest).certificates, [&rest[..]]);
        let rest = [0xa0, 0x80, 0x30, 0x00];
        assert_eq!(fuzz_input(&rest).roots, [&rest[..]]);
        // After 24 objects, the rest is one more, whole.
        let mut many = Vec::new();
        for n in 0..30 {
            many.extend(certificate(n));
        }
        let input = fuzz_input(&many);
        assert_eq!(input.certificates.len(), FUZZ_OBJECTS + 1);
        assert_eq!(input.certificates[FUZZ_OBJECTS], &many[FUZZ_OBJECTS * 4..]);
        assert_eq!(fuzz_input(&[]), FuzzInput::default());
        assert_eq!(fuzz_input(&[0x30]).certificates, [&[0x30][..]]);
    }

    /// PATH-T038: the PKITS harness reads why a path was rejected from the
    /// report both builders give alike.
    #[test]
    fn a_comparison_reports_the_failure_both_builders_give() {
        use crate::domain::ErrorCode;
        let leaf: &[u8] = include_bytes!("../../tests/fixtures/path-leaf.der");
        let ca: &[u8] = include_bytes!("../../tests/fixtures/path-ca-good-eku.der");
        let root: &[u8] = include_bytes!("../../tests/fixtures/path-root.der");
        let run = |leaf: &[u8], candidates: &[&[u8]], now| {
            let (compared, failure) = compare_paths_reported(
                leaf,
                candidates,
                &[root],
                now,
                Usage::CodeSigning,
                Signatures::Verified,
                &[],
            );
            (compared, failure.map(|error| error.code))
        };
        let now = 1_800_000_000;
        assert_eq!(run(leaf, &[ca], now), (PathsCompared::Accepted, None));
        assert_eq!(
            run(leaf, &[], now),
            (PathsCompared::Rejected, Some(ErrorCode::UntrustedRoot))
        );
        assert_eq!(
            run(leaf, &[ca], 4_000_000_000),
            (PathsCompared::Rejected, Some(ErrorCode::CertificateExpired))
        );
        // A signer neither builder reads: no search, and the reading's error.
        assert_eq!(
            run(&[0x30, 0x00], &[ca], now),
            (
                PathsCompared::Readings,
                Some(ErrorCode::CertificateChainInvalid)
            )
        );
    }

    /// A fuzz input's control octets reach the comparison: the signature
    /// mode, the usage and the verdicts each change what is compared.
    #[test]
    fn a_fuzz_input_is_compared() {
        let leaf = include_bytes!("../../tests/fixtures/path-leaf.der");
        let ca: &[u8] = include_bytes!("../../tests/fixtures/path-ca-good-eku.der");
        let root: &[u8] = include_bytes!("../../tests/fixtures/path-root.der");
        let run = |control: &[u8]| {
            let mut data = leaf.to_vec();
            data.extend(control);
            compare_paths_input(&data, &[ca], &[root], 1_800_000_000)
        };
        let accepted = Some(PathsCompared::Accepted);
        let rejected = Some(PathsCompared::Rejected);
        assert_eq!(run(&[]), accepted);
        // Any signature: the same path.
        assert_eq!(run(&[0x04, 0x01, 0x01]), accepted);
        // serverAuth or clientAuth: the code-signing leaf's EKU fails.
        assert_eq!(run(&[0x04, 0x01, 0x02]), rejected);
        assert_eq!(run(&[0x04, 0x01, 0x04]), rejected);
        // A verdict: rssig's check revokes the path, or passes it.
        assert_eq!(run(&[0x04, 0x02, 0x00, 0x04]), rejected);
        assert_eq!(run(&[0x04, 0x02, 0x00, 0x00]), accepted);
        // No certificate, or a signer that does not read.
        assert_eq!(compare_paths_input(&[0x04, 0x00], &[ca], &[root], 0), None);
        assert_eq!(
            compare_paths_input(&[0x30, 0x00], &[ca], &[root], 0),
            Some(PathsCompared::Readings)
        );
    }
}
