//! Testing only, never for a product build: certificate-path validation
//! without a signature, for the x509-limbo harness (`limbo/`, TEST-T028) and
//! the NIST PKITS harness (`pkits/`, PATH-T038).
//!
//! Compiled only with the `chain-harness` feature, which no product build
//! enables: the detached `limbo/` and `pkits/` crates, the `verify_chain`
//! fuzz target and the engine's own tests do. Not a supported interface; it may change or go
//! away with the harness.
//!
//! `verify_chain` is the trust step every format runs on a signer after its
//! signature verifies (`TrustStore::verify`), with no signature, timestamp or
//! file around it: the signer checks (PATH-013, PATH-014, PATH-006 and PATH-050, the
//! required extended key usage, digitalSignature when KeyUsage is present),
//! path building over the given intermediates to a configured root, and, when
//! asked, revocation with the store's CRLs. It decodes the certificates as
//! `x509-cert` DER, as the CMS parser does for embedded certificates.
use crate::TrustStore;
use crate::domain::{ErrorCode, Stage, VerificationError};
use crate::result::CertificatePath;
use crate::verify::budget::Budget;
use alloc::vec::Vec;
use rustls_pki_types::SignatureVerificationAlgorithm;

/// The extended key usage the signer must list.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Usage {
    /// codeSigning, 1.3.6.1.5.5.7.3.3: every Authenticode format, under
    /// their rule for a signer without an extKeyUsage (PATH-007), not RDP's,
    /// which tries codeSigning too but rejects such a signer, nor
    /// MSIX/AppX's, which rejects one until PATH-T063.
    CodeSigning,
    /// serverAuth, 1.3.6.1.5.5.7.3.1: one of the usages RDP accepts.
    ServerAuth,
    /// clientAuth, 1.3.6.1.5.5.7.3.2: no format asks for it; the path checks
    /// read no usage, so it differs from serverAuth only in the signer's EKU
    /// and in the path builder's EKU check of the path, and from codeSigning
    /// also in PATH-007's rule for a signer without an extKeyUsage, which
    /// codeSigning alone takes (`check_eku_free`).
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
) -> Result<CertificatePath, VerificationError> {
    verify_chain_for(
        store,
        leaf,
        intermediates,
        usage.oid(),
        now,
        revocation,
        &crate::trust::PolicyInputs::RSSIG,
    )
}

/// The usage [`verify_chain_without_signer_usage`] asks the trust step for:
/// anyExtendedKeyUsage, 2.5.29.37.0, which no format asks for. With the
/// `chain-harness` feature, and only for this usage, the trust step does not
/// require the signer to carry an extended key usage, nor its chain to carry
/// none (PATH-007).
pub(crate) const NO_SIGNER_USAGE: &[u8] = &[85, 29, 37, 0];

/// Testing only (PATH-T038): `verify_chain` without PATH-007, for a corpus
/// whose end-entity certificates carry no extended key usage (NIST PKITS).
/// Before PATH-T054 the requirement rejected every such path before any
/// other rule was asked; `verify_chain` for codeSigning now accepts one whose
/// chain carries no extended key usage, and PATH-T061 asks whether this lift
/// is still needed. The signer's extended key usage is not read at all, so
/// the path never says lifetime signing. Every other rule of the trust step is as in
/// `verify_chain`: the signer's extension and issuer name checks, digitalSignature when it has a KeyUsage
/// (PATH-008), the path and, when asked, revocation. The path is searched
/// for anyExtendedKeyUsage, so a certificate on it that carries an extended
/// key usage must list that; the report names it in `required_eku`.
pub fn verify_chain_without_signer_usage(
    store: &TrustStore,
    leaf: &[u8],
    intermediates: &[&[u8]],
    now: u64,
    revocation: bool,
) -> Result<CertificatePath, VerificationError> {
    verify_chain_for(
        store,
        leaf,
        intermediates,
        NO_SIGNER_USAGE,
        now,
        revocation,
        &crate::trust::PolicyInputs::RSSIG,
    )
}

/// The policy inputs of RFC 5280 section 6.1.1 (c), (e), (f) and (g), which
/// rssig fixes (PATH-027) and only this harness sets: for NIST PKITS, whose
/// tests set them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyInputs {
    /// user-initial-policy-set, as dotted OIDs (`2.16.840.1.101.3.2.1.48.1`);
    /// `None` is any-policy.
    pub initial_policy_set: Option<Vec<alloc::string::String>>,
    /// initial-explicit-policy.
    pub explicit_policy: bool,
    /// initial-policy-mapping-inhibit.
    pub policy_mapping_inhibit: bool,
    /// initial-any-policy-inhibit.
    pub any_policy_inhibit: bool,
}

/// An OID's content octets from its dotted form; `None` for one that is not
/// two or more arcs, the first 0 to 2 and the second below 40 unless the
/// first is 2, or whose first two arcs together pass `u64`.
fn encoded_oid(dotted: &str) -> Option<Vec<u8>> {
    // Each arc decimal digits only, no sign and no leading zero.
    let arc = |text: &str| {
        let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
        let shortest = text == "0" || !text.starts_with('0');
        (digits && shortest)
            .then(|| text.parse::<u64>().ok())
            .flatten()
    };
    let arcs: Vec<u64> = dotted.split('.').map(arc).collect::<Option<_>>()?;
    let [first, second, ..] = arcs[..] else {
        return None;
    };
    if first > 2 || (first < 2 && second >= 40) {
        return None;
    }
    let leading = first.checked_mul(40)?.checked_add(second)?;
    let mut encoded = Vec::new();
    for arc in core::iter::once(leading).chain(arcs[2..].iter().copied()) {
        let start = encoded.len();
        let mut rest = arc;
        loop {
            encoded.insert(
                start,
                (rest & 0x7f) as u8 | if encoded.len() > start { 0x80 } else { 0 },
            );
            rest >>= 7;
            if rest == 0 {
                break;
            }
        }
    }
    Some(encoded)
}

/// Testing only (PATH-T039): [`verify_chain_without_signer_usage`] with the
/// policy inputs `inputs` in place of rssig's own. An OID of the initial set
/// that does not parse is the harness's own `configuration` error.
pub fn verify_chain_without_signer_usage_with_policy_inputs(
    store: &TrustStore,
    leaf: &[u8],
    intermediates: &[&[u8]],
    now: u64,
    revocation: bool,
    inputs: &PolicyInputs,
) -> Result<CertificatePath, VerificationError> {
    let set = inputs
        .initial_policy_set
        .as_ref()
        .map(|set| {
            set.iter()
                .map(|dotted| {
                    encoded_oid(dotted).ok_or_else(|| {
                        VerificationError::new(
                            ErrorCode::Configuration,
                            Stage::Configuration,
                            alloc::format!("not an OID: {dotted}"),
                        )
                    })
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?;
    let slices: Option<Vec<&[u8]>> = set
        .as_ref()
        .map(|set| set.iter().map(Vec::as_slice).collect());
    let policy = crate::trust::PolicyInputs {
        initial_policy_set: slices.as_deref(),
        explicit_policy: inputs.explicit_policy,
        policy_mapping_inhibit: inputs.policy_mapping_inhibit,
        any_policy_inhibit: inputs.any_policy_inhibit,
    };
    verify_chain_for(
        store,
        leaf,
        intermediates,
        NO_SIGNER_USAGE,
        now,
        revocation,
        &policy,
    )
}

/// One certificate's policy extensions, the extnValue octets of each, for
/// [`process_policies`].
#[derive(Clone, Copy, Debug, Default)]
pub struct PolicyExtensions<'a> {
    /// Whether the certificate's subject and issuer are the same name.
    pub self_issued: bool,
    pub certificate_policies: Option<&'a [u8]>,
    pub policy_mappings: Option<&'a [u8]>,
    pub policy_constraints: Option<&'a [u8]>,
    pub inhibit_any_policy: Option<&'a [u8]>,
}

/// What [`process_policies`] found: Ok, or the failure's name; and the
/// nodes the policy tree created and the steps it took.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyTreeOutcome {
    pub result: Result<(), alloc::string::String>,
    pub nodes: usize,
    pub visits: usize,
}

/// The policy tree's caps (PATH-029): at most this many nodes per tree, and
/// this many steps for the trees of one search together (one tree here).
pub const POLICY_TREE_CAPS: (usize, usize) = (
    crate::trust::policy::MAX_POLICY_NODES,
    crate::trust::policy::MAX_POLICY_VISITS,
);

/// Testing only (PATH-T039): rssig's policy processing (PATH-027) on a path
/// given as its certificates' policy extensions, the certificate the anchor
/// issued first, with `inputs`; an OID of the initial set that does not
/// parse is left out. For the `policy_tree` fuzz target.
pub fn process_policies(path: &[PolicyExtensions<'_>], inputs: &PolicyInputs) -> PolicyTreeOutcome {
    let set: Option<Vec<Vec<u8>>> = inputs.initial_policy_set.as_ref().map(|set| {
        set.iter()
            .filter_map(|dotted| encoded_oid(dotted))
            .collect()
    });
    let slices: Option<Vec<&[u8]>> = set
        .as_ref()
        .map(|set| set.iter().map(Vec::as_slice).collect());
    let policy = crate::trust::PolicyInputs {
        initial_policy_set: slices.as_deref(),
        explicit_policy: inputs.explicit_policy,
        policy_mapping_inhibit: inputs.policy_mapping_inhibit,
        any_policy_inhibit: inputs.any_policy_inhibit,
    };
    let certs: Vec<crate::trust::policy::PolicyCert<'_>> = path
        .iter()
        .map(|cert| crate::trust::policy::PolicyCert {
            self_issued: cert.self_issued,
            policies: cert.certificate_policies,
            mappings: cert.policy_mappings,
            constraints: cert.policy_constraints,
            inhibit_any_policy: cert.inhibit_any_policy,
        })
        .collect();
    let (result, nodes, visits) = crate::trust::policy::process_counted(&certs, &policy);
    PolicyTreeOutcome {
        result: result.map_err(|failure| alloc::format!("{failure:?}")),
        nodes,
        visits,
    }
}

fn verify_chain_for(
    store: &TrustStore,
    leaf: &[u8],
    intermediates: &[&[u8]],
    eku: &'static [u8],
    now: u64,
    revocation: bool,
    policy: &crate::trust::PolicyInputs<'_>,
) -> Result<CertificatePath, VerificationError> {
    let decode = |der: &[u8]| {
        crate::report::DecodedCertificate::decode(der).map_err(|e| {
            VerificationError::from_internal(
                e.into(),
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
    let verify = |budget: &Budget| {
        store.verify_with_policy(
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
                // codeSigning is the Authenticode formats' usage, and their
                // rule for a signer without an extKeyUsage (PATH-007).
                absent_eku: if eku == crate::trust::CODE_SIGNING {
                    crate::trust::AbsentEku::EkuFreeChain
                } else {
                    crate::trust::AbsentEku::Rejected
                },
            },
            budget,
            policy,
        )
    };
    // And once more, as a file is (`verify::judged_last`).
    let budget = Budget::default();
    verify(&budget)
        .and_then(|trusted| match budget.trust.reads_otherwise() {
            true => verify(&budget.for_the_last()),
            false => Ok(trusted),
        })
        .map(|trusted| trusted.path)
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
/// passes it, and `1` to `10` (or any other value, modulo 11) reject it, each
/// with another of rssig's rejections, so that their ranking is exercised;
/// every candidate passes when `verdicts` is empty. The five that carry a
/// certificate (`3`, `6` to `8` and `10`) take the first given certificate x509-cert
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
/// builders report alike (but for a `required_eku_not_found` report's
/// extKeyUsage purposes, whose `hex` webpki's error cannot give, PATH-T044;
/// rssig's report is the one returned) when they accept no path: a search's report, or the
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
    /// LIB-T017: an initial policy that is not an OID is the harness's own
    /// `configuration` error, at stage `configuration`, before any chain work.
    #[test]
    fn an_initial_policy_that_is_not_an_oid_is_a_configuration_error() {
        use crate::domain::{ErrorCode, Stage};
        let inputs = super::PolicyInputs {
            initial_policy_set: Some(alloc::vec!["not-an-oid".into()]),
            ..Default::default()
        };
        let error = super::verify_chain_without_signer_usage_with_policy_inputs(
            &crate::trust::TrustStore::default(),
            &[],
            &[],
            0,
            false,
            &inputs,
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::Configuration);
        assert_eq!(error.stage, Stage::Configuration);
    }

    /// The initial set's OIDs as the PKITS harness writes them, and the
    /// ones that are not OIDs, refused rather than read as another.
    #[test]
    fn a_dotted_oid_is_encoded_or_refused() {
        assert_eq!(
            super::encoded_oid("2.16.840.1.101.3.2.1.48.1"),
            Some(alloc::vec![
                0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x02, 0x01, 0x30, 0x01
            ])
        );
        assert_eq!(
            super::encoded_oid("1.2.128"),
            Some(alloc::vec![0x2a, 0x81, 0x00])
        );
        assert_eq!(super::encoded_oid("0.0"), Some(alloc::vec![0x00]));
        for refused in [
            "2.18446744073709551615",
            "3.1",
            "1.40",
            "1",
            "1.a",
            "",
            "1.+2",
            "1.02",
            "1.2.",
            "1.2.99999999999999999999",
        ] {
            assert_eq!(super::encoded_oid(refused), None, "{refused}");
        }
    }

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
