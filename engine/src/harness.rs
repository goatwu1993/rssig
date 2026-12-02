//! Testing only, never for a product build: certificate-path validation
//! without a signature, for the x509-limbo harness (`limbo/`, TEST-T028).
//!
//! Compiled only with the `chain-harness` feature, which no product build
//! enables: the detached `limbo/` crate, the `verify_chain` fuzz target and
//! the engine's own tests do. Not a supported interface; it may change or go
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
    /// and in webpki's EKU check of the path.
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
                eku: usage.oid(),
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

/// The signature algorithms rssig's path builder gives webpki: RustCrypto
/// RSA PKCS#1 v1.5 with SHA-256, -384 and -512, and ECDSA P-256 and P-384.
/// A webpki baseline run with these differs from rssig in path rules only.
pub fn algorithms() -> &'static [&'static dyn SignatureVerificationAlgorithm] {
    crate::crypto::ALGORITHMS
}
