//! Revocation reports and trust-store loading errors. Outside its tests this
//! module names no webpki item (CRL-T093); webpki's errors are mapped in the
//! test-only `webpki_path.rs` (`webpki_error`).
// No `unwrap`, `expect`, `panic!` or `unreachable!` outside tests, as in
// `domain.rs` (LIB-T023): this module builds revocation errors.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable
    )
)]
use crate::domain::{ErrorCode, Stage, VerificationError};

/// The webpki boundary (CRL-T093): this module's tests compare with webpki,
/// its code outside tests names no webpki item (`boundary_tests`).
#[cfg(not(test))]
mod webpki {}

/// A revocation failure rssig reports with the code and stage webpki's own
/// revocation check gave the error it stood for, from when webpki also
/// checked revocation (CRL-T083), and a message in words (LIB-T021): written
/// out since CRL-T093 (`webpki_error`, in `webpki_path.rs`, gives the same
/// report, which `each_revocation_failure_reports_as_webpki_did` checks).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RevocationFailure {
    /// The certificate is listed (`CertRevoked`).
    Revoked,
    /// The CRL's signature does not verify under its issuer's key
    /// (`InvalidCrlSignatureForPublicKey`).
    InvalidCrlSignature,
    /// The CRL's issuer lacks cRLSign (`IssuerNotCrlSigner`).
    IssuerNotCrlSigner,
}

impl RevocationFailure {
    /// The report: at the revocation stage, the failure in words (LIB-T021).
    /// The code names the failure alone, so there is no `details.reason`.
    pub(super) fn report(self) -> VerificationError {
        let (code, text) = match self {
            Self::Revoked => (
                ErrorCode::CertificateRevoked,
                "a certificate in the path is revoked",
            ),
            Self::InvalidCrlSignature => (
                ErrorCode::InvalidCrlSignature,
                "a CRL's signature does not verify under its issuer's public key",
            ),
            Self::IssuerNotCrlSigner => (
                ErrorCode::InvalidKeyUsage,
                "a CRL's issuer does not have the cRLSign key usage",
            ),
        };
        VerificationError::new(
            code,
            Stage::Revocation,
            alloc::format!("certificate chain validation failed: {text}"),
        )
    }
}

/// Stable input category for a trust-store loading failure, not a trust verdict.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum TrustLoadErrorKind {
    Roots,
    Crl,
    SystemRoots,
}

/// Stable loading failure reason. None of these codes is a trust verdict.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum TrustLoadErrorCode {
    EmptyInput,
    InvalidEncoding,
    /// A root over a limit of its own (PATH-041), which is not decoded.
    LimitExceeded,
    UnsupportedAnchor,
    NativeEnumeration,
}

/// Loading diagnostics with a typed category and the original causal chain.
#[derive(Debug)]
pub struct TrustLoadError {
    kind: TrustLoadErrorKind,
    code: TrustLoadErrorCode,
    entry_index: Option<usize>,
    inner: Option<anyhow::Error>,
    /// Whether it is a CRL refused for a VisibleString in its issuer
    /// (PATH-051).
    #[cfg_attr(not(feature = "retrieval"), allow(dead_code))]
    pub(crate) of_a_visible_string: bool,
}
impl TrustLoadError {
    pub(crate) fn new(
        kind: TrustLoadErrorKind,
        code: TrustLoadErrorCode,
        entry_index: Option<usize>,
        inner: Option<anyhow::Error>,
    ) -> Self {
        Self {
            kind,
            code,
            entry_index,
            inner,
            of_a_visible_string: false,
        }
    }
    pub fn kind(&self) -> TrustLoadErrorKind {
        self.kind
    }
    pub fn code(&self) -> TrustLoadErrorCode {
        self.code
    }
    /// One-based DER object / PEM block / native certificate position, if applicable.
    pub fn entry_index(&self) -> Option<usize> {
        self.entry_index
    }
}
/// `{}` names what failed from the typed kind, code and entry; `{:#}` adds the
/// whole causal chain. `source()` is that chain, so a reporter walking sources
/// prints each cause once.
impl core::fmt::Display for TrustLoadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        use TrustLoadErrorCode as C;
        use TrustLoadErrorKind as K;
        f.write_str(match (self.code, self.kind) {
            (C::EmptyInput, K::SystemRoots) => "empty system root store",
            (C::EmptyInput, _) => "empty trust input",
            (C::InvalidEncoding, K::Roots) => "invalid root encoding",
            (C::InvalidEncoding, K::Crl) => "invalid CRL encoding",
            (C::InvalidEncoding, K::SystemRoots) => "invalid system root encoding",
            (C::LimitExceeded, K::SystemRoots) => "system root over a limit",
            (C::LimitExceeded, _) => "root over a limit",
            (C::UnsupportedAnchor, _) => "unsupported trust anchor",
            (C::NativeEnumeration, _) => "system root enumeration failed",
        })?;
        if let Some(index) = self.entry_index {
            // Native positions come from the OS store, not the caller's input.
            let source = match self.kind {
                K::SystemRoots => "system root store",
                K::Roots | K::Crl => "trust input",
            };
            write!(f, " in {source} entry {index}")?;
        }
        if let (true, Some(inner)) = (f.alternate(), &self.inner) {
            write!(f, ": {inner:#}")?;
        }
        Ok(())
    }
}
impl core::error::Error for TrustLoadError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        self.inner.as_ref().map(|inner| {
            let inner: &(dyn core::error::Error + 'static) = inner.as_ref();
            inner
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each revocation failure's code, stage, message and details: the code
    /// and stage as `main` reported them before CRL-T083 (`webpki_error` on
    /// webpki's error), the message in words (LIB-T021).
    #[test]
    fn each_revocation_failure_keeps_its_report() {
        for (failure, code, message) in [
            (
                RevocationFailure::Revoked,
                ErrorCode::CertificateRevoked,
                "certificate chain validation failed: a certificate in the path is revoked",
            ),
            (
                RevocationFailure::InvalidCrlSignature,
                ErrorCode::InvalidCrlSignature,
                "certificate chain validation failed: a CRL's signature does not verify under its issuer's public key",
            ),
            (
                RevocationFailure::IssuerNotCrlSigner,
                ErrorCode::InvalidKeyUsage,
                "certificate chain validation failed: a CRL's issuer does not have the cRLSign key usage",
            ),
        ] {
            let report = failure.report();
            assert_eq!(report.code, code, "{failure:?}");
            assert_eq!(report.stage, Stage::Revocation, "{failure:?}");
            assert_eq!(report.message, message, "{failure:?}");
            assert!(report.details().is_empty(), "{failure:?}");
        }
    }

    /// CRL-T093: each revocation failure's report, written out, is the one
    /// `webpki_error` gives the webpki error it stands for, as production
    /// reported it before.
    #[test]
    fn each_revocation_failure_reports_as_webpki_did() {
        for (failure, error) in [
            (RevocationFailure::Revoked, webpki::Error::CertRevoked),
            (
                RevocationFailure::InvalidCrlSignature,
                webpki::Error::InvalidCrlSignatureForPublicKey,
            ),
            (
                RevocationFailure::IssuerNotCrlSigner,
                webpki::Error::IssuerNotCrlSigner,
            ),
        ] {
            let ours = serde_json::to_value(failure.report()).unwrap();
            let theirs = serde_json::to_value(crate::trust::webpki_error(error)).unwrap();
            assert_eq!(ours, theirs, "{failure:?}");
        }
    }
}
