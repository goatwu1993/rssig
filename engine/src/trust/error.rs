//! Map path-validation and revocation errors at the webpki adapter boundary.
use crate::domain::{ErrorCode, Stage, VerificationError};
use alloc::format;
use serde_json::{Value, json};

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

/// A revocation failure rssig reports as webpki's own revocation check
/// reported it, from when webpki also checked revocation: the code, stage,
/// details and message `webpki_error` gives the webpki error named here
/// (CRL-T083). `trust.rs` names the failure; only this module names webpki's
/// error for it.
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
    /// The report, as `webpki_error` gives it for webpki's error.
    pub(super) fn report(self) -> VerificationError {
        webpki_error(match self {
            Self::Revoked => webpki::Error::CertRevoked,
            Self::InvalidCrlSignature => webpki::Error::InvalidCrlSignatureForPublicKey,
            Self::IssuerNotCrlSigner => webpki::Error::IssuerNotCrlSigner,
        })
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

    /// Each revocation failure's code, stage, message and details, pinned as
    /// `main` reported them before CRL-T083 (`webpki_error` on webpki's
    /// error).
    #[test]
    fn each_revocation_failure_keeps_its_report() {
        for (failure, code, message) in [
            (
                RevocationFailure::Revoked,
                ErrorCode::CertificateRevoked,
                "certificate chain validation failed: CertRevoked",
            ),
            (
                RevocationFailure::InvalidCrlSignature,
                ErrorCode::InvalidCrlSignature,
                "certificate chain validation failed: InvalidCrlSignatureForPublicKey",
            ),
            (
                RevocationFailure::IssuerNotCrlSigner,
                ErrorCode::InvalidKeyUsage,
                "certificate chain validation failed: IssuerNotCrlSigner",
            ),
        ] {
            let report = failure.report();
            assert_eq!(report.code, code, "{failure:?}");
            assert_eq!(report.stage, Stage::Revocation, "{failure:?}");
            assert_eq!(report.message, message, "{failure:?}");
            assert!(report.details.is_empty(), "{failure:?}");
        }
    }
}
