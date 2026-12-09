//! webpki as the second CRL reader, compiled only where it is compared with
//! rssig's (CRL-T093): the engine's tests, the test-only CRL differential
//! (`crl_differential.rs`) and the test-only revocation cross-check
//! (`crosscheck.rs`), which takes its parse ([`parsed`]). Before CRL-T093
//! it was the reader production used (CRL-T083); rssig's own reader
//! (`rssig_crl.rs`) replaced it, matched against it on every CRL.
#[cfg(any(
    test,
    feature = "crl-differential",
    all(feature = "revocation-crosscheck", debug_assertions)
))]
use super::crl_reading::{CrlDefect, CrlReading};

/// webpki's own verdict on `der`, every entry included: webpki otherwise
/// reads entries lazily, so an unsupported entry could go unnoticed.
#[cfg(any(
    test,
    feature = "crl-differential",
    all(feature = "revocation-crosscheck", debug_assertions)
))]
pub(super) fn verdict(der: &[u8]) -> CrlReading {
    match parse(der) {
        Ok(_) => CrlReading::Admitted,
        Err(error) => CrlReading::Rejected(defect(&error)),
    }
}

/// webpki's parse of a CRL, owned, for the test-only revocation cross-check
/// (`crosscheck.rs`), which hands it to webpki's own revocation check.
#[cfg(all(feature = "revocation-crosscheck", debug_assertions))]
pub(super) fn parsed(der: &[u8]) -> Result<webpki::OwnedCertRevocationList, webpki::Error> {
    parse(der)
}

/// webpki's parse of a CRL, owned.
fn parse(der: &[u8]) -> Result<webpki::OwnedCertRevocationList, webpki::Error> {
    webpki::BorrowedCertRevocationList::from_der(der).and_then(|crl| crl.to_owned())
}

/// rssig's name for a CRL that webpki cannot use, as production named it
/// before CRL-T093.
#[cfg(any(
    test,
    feature = "crl-differential",
    all(feature = "revocation-crosscheck", debug_assertions)
))]
fn defect(error: &webpki::Error) -> CrlDefect {
    use webpki::Error as W;
    match error {
        W::UnsupportedCriticalExtension => CrlDefect::UnknownCriticalExtension,
        W::UnsupportedDeltaCrl => CrlDefect::DeltaCrl,
        W::UnsupportedIndirectCrl => CrlDefect::IndirectCrl,
        W::UnsupportedCrlIssuingDistributionPoint => CrlDefect::IssuingDistributionPoint,
        W::UnsupportedCrlVersion => CrlDefect::Version,
        W::MalformedExtensions => CrlDefect::MalformedExtensions,
        W::UnsupportedRevocationReasonsPartitioning => CrlDefect::RevocationReasonsPartitioning,
        W::UnsupportedRevocationReason => CrlDefect::RevocationReason,
        W::InvalidCrlNumber => CrlDefect::InvalidCrlNumber,
        other => CrlDefect::UnsupportedOrMalformed(alloc::format!("{other:?}")),
    }
}

#[cfg(test)]
mod tests;
