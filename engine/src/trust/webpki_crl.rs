//! webpki as rssig's CRL reader (CRL-T083): the only production module that
//! reads a CRL with webpki (the test-only `crosscheck.rs` takes its parse,
//! `parsed`), and the only place webpki's CRL errors become rssig's
//! [`CrlDefect`]. `trust.rs` sees only the [`CrlReading`] it returns.
//!
//! webpki's parse is not used to check revocation (rssig decides that alone);
//! its errors name the CRL features rssig does not support (delta, indirect,
//! unknown critical extensions), reported as `invalid_crl`.
use super::crl_reading::{CrlDefect, CrlReading};
use ::der::Encode;
use alloc::format;
use x509_cert::crl::CertificateList;

/// webpki's verdict on the CRL `crl`, decoded from `bytes`.
///
/// A CRL with nextUpdate is parsed as it is. webpki cannot parse a CRL
/// without nextUpdate, so one is judged on a copy re-encoded with a stand-in
/// nextUpdate (its thisUpdate), and every other webpki rule applies
/// (version, extensions, cRLNumber, issuingDistributionPoint, every entry,
/// and the signature AlgorithmIdentifier match). The signature is not
/// checked here; it is authenticated over the original bytes.
///
/// A CRL without nextUpdate that does not re-encode to exactly its original
/// bytes is [`CrlReading::NotJudged`]: webpki must never judge a normalized
/// copy of an encoding it would reject, so such a CRL neither revokes alone,
/// clears a listing nor is set aside.
pub(super) fn read(crl: &CertificateList, bytes: &[u8]) -> CrlReading {
    if crl.tbs_cert_list.next_update.is_some() {
        return verdict(bytes);
    }
    if crl.to_der().ok().as_deref() != Some(bytes) {
        return CrlReading::NotJudged;
    }
    let mut synthetic = crl.clone();
    synthetic.tbs_cert_list.next_update = Some(synthetic.tbs_cert_list.this_update);
    stand_in_verdict(synthetic.to_der())
}

/// webpki's verdict on the stand-in copy's encoding; [`CrlReading::NotJudged`]
/// when the copy does not encode.
fn stand_in_verdict(encoded: ::der::Result<alloc::vec::Vec<u8>>) -> CrlReading {
    match encoded {
        Ok(der) => verdict(&der),
        Err(_) => CrlReading::NotJudged,
    }
}

/// webpki's own parse of `der`, every entry included: webpki otherwise reads
/// entries lazily, so an unsupported entry could go unnoticed.
fn verdict(der: &[u8]) -> CrlReading {
    match parse(der) {
        Ok(_) => CrlReading::Admitted,
        Err(error) => CrlReading::Rejected(defect(&error)),
    }
}

/// webpki's parse of a CRL, owned, for the test-only revocation cross-check
/// (`crosscheck.rs`), which hands it to webpki's own revocation check. Only
/// those builds see it, so no production code outside this module holds a
/// webpki CRL type.
#[cfg(all(feature = "revocation-crosscheck", debug_assertions))]
pub(super) fn parsed(der: &[u8]) -> Result<webpki::OwnedCertRevocationList, webpki::Error> {
    parse(der)
}

/// webpki's parse of a CRL, owned.
fn parse(der: &[u8]) -> Result<webpki::OwnedCertRevocationList, webpki::Error> {
    webpki::BorrowedCertRevocationList::from_der(der).and_then(|crl| crl.to_owned())
}

/// rssig's name for a CRL that webpki cannot use.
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
        other => CrlDefect::UnsupportedOrMalformed(format!("{other:?}")),
    }
}

#[cfg(test)]
mod tests;
