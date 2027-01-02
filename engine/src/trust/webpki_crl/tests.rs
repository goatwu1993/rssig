use super::*;
use crate::trust::crl_reading::Malformation;
use crate::x509_model::CertificateList;
use ::der::{Decode, Encode};
use alloc::format;

std::thread_local! {
    /// The octets [`verdict`] does not hand webpki on this thread, with the
    /// reading it gives of them.
    static PLANTED: core::cell::RefCell<Option<(alloc::vec::Vec<u8>, CrlReading)>> =
        const { core::cell::RefCell::new(None) };
}

/// The reading planted for `der` on this thread ([`with_planted`]).
pub(super) fn planted(der: &[u8]) -> Option<CrlReading> {
    PLANTED.with_borrow(|planted| {
        planted
            .as_ref()
            .filter(|(octets, _)| octets == der)
            .map(|(_, reading)| reading.clone())
    })
}

/// `run` with webpki reading `der` as `reading`: that a comparison asks webpki
/// at all shows only when webpki differs. `run` may not unwind.
pub(in crate::trust) fn with_planted<T>(
    der: &[u8],
    reading: CrlReading,
    run: impl FnOnce() -> T,
) -> T {
    PLANTED.set(Some((der.to_vec(), reading)));
    let result = run();
    PLANTED.set(None);
    result
}

/// A CRL without nextUpdate that lists the test signer, as in
/// `revocation/tests.rs`.
const BASE: &[u8] =
    include_bytes!("../../../../tests/fixtures/crl-root-no-next-update-revoked.crl");

/// CRL-057: each webpki error is the defect, and so the reason and message, that the
/// report gives it: the reasons as `main` reported them before CRL-T083
/// (`crl_rejection_reason`), the messages in words (LIB-T021), written out
/// here from webpki's error alone, never from rssig's `message`.
#[test]
fn each_webpki_error_keeps_its_reason_and_says_it_in_words() {
    use webpki::Error as W;
    let cases = [
        (
            W::UnsupportedCriticalExtension,
            "unknown_critical_extension",
            "the CRL has a critical extension that is not processed",
        ),
        (
            W::UnsupportedDeltaCrl,
            "delta_crl",
            "the CRL is a delta CRL",
        ),
        (
            W::UnsupportedIndirectCrl,
            "indirect_crl",
            "the CRL is an indirect CRL",
        ),
        (
            W::UnsupportedCrlIssuingDistributionPoint,
            "issuing_distribution_point",
            "the CRL's issuingDistributionPoint names no distribution point",
        ),
        (
            W::UnsupportedCrlVersion,
            "crl_version",
            "the CRL's version is neither 1 nor 2, or is 1 and it has extensions",
        ),
        (
            W::MalformedExtensions,
            "malformed_extensions",
            "the CRL's extensions are malformed",
        ),
        (
            W::UnsupportedRevocationReasonsPartitioning,
            "revocation_reasons_partitioning",
            "the CRL's issuingDistributionPoint has onlySomeReasons",
        ),
        (
            W::UnsupportedRevocationReason,
            "revocation_reason",
            "a CRL entry's reasonCode is not one RFC 5280 defines",
        ),
        (
            W::InvalidCrlNumber,
            "invalid_crl_number",
            "the CRL's cRLNumber is not a non-negative INTEGER of at most 20 octets",
        ),
        (
            W::BadDer,
            "unsupported_or_malformed",
            "the CRL is not valid DER",
        ),
        (
            W::BadDerTime,
            "unsupported_or_malformed",
            "the CRL has a time that is not valid",
        ),
        (
            W::InvalidSerialNumber,
            "unsupported_or_malformed",
            "a CRL entry's serial number is not an INTEGER",
        ),
        (
            W::SignatureAlgorithmMismatch,
            "unsupported_or_malformed",
            "the CRL's two signature algorithms differ",
        ),
        (
            W::TrailingData(webpki::DerTypeId::RevokedCertEntry),
            "unsupported_or_malformed",
            "trailing data after a revoked certificate entry",
        ),
        (
            W::TrailingData(webpki::DerTypeId::IssuingDistributionPoint),
            "unsupported_or_malformed",
            "trailing data after an issuingDistributionPoint",
        ),
        (
            W::ExtensionValueInvalid,
            "unsupported_or_malformed",
            "the CRL carries one of its extensions twice",
        ),
    ];
    for (error, reason, text) in cases {
        let defect = defect(&error);
        assert_eq!(defect.reason(), reason, "{error:?}");
        assert_eq!(
            defect.message(),
            format!("unsupported or malformed CRL: {text}"),
            "{error:?}"
        );
    }
}

/// `parse` is webpki's own parse: it admits a CRL with nextUpdate and, as
/// webpki requires one, rejects the same CRL without; `verdict` gives its
/// reading.
#[test]
fn parse_is_webpki_own() {
    let crl = CertificateList::from_der(BASE).unwrap();
    assert!(parse(&crl.to_der().unwrap()).is_err());
    assert_eq!(
        verdict(BASE),
        CrlReading::Rejected(CrlDefect::UnsupportedOrMalformed(
            Malformation::TrailingData("time")
        ))
    );
    let mut dated = crl;
    dated.tbs_cert_list.next_update = Some(dated.tbs_cert_list.this_update);
    assert!(parse(&dated.to_der().unwrap()).is_ok());
    assert_eq!(verdict(&dated.to_der().unwrap()), CrlReading::Admitted);
}
