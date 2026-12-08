use super::*;
use ::der::{Decode, Encode};
use alloc::format;
use x509_cert::crl::CertificateList;

/// A CRL without nextUpdate that lists the test signer, as in `trust.rs`'s
/// tests.
const BASE: &[u8] =
    include_bytes!("../../../../tests/fixtures/crl-root-no-next-update-revoked.crl");

/// Each webpki error is the defect, and so the reason and message, that
/// `main` reported for it before CRL-T083: `crl_rejection_reason` and
/// `format!("unsupported or malformed CRL: {e:?}")`.
#[test]
fn each_webpki_error_keeps_its_reason_and_message() {
    use webpki::Error as W;
    let cases = [
        (
            W::UnsupportedCriticalExtension,
            "unknown_critical_extension",
        ),
        (W::UnsupportedDeltaCrl, "delta_crl"),
        (W::UnsupportedIndirectCrl, "indirect_crl"),
        (
            W::UnsupportedCrlIssuingDistributionPoint,
            "issuing_distribution_point",
        ),
        (W::UnsupportedCrlVersion, "crl_version"),
        (W::MalformedExtensions, "malformed_extensions"),
        (
            W::UnsupportedRevocationReasonsPartitioning,
            "revocation_reasons_partitioning",
        ),
        (W::UnsupportedRevocationReason, "revocation_reason"),
        (W::InvalidCrlNumber, "invalid_crl_number"),
        (W::BadDer, "unsupported_or_malformed"),
        (W::BadDerTime, "unsupported_or_malformed"),
        (W::InvalidSerialNumber, "unsupported_or_malformed"),
        (W::SignatureAlgorithmMismatch, "unsupported_or_malformed"),
        (
            W::TrailingData(webpki::DerTypeId::RevokedCertEntry),
            "unsupported_or_malformed",
        ),
        (
            W::TrailingData(webpki::DerTypeId::IssuingDistributionPoint),
            "unsupported_or_malformed",
        ),
        (W::ExtensionValueInvalid, "unsupported_or_malformed"),
    ];
    for (error, reason) in cases {
        let defect = defect(&error);
        assert_eq!(defect.reason(), reason, "{error:?}");
        assert_eq!(
            defect.message(),
            format!("unsupported or malformed CRL: {error:?}"),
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
            "TrailingData(Time)".into()
        ))
    );
    let mut dated = crl;
    dated.tbs_cert_list.next_update = Some(dated.tbs_cert_list.this_update);
    assert!(parse(&dated.to_der().unwrap()).is_ok());
    assert_eq!(verdict(&dated.to_der().unwrap()), CrlReading::Admitted);
}
