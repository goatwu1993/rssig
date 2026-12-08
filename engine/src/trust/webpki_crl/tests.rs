use super::*;
use ::der::Decode;
use alloc::{string::String, vec, vec::Vec};
use x509_cert::crl::TbsCertList;
use x509_cert::ext::Extension;

/// A CRL without nextUpdate that lists the test signer, as in `trust.rs`'s
/// tests.
const BASE: &[u8] =
    include_bytes!("../../../../tests/fixtures/crl-root-no-next-update-revoked.crl");

fn base() -> CertificateList {
    CertificateList::from_der(BASE).unwrap()
}

fn extension(oid: &str, critical: bool, value: &[u8]) -> Extension {
    Extension {
        extn_id: ::der::asn1::ObjectIdentifier::new_unwrap(oid),
        critical,
        extn_value: ::der::asn1::OctetString::new(value).unwrap(),
    }
}

/// The reading of `crl` as it is, and with a nextUpdate after its
/// thisUpdate: the stand-in judges a CRL without nextUpdate as webpki
/// judges the same CRL with one.
fn readings(crl: &CertificateList) -> (CrlReading, CrlReading) {
    assert!(crl.tbs_cert_list.next_update.is_none());
    let without = read(crl, &crl.to_der().unwrap());
    let mut dated = crl.clone();
    let this_update = dated.tbs_cert_list.this_update.to_unix_duration();
    dated.tbs_cert_list.next_update = Some(x509_cert::time::Time::UtcTime(
        ::der::asn1::UtcTime::from_unix_duration(this_update + core::time::Duration::from_secs(1))
            .unwrap(),
    ));
    let with = read(&dated, &dated.to_der().unwrap());
    (without, with)
}

fn edited(edit: impl FnOnce(&mut TbsCertList)) -> CertificateList {
    let mut crl = base();
    edit(&mut crl.tbs_cert_list);
    crl
}

fn with_crl_extension(e: Extension) -> CertificateList {
    edited(|tbs| tbs.crl_extensions.get_or_insert_with(Vec::new).push(e))
}

fn with_entry_extension(e: Extension) -> CertificateList {
    edited(|tbs| {
        tbs.revoked_certificates.as_mut().unwrap()[0]
            .crl_entry_extensions
            .get_or_insert_with(Vec::new)
            .push(e)
    })
}

/// An issuingDistributionPoint with a fullName point, then `extra`.
fn idp(extra: &[u8]) -> Vec<u8> {
    let mut body = vec![
        0xa0, 0x0c, 0xa0, 0x0a, 0x86, 0x08, b'h', b't', b't', b'p', b':', b'/', b'/', b'a',
    ];
    body.extend_from_slice(extra);
    let mut der = vec![0x30, body.len() as u8];
    der.extend(body);
    der
}

/// Every `Admitted` and `Rejected` reading is reachable from a CRL, with and
/// without nextUpdate alike, and each rejection is the defect webpki's error
/// maps to. `NotJudged` is reached in the two tests below.
#[test]
fn each_reading_is_reachable() {
    let cases: Vec<(&str, CertificateList, CrlReading)> = vec![
        ("plain", base(), CrlReading::Admitted),
        (
            "unknown critical extension",
            with_crl_extension(extension("1.2.3.4", true, &[5, 0])),
            CrlReading::Rejected(CrlDefect::UnknownCriticalExtension),
        ),
        (
            "delta",
            with_crl_extension(extension("2.5.29.27", true, &[2, 1, 1])),
            CrlReading::Rejected(CrlDefect::DeltaCrl),
        ),
        (
            "indirect",
            with_crl_extension(extension("2.5.29.28", true, &idp(&[0x84, 1, 0xff]))),
            CrlReading::Rejected(CrlDefect::IndirectCrl),
        ),
        (
            "role-only issuingDistributionPoint",
            with_crl_extension(extension("2.5.29.28", true, &[0x30, 3, 0x81, 1, 0xff])),
            CrlReading::Rejected(CrlDefect::IssuingDistributionPoint),
        ),
        (
            "v1",
            edited(|tbs| tbs.version = x509_cert::Version::V1),
            CrlReading::Rejected(CrlDefect::Version),
        ),
        (
            "attribute certificates only",
            with_crl_extension(extension("2.5.29.28", true, &idp(&[0x85, 1, 0xff]))),
            CrlReading::Rejected(CrlDefect::MalformedExtensions),
        ),
        (
            "reasons partition",
            with_crl_extension(extension("2.5.29.28", true, &idp(&[0x83, 2, 0x07, 0x80]))),
            CrlReading::Rejected(CrlDefect::RevocationReasonsPartitioning),
        ),
        (
            "undefined reason",
            with_entry_extension(extension("2.5.29.21", false, &[0x0a, 1, 7])),
            CrlReading::Rejected(CrlDefect::RevocationReason),
        ),
        (
            "certificateIssuer entry",
            with_entry_extension(extension("2.5.29.29", false, &[0x30, 0])),
            CrlReading::Rejected(CrlDefect::IndirectCrl),
        ),
        (
            "unknown critical entry extension",
            with_entry_extension(extension("1.2.3.4", true, &[5, 0])),
            CrlReading::Rejected(CrlDefect::UnknownCriticalExtension),
        ),
        (
            "negative cRLNumber",
            edited(|tbs| {
                for e in tbs.crl_extensions.iter_mut().flatten() {
                    if e.extn_id == ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.20") {
                        e.extn_value = ::der::asn1::OctetString::new([0x02, 1, 0xff]).unwrap();
                    }
                }
            }),
            CrlReading::Rejected(CrlDefect::InvalidCrlNumber),
        ),
        (
            "mismatched signature algorithms",
            edited(|tbs| {
                tbs.signature.oid = ::der::asn1::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3")
            }),
            CrlReading::Rejected(CrlDefect::UnsupportedOrMalformed(String::from(
                "SignatureAlgorithmMismatch",
            ))),
        ),
    ];
    for (name, crl, expected) in cases {
        let (without, with) = readings(&crl);
        assert_eq!(without, expected, "{name}, without nextUpdate");
        assert_eq!(with, expected, "{name}, with nextUpdate");
    }
}

/// A CRL without nextUpdate that does not re-encode to its own bytes is not
/// judged; the same CRL with nextUpdate is read as it is.
#[test]
fn a_crl_without_next_update_that_does_not_reencode_is_not_judged() {
    let crl = base();
    let mut bytes = crl.to_der().unwrap();
    assert_eq!(read(&crl, &bytes), CrlReading::Admitted);
    // Any bytes other than the canonical encoding: here one extra trailing
    // octet, which a reader of `crl` never decoded.
    bytes.push(0);
    assert_eq!(read(&crl, &bytes), CrlReading::NotJudged);
    // With nextUpdate, the bytes are parsed as they are: webpki rejects the
    // trailing octet itself rather than the CRL going unjudged.
    let mut dated = base();
    dated.tbs_cert_list.next_update = Some(dated.tbs_cert_list.this_update);
    let mut bytes = dated.to_der().unwrap();
    assert_eq!(read(&dated, &bytes), CrlReading::Admitted);
    bytes.push(0);
    assert!(matches!(read(&dated, &bytes), CrlReading::Rejected(_)));
}

/// A stand-in copy that does not encode is not judged; one that does is
/// judged as webpki parses it.
#[test]
fn a_stand_in_that_does_not_encode_is_not_judged() {
    assert_eq!(
        stand_in_verdict(Err(::der::ErrorKind::Overflow.into())),
        CrlReading::NotJudged
    );
    let mut dated = base();
    dated.tbs_cert_list.next_update = Some(dated.tbs_cert_list.this_update);
    assert_eq!(stand_in_verdict(dated.to_der()), CrlReading::Admitted);
}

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

/// `parse` is webpki's own parse, which the cross-check hands to webpki:
/// it admits a CRL with nextUpdate and, as webpki requires one, rejects the
/// same CRL without.
#[test]
fn parse_is_webpki_own() {
    let crl = base();
    assert!(parse(&crl.to_der().unwrap()).is_err());
    let mut dated = crl;
    dated.tbs_cert_list.next_update = Some(dated.tbs_cert_list.this_update);
    assert!(parse(&dated.to_der().unwrap()).is_ok());
}
