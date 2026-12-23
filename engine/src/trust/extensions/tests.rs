//! PATH-013: which extensions are judged, and what decodes.
use crate::trust::extensions::*;
use crate::trust::path::{Decisive, PathRejection, SearchFailure};
use crate::trust::path_check::PathState;
use crate::trust::*;
use ::der::{Decode, Encode};
use alloc::boxed::Box;

#[test]
fn only_the_extensions_rssig_or_webpki_decode_are_judged() {
    let issuer = include_bytes!("../../../../tests/fixtures/path-issuer.der");
    let issuer = Certificate::from_der(issuer).unwrap();
    assert_eq!(malformed_extension(&issuer), None);
    let with = |oid: &str, value: &[u8]| {
        let mut cert = issuer.clone();
        let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
        extensions.retain(|e| e.extn_id.to_string() != oid);
        extensions.push(x509_cert::ext::Extension {
            extn_id: oid.parse().unwrap(),
            critical: false,
            extn_value: ::der::asn1::OctetString::new(value).unwrap(),
        });
        cert
    };
    let malformed = [0x30, 0x02, 0x05, 0x00];
    for oid in [
        "2.5.29.19",
        "2.5.29.15",
        "2.5.29.37",
        "2.5.29.17",
        "2.5.29.30",
        "2.5.29.31",
        "2.5.29.14",
        "2.5.29.35",
        // PATH-028: the policy extensions.
        "2.5.29.32",
        "2.5.29.33",
        "2.5.29.36",
        "2.5.29.54",
    ] {
        assert_eq!(
            malformed_extension(&with(oid, &malformed)),
            Some((oid.parse().unwrap(), policy::DOES_NOT_DECODE)),
            "{oid}"
        );
    }
    // A policy extension that is DER of its type but breaks a rule of RFC
    // 5280 is found by the same read that names the rule (PATH-028).
    let one_policy = [0x30, 0x05, 0x06, 0x03, 0x2a, 0x03, 0x01];
    let twice = [&[0x30, 0x0e][..], &one_policy, &one_policy].concat();
    assert_eq!(
        malformed_extension(&with("2.5.29.32", &twice)),
        Some(("2.5.29.32".parse().unwrap(), "names a policy twice"))
    );
    assert_eq!(
        malformed_extension(&with("2.5.29.36", &[0x30, 0x00])),
        Some(("2.5.29.36".parse().unwrap(), "is an empty SEQUENCE"))
    );
    // PATH-038: a cRLDistributionPoints that decodes but holds a point
    // with neither a distributionPoint nor a cRLIssuer that names
    // something is found by the same read, whichever point it is; a
    // point with either, or an empty fullName, passes.
    let crldp = "2.5.29.31";
    let nameless = Some((crldp.parse().unwrap(), NAMELESS_DISTRIBUTION_POINT));
    let full_name = [0x30, 0x06, 0xa0, 0x04, 0xa0, 0x02, 0x86, 0x00];
    let crl_issuer = [0x30, 0x04, 0xa2, 0x02, 0x86, 0x00];
    for (points, expected) in [
        (&[0x30, 0x02, 0x30, 0x00][..], nameless),
        (&[0x30, 0x04, 0x30, 0x02, 0xa2, 0x00][..], nameless),
        (
            &[0x30, 0x06, 0x30, 0x04, 0x81, 0x02, 0x06, 0x40][..],
            nameless,
        ),
        (
            &[&[0x30, 0x0c][..], &full_name, &[0x30, 0x02, 0xa2, 0x00]].concat(),
            nameless,
        ),
        (&[&[0x30, 0x08][..], &full_name].concat(), None),
        (&[&[0x30, 0x06][..], &crl_issuer].concat(), None),
        // A name beside an empty cRLIssuer in one point is a name.
        (
            &[
                0x30, 0x0a, 0x30, 0x08, 0xa0, 0x04, 0xa0, 0x02, 0x86, 0x00, 0xa2, 0x00,
            ][..],
            None,
        ),
        // A name with an empty reasons is not judged here.
        (
            &[
                0x30, 0x0b, 0x30, 0x09, 0xa0, 0x04, 0xa0, 0x02, 0x86, 0x00, 0x81, 0x01, 0x00,
            ][..],
            None,
        ),
        (&[0x30, 0x06, 0x30, 0x04, 0xa0, 0x02, 0xa0, 0x00][..], None),
    ] {
        assert_eq!(
            malformed_extension(&with(crldp, points)),
            expected,
            "{points:02x?}"
        );
    }
    // Critical or not.
    let mut critical = with(crldp, &[0x30, 0x02, 0x30, 0x00]);
    for extension in critical.tbs_certificate.extensions.iter_mut().flatten() {
        if extension.extn_id.to_string() == crldp {
            extension.critical = true;
        }
    }
    assert_eq!(malformed_extension(&critical), nameless);
    assert_eq!(
        extension_defect(&critical),
        nameless.map(|(oid, words)| ExtensionDefect::Malformed(oid, words))
    );
    // An extension neither decodes is PATH-006's, however malformed.
    for oid in ["1.3.6.1.5.5.7.1.1", "1.2.3.4.5"] {
        assert_eq!(malformed_extension(&with(oid, &malformed)), None, "{oid}");
    }
    // Well-formed values of the judged extensions pass.
    let ski = with("2.5.29.14", &[0x04, 0x01, 0x07]);
    let san = with("2.5.29.17", &[0x30, 0x03, 0x82, 0x01, b'a']);
    assert_eq!(malformed_extension(&ski), None);
    assert_eq!(malformed_extension(&san), None);
    // An IA5String holds 7-bit characters only.
    let non_ascii = with("2.5.29.17", &[0x30, 0x03, 0x81, 0x01, 0xe9]);
    assert!(malformed_extension(&non_ascii).is_some());
    // x509-cert bounds what OpenSSL does not (PATH-013, "Not followed"):
    // an authorityCertSerialNumber of 25 octets. A ReasonFlags bit past
    // aACompromise still decodes, as in OpenSSL.
    let mut aki = vec![
        0x30, 0x21, 0xa1, 0x04, 0xa4, 0x02, 0x30, 0x00, 0x82, 0x19, 0x01,
    ];
    aki.extend([0x02; 24]);
    assert!(malformed_extension(&with("2.5.29.35", &aki)).is_some());
    let mut short = vec![
        0x30, 0x0d, 0xa1, 0x04, 0xa4, 0x02, 0x30, 0x00, 0x82, 0x05, 0x01,
    ];
    short.extend([0x02; 4]);
    assert_eq!(malformed_extension(&with("2.5.29.35", &short)), None);
    // Each point names a CRL too, which PATH-038 asks of it.
    let reasons = |last: u8| {
        [
            0x30, 0x0d, 0x30, 0x0b, 0xa0, 0x04, 0xa0, 0x02, 0x86, 0x00, 0x81, 0x03, 0x07, 0x00,
            last,
        ]
    };
    assert_eq!(
        malformed_extension(&with("2.5.29.31", &reasons(0x80))),
        None
    );
    let past = [
        0x30, 0x0d, 0x30, 0x0b, 0xa0, 0x04, 0xa0, 0x02, 0x86, 0x00, 0x81, 0x03, 0x06, 0x00, 0x40,
    ];
    assert_eq!(malformed_extension(&with("2.5.29.31", &past)), None);
    // x509-cert has no x400Address [3] choice, which OpenSSL reads
    // (PATH-T012).
    let x400 = with("2.5.29.17", &[0x30, 0x04, 0xa3, 0x02, 0x30, 0x00]);
    assert!(malformed_extension(&x400).is_some());
}

/// PATH-013 (PATH-T071): a field that stands twice or out of order in an
/// extension that holds names is malformed, though x509-cert decodes the value
/// without that field.
#[test]
fn an_extension_whose_fields_do_not_ascend_is_malformed() {
    let issuer = include_bytes!("../../../../tests/fixtures/path-issuer.der");
    let issuer = Certificate::from_der(issuer).unwrap();
    let judged = |oid: &str, value: &[u8]| {
        let mut cert = issuer.clone();
        let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
        extensions.retain(|e| e.extn_id.to_string() != oid);
        extensions.push(x509_cert::ext::Extension {
            extn_id: oid.parse().unwrap(),
            critical: false,
            extn_value: ::der::asn1::OctetString::new(value).unwrap(),
        });
        malformed_extension(&cert)
    };
    let malformed = |oid: &str| Some((oid.parse().unwrap(), policy::DOES_NOT_DECODE));
    // fullName [0] twice; keyIdentifier [0] after authorityCertIssuer [1];
    // permittedSubtrees [0] twice.
    let name = [0xa0, 0x04, 0xa0, 0x02, 0x86, 0x00];
    let subtrees = [0xa0, 0x05, 0x30, 0x03, 0x82, 0x01, b'a'];
    for (oid, once, value) in [
        (
            "2.5.29.31",
            [&[0x30, 0x08, 0x30, 0x06][..], &name].concat(),
            [&[0x30, 0x0e, 0x30, 0x0c][..], &name, &name].concat(),
        ),
        (
            "2.5.29.35",
            vec![0x30, 0x07, 0x80, 0x01, 0x07, 0xa1, 0x02, 0x86, 0x00],
            vec![0x30, 0x07, 0xa1, 0x02, 0x86, 0x00, 0x80, 0x01, 0x07],
        ),
        (
            "2.5.29.30",
            [&[0x30, 0x07][..], &subtrees].concat(),
            [&[0x30, 0x0e][..], &subtrees, &subtrees].concat(),
        ),
    ] {
        assert_eq!(judged(oid, &once), None, "{oid}");
        assert_eq!(judged(oid, &value), malformed(oid), "{oid}");
    }
}

/// PATH-006: a critical extension is judged unless rssig or webpki
/// processes it on a path, and rssig rejects at least every critical
/// extension the resolved webpki rejects, so it never accepts one webpki
/// would not.
#[test]
fn only_the_extensions_rssig_or_webpki_process_may_be_critical() {
    let issuer = include_bytes!("../../../../tests/fixtures/path-issuer.der");
    let issuer = Certificate::from_der(issuer).unwrap();
    assert_eq!(unknown_critical_extension(&issuer), None);
    assert_eq!(extension_defect(&issuer), None);
    // The fixture marks a processed extension critical, so the check
    // above reads the flag.
    assert!(
        issuer
            .tbs_certificate
            .extensions
            .iter()
            .flatten()
            .any(|e| e.critical)
    );
    // A value of the type rssig (PATH-013) or webpki reads it as, where
    // either does (an empty SEQUENCE is an authorityKeyIdentifier; webpki
    // 0.103.17 reads an SCT list as an OCTET STRING), so only the
    // critical flag is judged.
    let with = |oid: &str, critical: bool| {
        let mut cert = issuer.clone();
        let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
        extensions.retain(|e| e.extn_id.to_string() != oid);
        let value: &[u8] = match oid {
            "2.5.29.14" => &[0x04, 0x01, 0x07],
            // digitalSignature.
            "2.5.29.15" => &[0x03, 0x02, 0x07, 0x80],
            "1.3.6.1.4.1.11129.2.4.2" => &[0x04, 0x00],
            // One policy, 1.2.3; 1.2.3 mapped to 1.3; inhibitAnyPolicy 0;
            "2.5.29.32" => &[0x30, 0x06, 0x30, 0x04, 0x06, 0x02, 0x2a, 0x03],
            "2.5.29.33" => &[0x30, 0x08, 0x30, 0x06, 0x06, 0x01, 0x2a, 0x06, 0x01, 0x2b],
            "2.5.29.54" => &[0x02, 0x01, 0x00],
            // requireExplicitPolicy 0.
            "2.5.29.36" => &[0x30, 0x03, 0x80, 0x01, 0x00],
            _ => &[0x30, 0x00],
        };
        extensions.push(x509_cert::ext::Extension {
            extn_id: oid.parse().unwrap(),
            critical,
            extn_value: ::der::asn1::OctetString::new(value).unwrap(),
        });
        cert
    };
    let processed = [
        "2.5.29.19",
        "2.5.29.15",
        "2.5.29.37",
        "2.5.29.17",
        "2.5.29.30",
        "2.5.29.31",
        "2.5.29.32",
        "2.5.29.33",
        "2.5.29.36",
        "2.5.29.54",
    ];
    assert_eq!(
        PROCESSED_EXTENSIONS.map(|oid| oid.to_string()),
        processed.map(|oid| oid.to_string())
    );
    let webpki_parse = |cert: &Certificate| {
        webpki::EndEntityCert::try_from(&CertificateDer::from(cert.to_der().unwrap())).map(|_| ())
    };
    for oid in processed {
        let critical = with(oid, true);
        assert_eq!(unknown_critical_extension(&critical), None, "{oid}");
        assert_eq!(extension_defect(&critical), None, "{oid}");
        // webpki accepts the first six critical too. The four policy
        // extensions, which rssig's check processes (PATH-027), it
        // rejects critical: the path differential's predicted difference,
        // the one critical extension rssig accepts that webpki does not.
        let policy = ["2.5.29.32", "2.5.29.33", "2.5.29.36", "2.5.29.54"];
        let expected = if policy.contains(&oid) {
            Err(webpki::Error::UnsupportedCriticalExtension)
        } else {
            Ok(())
        };
        assert_eq!(webpki_parse(&critical), expected, "{oid}");
    }
    for oid in [
        // Decoded by rssig only to match CRLs, and never critical (RFC
        // 5280 sections 4.2.1.1 and 4.2.1.2).
        "2.5.29.14",
        "2.5.29.35",
        // subjectDirectoryAttributes, freshestCRL.
        "2.5.29.9",
        "2.5.29.46",
        // authorityInfoAccess, subjectInfoAccess, an RFC 3779 address
        // block, proxyCertInfo, OCSP no-check.
        "1.3.6.1.5.5.7.1.1",
        "1.3.6.1.5.5.7.1.11",
        "1.3.6.1.5.5.7.1.7",
        "1.3.6.1.5.5.7.1.14",
        "1.3.6.1.5.5.7.48.1.5",
        // The SCT list and the precertificate poison (RFC 6962).
        "1.3.6.1.4.1.11129.2.4.2",
        "1.3.6.1.4.1.11129.2.4.3",
        // Netscape certificate type, and an OID nothing knows.
        "2.16.840.1.113730.1.1",
        "1.2.3.4.5",
    ] {
        let critical = with(oid, true);
        assert_eq!(
            unknown_critical_extension(&critical),
            Some(oid.parse().unwrap()),
            "{oid}"
        );
        assert_eq!(
            extension_defect(&critical),
            Some(ExtensionDefect::UnknownCritical(oid.parse().unwrap())),
            "{oid}"
        );
        assert_eq!(unknown_critical_extension(&with(oid, false)), None, "{oid}");
        // webpki rejects it as an unsupported critical extension, the
        // value aside, so an intermediate with it fails in webpki with
        // that message before the path callback (PATH-006). webpki
        // 0.103.17 accepts a critical SCT list, which rssig rejects all
        // the same; 0.103.16 rejects it too.
        let parsed = webpki_parse(&critical);
        if oid == "1.3.6.1.4.1.11129.2.4.2" {
            assert!(
                matches!(
                    parsed,
                    Ok(()) | Err(webpki::Error::UnsupportedCriticalExtension)
                ),
                "{oid}: {parsed:?}"
            );
        } else {
            assert_eq!(
                parsed,
                Err(webpki::Error::UnsupportedCriticalExtension),
                "{oid}"
            );
        }
    }
    // A value that does not decode is reported first (PATH-013), and a
    // repeat before that (PATH-014).
    let mut both = with("1.2.3.4.5", true);
    let extensions = both.tbs_certificate.extensions.as_mut().unwrap();
    extensions.retain(|e| e.extn_id.to_string() != "2.5.29.14");
    extensions.push(x509_cert::ext::Extension {
        extn_id: "2.5.29.14".parse().unwrap(),
        critical: false,
        extn_value: ::der::asn1::OctetString::new([0x05, 0x00]).unwrap(),
    });
    assert_eq!(
        extension_defect(&both),
        Some(ExtensionDefect::Malformed(
            "2.5.29.14".parse().unwrap(),
            policy::DOES_NOT_DECODE
        ))
    );
    let last = both.tbs_certificate.extensions.as_ref().unwrap()[0].clone();
    both.tbs_certificate
        .extensions
        .as_mut()
        .unwrap()
        .push(last.clone());
    assert_eq!(
        extension_defect(&both),
        Some(ExtensionDefect::Repeated(last.extn_id))
    );
}

/// PATH-006 for an intermediate: rssig's check rejects an intermediate
/// with a critical extension rssig does not process through
/// `extension_defect`, as PATH-013's, and `path_error` names it. webpki
/// 0.103.16 rejects such an intermediate itself before the callback, so
/// no fixture reaches this branch with the locked webpki; 0.103.17 does
/// for a critical SCT list (`path-006-bad-ca-critical-sct`).
#[test]
fn an_intermediate_with_an_unknown_critical_extension_is_named() {
    let issuer = include_bytes!("../../../../tests/fixtures/path-issuer.der");
    let leaf = include_bytes!("../../../../tests/fixtures/path-leaf.der");
    let (mut intermediate, leaf) = (
        Certificate::from_der(issuer).unwrap(),
        DecodedCertificate::decode(leaf).unwrap(),
    );
    let oid: ::der::asn1::ObjectIdentifier = "1.3.6.1.4.1.11129.2.4.2".parse().unwrap();
    intermediate
        .tbs_certificate
        .extensions
        .as_mut()
        .unwrap()
        .push(x509_cert::ext::Extension {
            extn_id: oid,
            critical: true,
            extn_value: ::der::asn1::OctetString::new([0x04, 0x00]).unwrap(),
        });
    let defect = extension_defect(&intermediate).unwrap();
    assert_eq!(defect, ExtensionDefect::UnknownCritical(oid));
    let failure = SearchFailure {
        rejections: vec![PathRejection::ExtensionDefect(
            Box::new(DecodedCertificate::from_certificate(intermediate.clone())),
            defect,
        )],
        decisive: Decisive::Rejection(0),
        report: VerificationError::new(ErrorCode::UntrustedRoot, Stage::CertificateChain, "x"),
    };
    let requirements = SignerRequirements {
        eku_oid: "1.3.6.1.5.5.7.3.3".parse().unwrap(),
        lifetime_signing: false,
        eku_free: false,
        validation_time: 1_800_000_000,
        lifetime_signed_at: None,
        now: 1_800_000_000,
    };
    let leaf_report = CertificateReport::parse(&leaf);
    let error = path_error(
        &failure,
        &PathState::default(),
        &[],
        &requirements,
        None,
        &leaf_report,
    );
    assert_eq!(error.code, ErrorCode::CertificateChainInvalid);
    assert_eq!(error.stage, Stage::CertificateChain);
    let details = serde_json::to_value(&error.details).unwrap();
    assert_eq!(details["reason"], "unknown_critical_extension");
    assert_eq!(details["extension"], oid.to_string());
    let sha256 =
        crate::domain::hex(&crate::crypto::Hash::Sha256.digest(&intermediate.to_der().unwrap()));
    assert_eq!(details["certificate_sha256"], sha256);
    // details.certificate is the signer, as in every error a failed path
    // search reports but the signing-time and fractional-expiry ones
    // (TIME-013).
    assert_eq!(details["certificate"]["sha256"], leaf_report.sha256);
    assert_ne!(leaf_report.sha256, sha256);
    assert_eq!(details["required_eku"], "1.3.6.1.5.5.7.3.3");
}

/// PATH-014: any OID an earlier extension carries, whatever the values.
#[test]
fn a_repeat_of_any_extension_is_found_and_reported_first() {
    use ExtensionDefect::{Malformed, Repeated};
    let issuer = include_bytes!("../../../../tests/fixtures/path-issuer.der");
    let issuer = Certificate::from_der(issuer).unwrap();
    assert_eq!(extension_defect(&issuer), None);
    let adding = |added: &[(&str, &[u8])]| {
        let mut cert = issuer.clone();
        let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
        for (oid, value) in added {
            extensions.push(x509_cert::ext::Extension {
                extn_id: oid.parse().unwrap(),
                critical: false,
                extn_value: ::der::asn1::OctetString::new(*value).unwrap(),
            });
        }
        cert
    };
    let oid = |text: &str| text.parse::<::der::asn1::ObjectIdentifier>().unwrap();
    let null: &[u8] = &[0x05, 0x00];
    // One noncritical instance of an unfamiliar extension is no defect
    // (PATH-006 judges only a critical one; `adding` adds noncritical).
    assert_eq!(extension_defect(&adding(&[("1.2.3.4.5", null)])), None);
    // Two are a repeat, with equal values or different ones.
    for second in [null, &[0x04, 0x00]] {
        assert_eq!(
            extension_defect(&adding(&[("1.2.3.4.5", null), ("1.2.3.4.5", second)])),
            Some(Repeated(oid("1.2.3.4.5")))
        );
    }
    // An extension the certificate already has, repeated once.
    let has = |cert: &Certificate, id: &str| {
        let extensions = cert.tbs_certificate.extensions.as_ref().unwrap();
        extensions.iter().filter(|e| e.extn_id == oid(id)).count()
    };
    assert_eq!(has(&issuer, "2.5.29.14"), 1);
    let ski: &[u8] = &[0x04, 0x01, 0x07];
    assert_eq!(
        extension_defect(&adding(&[("2.5.29.14", ski)])),
        Some(Repeated(oid("2.5.29.14")))
    );
    // The repeat is reported before a value that does not decode,
    // wherever each sits; without a repeat the malformed value is.
    let malformed: &[u8] = &[0x30, 0x02, 0x05, 0x00];
    assert_eq!(has(&issuer, "2.5.29.30"), 0);
    assert_eq!(
        extension_defect(&adding(&[("2.5.29.30", malformed)])),
        Some(Malformed(oid("2.5.29.30"), policy::DOES_NOT_DECODE))
    );
    assert_eq!(
        extension_defect(&adding(&[
            ("2.5.29.30", malformed),
            ("1.2.3.4.5", null),
            ("1.2.3.4.5", null),
        ])),
        Some(Repeated(oid("1.2.3.4.5")))
    );
    assert_eq!(
        extension_defect(&adding(&[
            ("2.5.29.30", malformed),
            ("2.5.29.30", malformed)
        ])),
        Some(Repeated(oid("2.5.29.30")))
    );
    // PATH-038: a cRLDistributionPoints with a point that names no CRL
    // is judged in the same read, by the certificate's extension order:
    // before an extKeyUsage that does not decode after it, after one
    // before it, and after a repeat wherever it sits.
    let nameless: &[u8] = &[0x30, 0x02, 0x30, 0x00];
    let nameless_point = Some(Malformed(oid("2.5.29.31"), NAMELESS_DISTRIBUTION_POINT));
    assert_eq!(has(&issuer, "2.5.29.31"), 0);
    assert_eq!(has(&issuer, "2.5.29.37"), 0);
    assert_eq!(
        extension_defect(&adding(&[
            ("2.5.29.31", nameless),
            ("2.5.29.37", malformed)
        ])),
        nameless_point
    );
    assert_eq!(
        extension_defect(&adding(&[
            ("2.5.29.37", malformed),
            ("2.5.29.31", nameless)
        ])),
        Some(Malformed(oid("2.5.29.37"), policy::DOES_NOT_DECODE))
    );
    assert_eq!(
        extension_defect(&adding(&[
            ("2.5.29.31", nameless),
            ("1.2.3.4.5", null),
            ("1.2.3.4.5", null),
        ])),
        Some(Repeated(oid("1.2.3.4.5")))
    );
}

/// PATH-013 for a configured root (PATH-011): the eight extensions count when
/// they do not decode, whichever instance it is, and nothing else does: a
/// repeat, a point that names no CRL (PATH-038), a policy extension
/// (PATH-028) or an unknown critical one (PATH-006).
#[test]
fn only_the_eight_extensions_that_do_not_decode_count_for_a_root() {
    let root = include_bytes!("../../../../tests/fixtures/path-root.der");
    let root = Certificate::from_der(root).unwrap();
    assert_eq!(undecodable_extension(&root), None);
    let with = |oid: &str, critical: bool, values: &[&[u8]]| {
        let mut cert = root.clone();
        let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
        extensions.retain(|e| e.extn_id.to_string() != oid);
        extensions.extend(values.iter().map(|value| x509_cert::ext::Extension {
            extn_id: oid.parse().unwrap(),
            critical,
            extn_value: ::der::asn1::OctetString::new(*value).unwrap(),
        }));
        undecodable_extension(&cert).map(|oid| oid.to_string())
    };
    let malformed: &[u8] = &[0x30, 0x02, 0x05, 0x00];
    let key_identifier: &[u8] = &[0x04, 0x01, 0x07];
    for critical in [false, true] {
        for oid in [
            "2.5.29.19",
            "2.5.29.15",
            "2.5.29.37",
            "2.5.29.17",
            "2.5.29.30",
            "2.5.29.31",
            "2.5.29.14",
            "2.5.29.35",
        ] {
            assert_eq!(with(oid, critical, &[malformed]).as_deref(), Some(oid));
        }
        for oid in [
            "2.5.29.32",
            "2.5.29.33",
            "2.5.29.36",
            "2.5.29.54",
            "1.2.3.4.5",
        ] {
            assert_eq!(with(oid, critical, &[malformed]), None, "{oid}");
        }
        assert_eq!(
            with("2.5.29.31", critical, &[&[0x30, 0x02, 0x30, 0x00]]),
            None
        );
        let ski = "2.5.29.14";
        assert_eq!(with(ski, critical, &[key_identifier, key_identifier]), None);
        assert_eq!(
            with(ski, critical, &[key_identifier, malformed]).as_deref(),
            Some(ski)
        );
    }
    // A purpose that is no DER OID, first or last, and one that is.
    let code_signing: &[u8] = &[6, 8, 0x2b, 6, 1, 5, 5, 7, 3, 3];
    let padded: &[u8] = &[6, 9, 0x2b, 6, 1, 5, 5, 7, 3, 0x80, 8];
    let purposes = |purposes: &[&[u8]]| {
        let mut value = purposes.concat();
        value.splice(0..0, [0x30, u8::try_from(value.len()).unwrap()]);
        with("2.5.29.37", false, &[&value])
    };
    assert_eq!(purposes(&[code_signing]), None);
    for eku in [[code_signing, padded], [padded, code_signing]] {
        assert_eq!(purposes(&eku).as_deref(), Some("2.5.29.37"));
    }
    // The same value in an extension that is none of the eight.
    let list = [&[0x30, 0x0b][..], padded].concat();
    assert_eq!(with("1.2.3.4.5", false, &[&list]), None);
    // Of several, the first in the root is named.
    let (eku, aki) = ("2.5.29.37", "2.5.29.35");
    for order in [
        [(eku, &list[..]), (aki, malformed)],
        [(aki, malformed), (eku, &list)],
    ] {
        let mut cert = root.clone();
        let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
        extensions.retain(|e| ![eku, aki].contains(&&*e.extn_id.to_string()));
        for (oid, value) in order {
            extensions.push(x509_cert::ext::Extension {
                extn_id: oid.parse().unwrap(),
                critical: false,
                extn_value: ::der::asn1::OctetString::new(value).unwrap(),
            });
        }
        let named = undecodable_extension(&cert).unwrap().to_string();
        assert_eq!(named, order[0].0);
    }
    // A nameConstraints is read whole, where the path builder reads the
    // values of dNSName and iPAddress only: an otherName, an ediPartyName and
    // a registeredID that do not decode, an x400Address (PATH-T012), and a
    // byte above 0x7F in a dNSName, an rfc822Name and a URI.
    let excluded = |name: &[u8]| {
        let mut value = name.to_vec();
        for tag in [0x30, 0xa1, 0x30] {
            value.splice(0..0, [tag, u8::try_from(value.len()).unwrap()]);
        }
        with("2.5.29.30", false, &[&value])
    };
    for name in [
        &[0xa0, 0x02, 0x05, 0x00][..],
        &[0xa5, 0x02, 0x05, 0x00],
        &[0x88, 0x00],
        &[0xa3, 0x02, 0x30, 0x00],
        &[0x82, 0x01, 0xe9],
        &[0x81, 0x01, 0xe9],
        &[0x86, 0x01, 0xe9],
    ] {
        assert_eq!(excluded(name).as_deref(), Some("2.5.29.30"), "{name:02x?}");
    }
    assert_eq!(excluded(&[0x82, 0x01, b'a']), None);
}
